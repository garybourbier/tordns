// Paquet relais : cœur portable du client TorDNS (Linux et macOS).
//
// Il ne connaît ni systemd, ni launchd, ni resolv.conf : l'hôte fournit
// l'adresse d'écoute et les chemins de configuration, puis appelle Traiter.
package relais

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Options décrit le relais. Les zéros sont remplacés par des valeurs sûres.
type Options struct {
	Onion       string
	SOCKS       string
	TailleCache int
	TTLMax      time.Duration
	Delai       time.Duration
	Concurrence int
	DNSSEC      string // non, auto (défaut) ou strict
}

type config struct {
	onion       string
	socks       string
	tailleCache int
	ttlMax      time.Duration
	delai       time.Duration
	concurrence int
}

// Relais est un relais DNS local. Ses méthodes sont sûres pour un usage
// concurrent ; les compteurs sont atomiques.
type Relais struct {
	cfg      config
	cache    *cache
	doh      *clientDoH
	requetes atomic.Uint64
	hits     atomic.Uint64
	erreurs  atomic.Uint64
	dnssec   string
	valider  func([]byte) error
}

// Nouveau construit le relais et sa chaîne DNSSEC. Aucun échange réseau n'a
// lieu ici : le proxy SOCKS est vérifié séparément par l'hôte.
func Nouveau(o Options) (*Relais, error) {
	if o.TailleCache <= 0 {
		o.TailleCache = 4096
	}
	if o.TTLMax <= 0 {
		o.TTLMax = time.Hour
	}
	if o.Delai <= 0 {
		o.Delai = 10 * time.Second
	}
	if o.Concurrence <= 0 {
		o.Concurrence = 64
	}
	if o.DNSSEC == "" {
		o.DNSSEC = "auto"
	}
	if o.DNSSEC != "non" && o.DNSSEC != "auto" && o.DNSSEC != "strict" {
		return nil, fmt.Errorf("mode DNSSEC inconnu %q : non, auto ou strict", o.DNSSEC)
	}
	r := &Relais{
		cfg: config{
			onion:       o.Onion,
			socks:       o.SOCKS,
			tailleCache: o.TailleCache,
			ttlMax:      o.TTLMax,
			delai:       o.Delai,
			concurrence: o.Concurrence,
		},
		cache:  nouveauCache(o.TailleCache),
		doh:    nouveauClientDoH(o.Onion, o.SOCKS, o.Delai, o.Concurrence),
		dnssec: o.DNSSEC,
	}
	if o.DNSSEC != "non" {
		v, err := nouveauValidateur(r.brut, ancreRacineDS)
		if err != nil {
			return nil, fmt.Errorf("initialisation DNSSEC : %w", err)
		}
		r.valider = v.Valider
	}
	return r, nil
}

// ProxyJoignable vérifie que le SOCKS local répond avant de démarrer. Le
// client ne doit jamais retomber en DNS clair si Tor est absent.
// Accepte une adresse TCP (ex. 127.0.0.1:9050) ou un chemin de socket Unix
// (ex. /run/tor/socks ou unix:/run/tor/socks).
func ProxyJoignable(socks string, delai time.Duration) error {
	if socks == "" {
		return errors.New("proxy SOCKS vide")
	}
	if delai <= 0 {
		delai = 3 * time.Second
	}
	reseau, adresse := reseauEtAdresseSocks(socks)
	conn, err := net.DialTimeout(reseau, adresse, delai)
	if err != nil {
		return fmt.Errorf("proxy SOCKS %s injoignable : %w", socks, err)
	}
	return conn.Close()
}

// ModeValide indique si le mode d'adresse est connu.
func ModeValide(mode string) bool { return modeValide(mode) }

// AdresseEffective combine le manifeste signé, le mode et l'adresse de secours.
func AdresseEffective(dossier, cle, mode, secours string) string {
	return adresseEffective(dossier, cle, mode, secours)
}

// ClePublique lit la clé de publication surchargeable (tests, rotation).
func ClePublique() string { return clePublique() }

// Traiter répond à une requête DNS : cache d'abord, puis DoH via Tor. Une
// requête illisible est ignorée ; une panne du relais devient un SERVFAIL.
// Pour protéger le client même s'il n'émet pas le bit DO (glibc, musl,
// dnsmasq, etc.), le relais pose DO sur la requête sortante lorsque la
// validation DNSSEC est active, valide la réponse, puis en retire les
// enregistrements DNSSEC si le client n'avait pas demandé DO.
func (r *Relais) Traiter(msg []byte) []byte {
	q, err := analyser(msg)
	if err != nil {
		return nil
	}
	r.requetes.Add(1)
	cle := q.cle()
	if rep, age, ok := r.cache.obtenir(cle); ok {
		r.hits.Add(1)
		return ajuster(rep, q.id, age)
	}
	requete := msg
	if r.valider != nil && !q.do {
		requete = poserDO(msg)
	}
	rep, err := r.interroger(requete)
	if err != nil {
		r.erreurs.Add(1)
		log.Printf("erreur de résolution (type %d) : %s", q.qtype, classeErreurResolution(err))
		return servfail(msg)
	}
	if r.valider != nil {
		err := r.valider(rep)
		if errors.Is(err, ErrZoneNonSignee) && r.dnssec == "auto" {
			// Zone non signée : comportement normal, aucune garantie DNSSEC.
		} else if err != nil {
			r.erreurs.Add(1)
			log.Printf("réponse refusée par DNSSEC (type %d) : %s", q.qtype, classeErreurDNSSEC(err))
			return servfail(msg)
		}
	}
	if !q.do {
		clientAD := len(msg) >= 4 && msg[3]&0x20 != 0
		if nettot, err := nettoyerReponseSansDO(rep, q.qtype, q.opt, clientAD); err == nil {
			rep = nettot
		}
	}
	if ttl, ok := cacheable(rep, r.cfg.ttlMax); ok {
		r.cache.poser(cle, rep, ttl)
	}
	return ajuster(rep, q.id, 0)
}

// poserDO injecte le bit DO (et un pseudo-enregistrement OPT si absent) dans
// une requête DNS sortante afin d'obtenir les signatures RRSIG/NSEC d'Unbound.
func poserDO(brut []byte) []byte {
	var m dns.Msg
	if err := m.Unpack(brut); err != nil {
		return brut
	}
	opt := m.IsEdns0()
	if opt == nil {
		m.SetEdns0(1232, true)
	} else {
		opt.SetDo()
	}
	out, err := m.Pack()
	if err != nil {
		return brut
	}
	return out
}

func estEnregistrementDNSSEC(rr dns.RR, qtype uint16) bool {
	typ := rr.Header().Rrtype
	if typ == qtype {
		return false
	}
	switch typ {
	case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
		return true
	default:
		return false
	}
}

func filtrerSectionDNSSEC(rrs []dns.RR, qtype uint16) []dns.RR {
	if len(rrs) == 0 {
		return rrs
	}
	var out []dns.RR
	for _, rr := range rrs {
		if !estEnregistrementDNSSEC(rr, qtype) {
			out = append(out, rr)
		}
	}
	return out
}

// nettoyerReponseSansDO retire les signatures et preuves DNSSEC (RRSIG, NSEC,
// NSEC3) de la réponse destinée à un client qui n'a pas posé le bit DO.
// Si le client n'avait pas envoyé d'OPT, l'OPT est retiré (RFC 6891). S'il en
// avait un, son bit DO est remis à zéro.
func nettoyerReponseSansDO(brut []byte, qtype uint16, clientAvaitOPT bool, clientAvaitAD bool) ([]byte, error) {
	var m dns.Msg
	if err := m.Unpack(brut); err != nil {
		return nil, err
	}
	m.Answer = filtrerSectionDNSSEC(m.Answer, qtype)
	m.Ns = filtrerSectionDNSSEC(m.Ns, qtype)

	var extra []dns.RR
	for _, rr := range m.Extra {
		if opt, ok := rr.(*dns.OPT); ok {
			if clientAvaitOPT {
				opt.SetDo(false)
				extra = append(extra, opt)
			}
		} else if !estEnregistrementDNSSEC(rr, qtype) {
			extra = append(extra, rr)
		}
	}
	m.Extra = extra

	if !clientAvaitAD {
		m.AuthenticatedData = false
	}
	return m.Pack()
}

// interroger tente une résolution, puis une seule fois de plus en cas de
// connexion morte réutilisée depuis le pool.
func (r *Relais) interroger(msg []byte) ([]byte, error) {
	return r.brut(msg)
}

// brut envoie une requête sans validation DNSSEC : c'est le chemin utilisé
// pour construire la chaîne d'ancrage elle-même.
func (r *Relais) brut(msg []byte) ([]byte, error) {
	var derniere error
	for essai := 0; essai < 2; essai++ {
		cn, err := r.doh.emprunter()
		if err != nil {
			derniere = err
			continue
		}
		rep, err := r.doh.poster(cn, msg)
		if err != nil {
			cn.Close()
			derniere = err
			continue
		}
		if err := verifierReponse(msg, rep); err != nil {
			cn.Close()
			derniere = err
			continue
		}
		r.doh.rendre(cn)
		return rep, nil
	}
	return nil, derniere
}

// ServirUDP sert les requêtes UDP jusqu'à la fermeture de la connexion.
func (r *Relais) ServirUDP(conn *net.UDPConn) {
	sem := make(chan struct{}, r.cfg.concurrence)
	tampon := make([]byte, 4096)
	for {
		n, adresse, err := conn.ReadFromUDP(tampon)
		if err != nil {
			return
		}
		msg := append([]byte(nil), tampon[:n]...)
		select {
		case sem <- struct{}{}:
		default: // saturation : on abandonne la requête plutôt que d'accumuler
			continue
		}
		go func() {
			defer func() { <-sem }()
			if rep := r.Traiter(msg); rep != nil {
				_, _ = conn.WriteToUDP(rep, adresse)
			}
		}()
	}
}

// ServirTCP sert les connexions TCP jusqu'à la fermeture de l'écoute.
func (r *Relais) ServirTCP(ecoute *net.TCPListener) {
	for {
		conn, err := ecoute.Accept()
		if err != nil {
			return
		}
		go r.connexionTCP(conn)
	}
}

// connexionTCP sert plusieurs requêtes sur la même connexion (RFC 7766),
// chacune préfixée par sa longueur sur deux octets.
func (r *Relais) connexionTCP(conn net.Conn) {
	defer conn.Close()
	lecteur := bufio.NewReader(conn)
	for {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		var entete [2]byte
		if _, err := io.ReadFull(lecteur, entete[:]); err != nil {
			return
		}
		longueur := int(binary.BigEndian.Uint16(entete[:]))
		if longueur < 12 {
			return
		}
		msg := make([]byte, longueur)
		if _, err := io.ReadFull(lecteur, msg); err != nil {
			return
		}
		rep := r.Traiter(msg)
		if rep == nil {
			return
		}
		binary.BigEndian.PutUint16(entete[:], uint16(len(rep)))
		ecrivain := bufio.NewWriter(conn)
		if _, err := ecrivain.Write(entete[:]); err != nil {
			return
		}
		if _, err := ecrivain.Write(rep); err != nil {
			return
		}
		if err := ecrivain.Flush(); err != nil {
			return
		}
	}
}

// Stats retourne requêtes, réponses servies par le cache et erreurs.
func (r *Relais) Stats() (uint64, uint64, uint64) {
	return r.requetes.Load(), r.hits.Load(), r.erreurs.Load()
}

// classeErreurResolution classe les erreurs de transport sans jamais exposer
// de nom de domaine ni de détail privé dans les journaux système.
func classeErreurResolution(err error) string {
	if err == nil {
		return "inconnue"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "délai dépassé"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return "délai dépassé"
	case strings.Contains(msg, "socks"):
		return "proxy socks"
	case strings.Contains(msg, "http"):
		return "protocole http"
	case strings.Contains(msg, "réponse") || strings.Contains(msg, "identifiant"):
		return "réponse invalide"
	default:
		return "panne de transport"
	}
}

// classeErreurDNSSEC traduit une erreur de validation en classe d'énumération
// textuelle fixe : aucun nom de domaine ni de zone n'est écrit dans le journal.
func classeErreurDNSSEC(err error) string {
	if err == nil {
		return "inconnue"
	}
	if errors.Is(err, ErrZoneNonSignee) {
		return "zone non signée"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "période de validité") || strings.Contains(msg, "expiré") || strings.Contains(msg, "validité"):
		return "signature expirée"
	case strings.Contains(msg, "sans signature") || strings.Contains(msg, "non signé") || strings.Contains(msg, "non signée"):
		return "signature absente"
	case strings.Contains(msg, "invalide") && strings.Contains(msg, "signature"):
		return "signature invalide"
	case strings.Contains(msg, "hors chaîne") || strings.Contains(msg, "non ancré") ||
		strings.Contains(msg, "ne correspond au ds") || strings.Contains(msg, "signataire") ||
		strings.Contains(msg, "ds") || strings.Contains(msg, "dnskey"):
		return "chaîne de confiance rompue"
	case strings.Contains(msg, "nsec") || strings.Contains(msg, "absence"):
		return "preuve d'absence invalide"
	case strings.Contains(msg, "illisible") || strings.Contains(msg, "rcode") || strings.Contains(msg, "mal formée"):
		return "réponse mal formée"
	default:
		return "validation échouée"
	}
}
