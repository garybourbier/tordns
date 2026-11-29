package relais

import (
	"bufio"
	"bytes"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"sync/atomic"
)

func demarrerMockSocksDoH(t *testing.T, resoudre func([]byte) ([]byte, error)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// 1. Poignée de main SOCKS5 : méthodes
				var buf [256]byte
				if _, err := io.ReadFull(c, buf[:3]); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				// 2. Requête CONNECT
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				atyp := buf[3]
				var cibleLen int
				switch atyp {
				case 1: // IPv4
					cibleLen = 4 + 2
				case 3: // Domaine (.onion)
					if _, err := io.ReadFull(c, buf[4:5]); err != nil {
						return
					}
					cibleLen = int(buf[4]) + 2
				case 4: // IPv6
					cibleLen = 16 + 2
				default:
					return
				}
				if _, err := io.ReadFull(c, buf[:cibleLen]); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80}); err != nil {
					return
				}

				// 3. Traitement HTTP DoH
				lecteur := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(lecteur)
					if err != nil {
						return
					}
					corps, err := io.ReadAll(req.Body)
					req.Body.Close()
					if err != nil {
						return
					}
					rep, err := resoudre(corps)
					if err != nil {
						resp := &http.Response{
							StatusCode: 500,
							ProtoMajor: 1,
							ProtoMinor: 1,
						}
						resp.Write(c)
						return
					}
					resp := &http.Response{
						StatusCode:    200,
						ProtoMajor:    1,
						ProtoMinor:    1,
						Header:        make(http.Header),
						ContentLength: int64(len(rep)),
						Body:          io.NopCloser(bytes.NewReader(rep)),
					}
					resp.Header.Set("Content-Type", "application/dns-message")
					if err := resp.Write(c); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	return l.Addr().String()
}

func requeteSansDO(nom string, typ uint16) []byte {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(nom), typ)
	m.RecursionDesired = true
	brut, _ := m.Pack()
	return brut
}

func requeteAvecOPTSansDO(nom string, typ uint16) []byte {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(nom), typ)
	m.RecursionDesired = true
	m.SetEdns0(4096, false) // OPT présent mais DO absent
	brut, _ := m.Pack()
	return brut
}

func TestTraiterRequeteSansDOZoneSignee(t *testing.T) {
	f, ancre := chaineDeTest(t)
	socksAddr := demarrerMockSocksDoH(t, f.interroger)

	v, err := nouveauValidateur(f.interroger, ancre)
	if err != nil {
		t.Fatal(err)
	}

	r := &Relais{
		cfg: config{
			tailleCache: 100,
			ttlMax:      time.Hour,
			delai:       2 * time.Second,
			concurrence: 4,
		},
		cache:   nouveauCache(100),
		doh:     nouveauClientDoH("relais.onion", socksAddr, 2*time.Second, 4),
		dnssec:  "auto",
		valider: v.Valider,
	}

	// 1. Requête ordinaire sans DO (ex. glibc, dnsmasq, Go) vers une zone signée
	req := requeteSansDO("example.test.", dns.TypeA)
	rep := r.Traiter(req)
	if rep == nil {
		t.Fatal("réponse nil")
	}
	var m dns.Msg
	if err := m.Unpack(rep); err != nil {
		t.Fatalf("réponse illisible : %v", err)
	}
	if m.Rcode != dns.RcodeSuccess {
		t.Fatalf("RCODE attendu NOERROR (0), obtenu %d (%s)", m.Rcode, dns.RcodeToString[m.Rcode])
	}
	if len(m.Answer) != 1 {
		t.Fatalf("Answer attendu 1 RR, obtenu %d : %v", len(m.Answer), m.Answer)
	}
	if m.Answer[0].Header().Rrtype != dns.TypeA {
		t.Fatalf("RR A attendu, obtenu type %d", m.Answer[0].Header().Rrtype)
	}
	// Aucune signature RRSIG ne doit être renvoyée au client sans DO
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.RRSIG); ok {
			t.Fatal("RRSIG ne doit pas être renvoyé à un client sans DO")
		}
	}
	// Aucun OPT ne doit être renvoyé si le client n'avait pas envoyé d'EDNS (RFC 6891)
	if m.IsEdns0() != nil {
		t.Fatal("OPT ne doit pas être renvoyé à un client sans EDNS")
	}

	// 2. Deuxième requête sans DO : hit de cache
	repCache := r.Traiter(req)
	if repCache == nil {
		t.Fatal("réponse nil depuis le cache")
	}
	var mCache dns.Msg
	if err := mCache.Unpack(repCache); err != nil || mCache.Rcode != dns.RcodeSuccess || len(mCache.Answer) != 1 {
		t.Fatalf("réponse de cache invalide : %v", mCache)
	}
	if r.hits.Load() < 1 {
		t.Fatalf("la deuxième requête sans DO aurait dû toucher le cache (hits=%d)", r.hits.Load())
	}

	// 3. Requête avec OPT mais DO=0 : conservation de l'OPT avec DO=0
	reqOpt := requeteAvecOPTSansDO("example.test.", dns.TypeA)
	repOpt := r.Traiter(reqOpt)
	var mOpt dns.Msg
	if err := mOpt.Unpack(repOpt); err != nil || mOpt.Rcode != dns.RcodeSuccess {
		t.Fatalf("réponse avec OPT sans DO invalide : %v", mOpt)
	}
	opt := mOpt.IsEdns0()
	if opt == nil {
		t.Fatal("OPT absent de la réponse alors que le client avait envoyé un OPT")
	}
	if opt.Do() {
		t.Fatal("le bit DO ne doit pas être posé dans la réponse si le client n'avait pas demandé DO")
	}

	// 4. Requête avec DO=true : doit recevoir les signatures
	reqDO := requeteA("example.test.")
	repDO := r.Traiter(reqDO)
	var mDO dns.Msg
	if err := mDO.Unpack(repDO); err != nil || mDO.Rcode != dns.RcodeSuccess {
		t.Fatalf("réponse avec DO invalide : %v", mDO)
	}
	aTrouve := false
	rrsigTrouve := false
	for _, rr := range mDO.Answer {
		if rr.Header().Rrtype == dns.TypeA {
			aTrouve = true
		}
		if _, ok := rr.(*dns.RRSIG); ok {
			rrsigTrouve = true
		}
	}
	if !aTrouve || !rrsigTrouve {
		t.Fatalf("réponse avec DO doit contenir A et RRSIG (a=%v, rrsig=%v)", aTrouve, rrsigTrouve)
	}

	// 5. Réponse falsifiée sur zone signée : même sans DO, le validateur doit refuser (SERVFAIL)
	f.altererA = true
	reqAlteree := requeteSansDO("example.test.", dns.TypeA)
	// Vider le cache pour forcer une nouvelle résolution
	r.cache = nouveauCache(100)
	repRefusee := r.Traiter(reqAlteree)
	var mRefusee dns.Msg
	if err := mRefusee.Unpack(repRefusee); err != nil {
		t.Fatalf("réponse illisible : %v", err)
	}
	if mRefusee.Rcode != dns.RcodeServerFailure {
		t.Fatalf("RCODE attendu SERVFAIL (2) pour une réponse falsifiée, obtenu %d (%s)", mRefusee.Rcode, dns.RcodeToString[mRefusee.Rcode])
	}
}

func TestRelaisZeroJournalNomDeDomaineDNSSEC(t *testing.T) {
	// Rediriger les journaux vers un tampon mémoire pour vérifier l'absence
	// de nom de domaine (règle 6 de 00-lire-moi.md et README).
	var journal bytes.Buffer
	logOriginal := log.Writer()
	logFlags := log.Flags()
	logPrefix := log.Prefix()
	log.SetOutput(&journal)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(logOriginal)
		log.SetFlags(logFlags)
		log.SetPrefix(logPrefix)
	}()

	f, ancre := chaineDeTest(t)
	f.altererA = true // Provoque l'échec de signature DNSSEC

	c1, c2 := net.Pipe()
	cn := &connexion{Conn: c1, lecteur: bufio.NewReader(c1)}

	r, err := Nouveau(Options{
		Onion:  "dummy.onion",
		SOCKS:  "127.0.0.1:1",
		Delai:  time.Second,
		DNSSEC: "strict",
	})
	if err != nil {
		t.Fatal(err)
	}
	r.doh.dispo <- cn

	v, err := nouveauValidateur(r.brut, ancre)
	if err != nil {
		t.Fatal(err)
	}
	r.valider = v.Valider

	go func() {
		defer c2.Close()
		lecteur := bufio.NewReader(c2)
		for {
			req, err := http.ReadRequest(lecteur)
			if err != nil {
				return
			}
			corps, err := io.ReadAll(req.Body)
			if err != nil {
				return
			}
			repBytes, err := f.interroger(corps)
			if err != nil {
				return
			}
			resp := &http.Response{
				StatusCode:    http.StatusOK,
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(repBytes)),
				ContentLength: int64(len(repBytes)),
			}
			resp.Header.Set("Content-Type", "application/dns-message")
			if err := resp.Write(c2); err != nil {
				return
			}
		}
	}()

	nomRecherche := "example.test."
	qMsg := new(dns.Msg)
	qMsg.SetQuestion(nomRecherche, dns.TypeA)
	qBytes, err := qMsg.Pack()
	if err != nil {
		t.Fatal(err)
	}

	rep := r.Traiter(qBytes)
	if rep == nil {
		t.Fatal("réponse nil attendue servfail")
	}
	var repDns dns.Msg
	if err := repDns.Unpack(rep); err != nil {
		t.Fatalf("réponse illisible : %v", err)
	}
	if repDns.Rcode != dns.RcodeServerFailure {
		t.Fatalf("RCODE attendu SERVFAIL (2), obtenu %d", repDns.Rcode)
	}

	sortie := journal.String()
	t.Logf("SORTIE DNSSEC: %q", sortie)
	if strings.Contains(sortie, "example.test") {
		t.Fatalf("nom de domaine trouvé dans les journaux lors d'un échec DNSSEC : %q", sortie)
	}
	if !strings.Contains(sortie, "réponse refusée par DNSSEC") {
		t.Fatalf("classe de refus DNSSEC absente du journal : %q", sortie)
	}
	if !strings.Contains(sortie, "signature invalide") {
		t.Fatalf("classe signature invalide attendue : %q", sortie)
	}
}

func TestRelaisZeroJournalNomDeDomaineResolution(t *testing.T) {
	var journal bytes.Buffer
	logOriginal := log.Writer()
	logFlags := log.Flags()
	logPrefix := log.Prefix()
	log.SetOutput(&journal)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(logOriginal)
		log.SetFlags(logFlags)
		log.SetPrefix(logPrefix)
	}()

	r, err := Nouveau(Options{
		Onion:  "dummy.onion",
		SOCKS:  "127.0.0.1:1", // port fermé
		Delai:  50 * time.Millisecond,
		DNSSEC: "strict",
	})
	if err != nil {
		t.Fatal(err)
	}

	nomSecret := "secret-panne.injoignable.test."
	qMsg := new(dns.Msg)
	qMsg.SetQuestion(nomSecret, dns.TypeA)
	qBytes, err := qMsg.Pack()
	if err != nil {
		t.Fatal(err)
	}

	rep := r.Traiter(qBytes)
	if rep == nil {
		t.Fatal("réponse nil attendue servfail")
	}

	sortie := journal.String()
	t.Logf("SORTIE RESOLUTION: %q", sortie)
	if strings.Contains(sortie, "secret-panne") || strings.Contains(sortie, "injoignable") {
		t.Fatalf("nom de domaine trouvé dans les journaux lors d'une erreur de résolution : %q", sortie)
	}
	if !strings.Contains(sortie, "erreur de résolution") {
		t.Fatalf("erreur de résolution attendue dans le journal : %q", sortie)
	}
	if !strings.Contains(sortie, "proxy socks") {
		t.Fatalf("classe proxy socks attendue : %q", sortie)
	}
}

func TestVerifierReponseQuestionDifferente(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("www.example.test.", dns.TypeA)
	req.Id = 1234
	reqBytes, _ := req.Pack()

	rep := new(dns.Msg)
	rep.SetReply(req)
	rep.Question = []dns.Question{{
		Name:   "other.example.test.",
		Qtype:  dns.TypeA,
		Qclass: dns.ClassINET,
	}}
	repBytes, _ := rep.Pack()

	if err := verifierReponse(reqBytes, repBytes); err == nil {
		t.Fatal("verifierReponse doit refuser une réponse dont la question diffère de la requête")
	}
}

// TestRelaisDNSSECCacheChainePOST confirme le scénario de Pierroons :
// un nom hors cache émet la requête + la chaîne DNSSEC (. -> test. -> example.test.).
// Une deuxième requête vers un autre nom de la même zone (hors cache de Traiter)
// ne doit émettre qu'UN SEUL POST vers le nœud DoH : la chaîne DNSSEC est en cache.
func TestRelaisDNSSECCacheChainePOST(t *testing.T) {
	f, ancre := chaineDeTest(t)

	c1, c2 := net.Pipe()
	cn := &connexion{Conn: c1, lecteur: bufio.NewReader(c1)}

	r, err := Nouveau(Options{
		Onion:  "dummy.onion",
		SOCKS:  "127.0.0.1:1",
		Delai:  time.Second,
		DNSSEC: "strict",
	})
	if err != nil {
		t.Fatal(err)
	}
	r.doh.dispo <- cn

	v, err := nouveauValidateur(r.brut, ancre)
	if err != nil {
		t.Fatal(err)
	}
	r.valider = v.Valider

	var nbPOST atomic.Int64
	go func() {
		defer c2.Close()
		lecteur := bufio.NewReader(c2)
		for {
			req, err := http.ReadRequest(lecteur)
			if err != nil {
				return
			}
			nbPOST.Add(1)
			corps, err := io.ReadAll(req.Body)
			if err != nil {
				return
			}
			repBytes, err := f.interroger(corps)
			if err != nil {
				return
			}
			resp := &http.Response{
				StatusCode:    http.StatusOK,
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(repBytes)),
				ContentLength: int64(len(repBytes)),
			}
			resp.Header.Set("Content-Type", "application/dns-message")
			if err := resp.Write(c2); err != nil {
				return
			}
		}
	}()

	// 1. Première requête vers www.example.test.
	q1 := new(dns.Msg)
	q1.SetQuestion("www.example.test.", dns.TypeA)
	q1Bytes, _ := q1.Pack()

	rep1 := r.Traiter(q1Bytes)
	if rep1 == nil {
		t.Fatal("réponse 1 nil")
	}
	var m1 dns.Msg
	if err := m1.Unpack(rep1); err != nil || m1.Rcode != dns.RcodeSuccess {
		t.Fatalf("échec résolution 1 : rcode=%d err=%v", m1.Rcode, err)
	}
	post1 := nbPOST.Load()
	// post1 doit valoir 6 : 1 requête A + 5 requêtes de chaîne (. DNSKEY, test. DS, test. DNSKEY, example.test. DS, example.test. DNSKEY)
	if post1 != 6 {
		t.Fatalf("attendu 6 POST lors de la première requête, obtenu %d", post1)
	}

	// 2. Deuxième requête vers mail.example.test. (nom distinct -> absent du cache de réponses Traiter)
	q2 := new(dns.Msg)
	q2.SetQuestion("mail.example.test.", dns.TypeA)
	q2Bytes, _ := q2.Pack()

	rep2 := r.Traiter(q2Bytes)
	if rep2 == nil {
		t.Fatal("réponse 2 nil")
	}
	var m2 dns.Msg
	if err := m2.Unpack(rep2); err != nil || m2.Rcode != dns.RcodeSuccess {
		t.Fatalf("échec résolution 2 : rcode=%d err=%v", m2.Rcode, err)
	}
	post2 := nbPOST.Load() - post1
	// post2 doit valoir EXACTEMENT 1 (uniquement la requête A mail), zéro pour la chaîne DNSSEC servie par le cache validateur !
	if post2 != 1 {
		t.Fatalf("attendu 1 seul POST (hors chaîne DNSSEC) pour la deuxième requête, obtenu %d", post2)
	}
}
