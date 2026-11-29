package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// reponseFactice construit un en-tête DNS valide : QR + RD + RA, qd=1.
func reponseFactice(rcode uint16, ad bool) []byte {
	return reponseFacticeAvecID(0, rcode, ad)
}

func reponseFacticeAvecID(id uint16, rcode uint16, ad bool) []byte {
	brut := make([]byte, 12)
	binary.BigEndian.PutUint16(brut[0:2], id)
	drapeaux := uint16(0x8000 | 0x0100 | 0x0080 | rcode)
	if ad {
		drapeaux |= 0x0020
	}
	binary.BigEndian.PutUint16(brut[2:4], drapeaux)
	binary.BigEndian.PutUint16(brut[4:6], 1)
	// Question « exemple.test » : le parseur lit la section question.
	question := []byte{7, 'e', 'x', 'e', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	return append(brut, question...)
}

// reponseA construit une réponse avec les adresses A fournies.
func reponseA(rcode uint16, ad bool, ips ...string) []byte {
	brut := reponseFactice(rcode, ad)
	binary.BigEndian.PutUint16(brut[6:8], uint16(len(ips)))
	for _, ip := range ips {
		adresse := net.ParseIP(ip).To4()
		if adresse == nil {
			panic("adresse IPv4 de test invalide")
		}
		reponse := []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}
		reponse = append(reponse, adresse...)
		brut = append(brut, reponse...)
	}
	return brut
}

// reponseFausseA renvoie AD=1 mais une adresse inventée : c'est exactement le
// mensonge qu'une comparaison du seul bit AD laisserait passer.
func reponseFausseA() []byte {
	return reponseA(0, true, "203.0.113.9")
}

type fauxNoeud struct {
	serveur    *httptest.Server
	defi       atomic.Value
	fixe       atomic.Value
	menteur    atomic.Bool
	fausseIP   atomic.Bool
	dernierID  atomic.Value
	idStricte  atomic.Bool
	appelsDefi atomic.Int64
}

func (n *fauxNoeud) dernierIDRecu() uint16 {
	v := n.dernierID.Load()
	if v == nil {
		return 0
	}
	return v.(uint16)
}

func nouveauFauxNoeud(t *testing.T) *fauxNoeud {
	t.Helper()
	n := &fauxNoeud{}
	n.defi.Store("")
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/tordns/defi", func(w http.ResponseWriter, r *http.Request) {
		n.appelsDefi.Add(1)
		defi, _ := n.defi.Load().(string)
		if defi == "" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(defi + "\n"))
	})
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		rawDNS := r.URL.Query().Get("dns")
		var reqID uint16
		if rawDNS != "" {
			if b, err := base64.RawURLEncoding.DecodeString(rawDNS); err == nil && len(b) >= 2 {
				reqID = binary.BigEndian.Uint16(b[0:2])
			}
		}
		n.dernierID.Store(reqID)

		if v := n.fixe.Load(); v != nil {
			w.Header().Set("Content-Type", "application/dns-message")
			corps := append([]byte(nil), v.([]byte)...)
			if len(corps) >= 2 && binary.BigEndian.Uint16(corps[0:2]) == 0 && reqID != 0 && !n.idStricte.Load() {
				binary.BigEndian.PutUint16(corps[0:2], reqID)
			}
			_, _ = w.Write(corps)
			return
		}
		if n.menteur.Load() {
			// Réponse signée correcte mais sans AD : mensonge DNSSEC.
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(reponseFacticeAvecID(reqID, 0, false))
			return
		}
		if n.fausseIP.Load() {
			// AD=1 et une adresse inventée : la comparaison des A doit refuser.
			w.Header().Set("Content-Type", "application/dns-message")
			rep := reponseFausseA()
			if len(rep) >= 2 && reqID != 0 {
				binary.BigEndian.PutUint16(rep[0:2], reqID)
			}
			_, _ = w.Write(rep)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reponseFacticeAvecID(reqID, 0, true))
	})
	n.serveur = httptest.NewServer(mux)
	t.Cleanup(n.serveur.Close)
	return n
}

func (n *fauxNoeud) adresse() string { return strings.TrimPrefix(n.serveur.URL, "http://") }

// nouveauFauxReference ouvre un résolveur DNS TCP minimal qui répond toujours
// NOERROR + AD : la référence des tests.
func nouveauFauxReference(t *testing.T) string {
	t.Helper()
	return nouveauFauxReferenceAvec(t, reponseFactice(0, true))
}

func nouveauFauxReferenceAvec(t *testing.T, rep []byte) string {
	t.Helper()
	ecoute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ecoute.Close() })
	go func() {
		for {
			conn, err := ecoute.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var taille [2]byte
				if _, err := io.ReadFull(c, taille[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(taille[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				repLocale := append([]byte(nil), rep...)
				if len(repLocale) >= 2 && len(q) >= 2 && binary.BigEndian.Uint16(repLocale[0:2]) == 0 {
					binary.BigEndian.PutUint16(repLocale[0:2], binary.BigEndian.Uint16(q[0:2]))
				}
				binary.BigEndian.PutUint16(taille[:], uint16(len(repLocale)))
				_, _ = c.Write(append(taille[:], repLocale...))
			}(conn)
		}
	}()
	return ecoute.Addr().String()
}

func registreDeTest(t *testing.T) (*registre, string, string) {
	t.Helper()
	dir := t.TempDir()
	reference := nouveauFauxReference(t)
	cfg := config{
		AdressesLocales:     true,
		Quarantaine:         time.Microsecond,
		SondesMin:           1,
		EchecsMax:           1,
		IndispoMax:          2,
		MaxInscriptionsJour: 10,
		MaxParIP:            1,
		Reference:           reference,
		Domaines:            []string{"exemple.test"},
		Client:              &http.Client{Timeout: 2 * time.Second},
	}
	hook := filepath.Join(dir, "hook.log")
	cfg.Hook = func() { _ = os.WriteFile(hook, []byte("ok\n"), 0o600) }
	r, err := nouveauRegistre(filepath.Join(dir, "registre.json"), filepath.Join(dir, "communaute.txt"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r, hook, filepath.Join(dir, "communaute.txt")
}

func inscrireEtConfirmer(t *testing.T, r *registre, n *fauxNoeud) {
	t.Helper()
	c, err := r.inscrire(n.adresse(), "", "127.0.0.1")
	if err != nil {
		t.Fatalf("inscription : %v", err)
	}
	n.defi.Store(c.Defi)
	if _, err := r.confirmer(c.Adresse); err != nil {
		t.Fatalf("confirmation : %v", err)
	}
}

func TestAdmissionPuisEviction(t *testing.T) {
	r, hook, pool := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)

	change, err := r.passe()
	if err != nil || !change {
		t.Fatalf("passe : change=%v err=%v", change, err)
	}
	if _, ok := r.instantane().Admis[n.adresse()]; !ok {
		t.Fatal("nœud honnête non admis")
	}
	brut, err := os.ReadFile(pool)
	if err != nil || !strings.Contains(string(brut), n.adresse()) {
		t.Fatalf("pool communauté non écrit : %v %q", err, brut)
	}
	if _, err := os.Stat(hook); err != nil {
		t.Fatalf("hook non appelé : %v", err)
	}

	// Le nœud se met à mentir sur DNSSEC : un seul mensonge suffit.
	n.menteur.Store(true)
	change, err = r.passe()
	if err != nil || !change {
		t.Fatalf("passe menteuse : change=%v err=%v", change, err)
	}
	e := r.instantane()
	if _, ok := e.Admis[n.adresse()]; ok {
		t.Fatal("nœud menteur toujours admis")
	}
	if _, ok := e.Evinces[n.adresse()]; !ok {
		t.Fatal("nœud menteur non évincé")
	}
	brut, _ = os.ReadFile(pool)
	if strings.Contains(string(brut), n.adresse()) {
		t.Fatal("nœud évincé encore dans le pool")
	}
	// Une adresse évincée ne peut pas se réinscrire.
	if _, err := r.inscrire(n.adresse(), "", "127.0.0.2"); err == nil {
		t.Fatal("réinscription d'une adresse évincée acceptée")
	}
}

func TestFausseIPEvincee(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	n.fausseIP.Store(true)
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	e := r.instantane()
	if _, ok := e.Admis[n.adresse()]; ok {
		t.Fatal("nœud à fausse IP toujours admis")
	}
}

func TestDefiNonServiRefuse(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	c, err := r.inscrire(n.adresse(), "", "127.0.0.1")
	if err != nil {
		t.Fatalf("inscription : %v", err)
	}
	if _, err := r.confirmer(c.Adresse); err == nil {
		t.Fatal("défi absent accepté")
	}
	if e := r.instantane(); len(e.Admis) != 0 {
		t.Fatal("nœud sans défi admis")
	}
}

func TestLimitesInscription(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n1 := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n1)
	n2 := nouveauFauxNoeud(t)
	if _, err := r.inscrire(n2.adresse(), "", "127.0.0.1"); err == nil {
		t.Fatal("seconde inscription de la même source acceptée")
	}
}

func TestPagePubliqueEtAPI(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(r.routes())
	defer s.Close()

	rep, err := http.Get(s.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	corps := make([]byte, 16384)
	l, _ := rep.Body.Read(corps)
	rep.Body.Close()
	texte := string(corps[:l])
	if !strings.Contains(texte, n.adresse()) || !strings.Contains(texte, "peut journaliser") {
		t.Fatalf("page publique incomplète : %s", texte)
	}
	if strings.Contains(texte, "contact") {
		t.Fatal("la page expose un contact")
	}

	rep, err = http.Get(s.URL + "/etat")
	if err != nil {
		t.Fatal(err)
	}
	var e etat
	if err := json.NewDecoder(rep.Body).Decode(&e); err != nil {
		t.Fatal(err)
	}
	rep.Body.Close()
	if len(e.Admis) != 1 {
		t.Fatalf("état public : %d admis", len(e.Admis))
	}
	// L'API d'état ne doit pas divulguer les défis des candidats.
	if strings.Contains(mustJSON(t, e), "defi") {
		t.Fatal("l'état public expose un défi")
	}
}

// Relecture du 23/11 : un CDN ou un tourniquet peut renvoyer un autre ensemble
// d'adresses ; seule une intersection vide est suspecte.
func TestSondeTourniquetIntersection(t *testing.T) {
	r, _, _ := registreDeTest(t)
	r.cfg.Reference = nouveauFauxReferenceAvec(t, reponseA(0, true, "192.0.2.1", "192.0.2.2"))
	n := nouveauFauxNoeud(t)
	n.fixe.Store(reponseA(0, true, "192.0.2.2", "192.0.2.3"))
	douteux, err := r.sonder(n.adresse(), []string{"exemple.test"})
	if err != nil || len(douteux) != 0 {
		t.Fatalf("tourniquet refusé : douteux=%v err=%v", douteux, err)
	}
}

func TestAdresseInventeeSurZoneSigneeEstMensonge(t *testing.T) {
	r, _, _ := registreDeTest(t)
	r.cfg.Reference = nouveauFauxReferenceAvec(t, reponseA(0, true, "192.0.2.1"))
	n := nouveauFauxNoeud(t)
	n.fixe.Store(reponseA(0, true, "192.0.2.9"))
	if _, err := r.sonder(n.adresse(), []string{"exemple.test"}); !errors.Is(err, errMensonge) {
		t.Fatalf("adresse inventée acceptée : %v", err)
	}
}

func TestDnssecFailedResoluEstMensonge(t *testing.T) {
	r, _, _ := registreDeTest(t)
	r.cfg.Reference = nouveauFauxReferenceAvec(t, reponseFactice(2, false))
	n := nouveauFauxNoeud(t)
	n.fixe.Store(reponseFactice(0, false))
	if _, err := r.sonder(n.adresse(), []string{"dnssec-failed.org"}); !errors.Is(err, errMensonge) {
		t.Fatalf("dnssec-failed.org résolu accepté : %v", err)
	}
}

// N écarts non signés sur des domaines distincts disqualifient ; en dessous du
// seuil, le candidat reste en quarantaine et n'est pas admis.
func TestDouteuxNEvineQuApresNDomaines(t *testing.T) {
	r, _, _ := registreDeTest(t)
	r.cfg.Reference = nouveauFauxReferenceAvec(t, reponseA(0, false, "192.0.2.1"))
	r.cfg.Domaines = []string{"un.test", "deux.test", "trois.test"}
	r.cfg.DomainesParPasse = 3
	r.cfg.DoutesMax = 4
	n := nouveauFauxNoeud(t)
	n.fixe.Store(reponseA(0, false, "192.0.2.9"))
	inscrireEtConfirmer(t, r, n)

	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	c := r.etat.Candidats[n.adresse()]
	if c == nil || len(c.Doutes) != 3 || c.SondesOK != 0 {
		r.mu.Unlock()
		t.Fatalf("doutes mal comptés : %+v", c)
	}
	if len(r.etat.Admis) != 0 {
		r.mu.Unlock()
		t.Fatal("candidat admis malgré les doutes")
	}
	r.mu.Unlock()

	r.cfg.DoutesMax = 3
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.etat.Candidats[n.adresse()]; ok {
		t.Fatal("candidat toujours présent après N domaines distincts")
	}
}

// Un nœud admis qui accumule N doutes non signés sur des domaines distincts
// est évincé, sans attendre un mensonge signé.
func TestDouteuxEvinceUnAdmis(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}

	r.cfg.Reference = nouveauFauxReferenceAvec(t, reponseA(0, false, "192.0.2.1"))
	r.cfg.Domaines = []string{"un.test", "deux.test", "trois.test"}
	r.cfg.DomainesParPasse = 3
	r.cfg.DoutesMax = 3
	n.fixe.Store(reponseA(0, false, "192.0.2.9"))
	change, err := r.passe()
	if err != nil || !change {
		t.Fatalf("éviction des doutes : change=%v err=%v", change, err)
	}
	e := r.instantane()
	if _, ok := e.Admis[n.adresse()]; ok {
		t.Fatal("nœud douteux toujours admis")
	}
	if _, ok := e.Evinces[n.adresse()]; !ok {
		t.Fatal("nœud douteux non évincé")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAnalyserProxy(t *testing.T) {
	circuit := "circuit-jetable"
	bloc := []byte{10, 0, 0, 1, 10, 0, 0, 2, 0x1f, 0x90, 0, 80}
	bloc = append(bloc, 0x05, 0, byte(len(circuit)))
	bloc = append(bloc, circuit...)
	enTete := append([]byte(nil), signatureProxy...)
	enTete = append(enTete, 0x21, 0x11, byte(len(bloc)>>8), byte(len(bloc)))
	enTete = append(enTete, bloc...)

	source, lu, err := analyserProxy(bufio.NewReader(bytes.NewReader(enTete)))
	if err != nil {
		t.Fatal(err)
	}
	if lu != circuit {
		t.Fatalf("circuit = %q", lu)
	}
	tcp, ok := source.(*net.TCPAddr)
	if !ok || !tcp.IP.Equal(net.IPv4(10, 0, 0, 1)) || tcp.Port != 8080 {
		t.Fatalf("source = %#v", source)
	}

	// Sans en-tête (healthcheck local), aucune erreur et aucun circuit.
	source, lu, err = analyserProxy(bufio.NewReader(strings.NewReader("GET /etat HTTP/1.1\r\n\r\n")))
	if err != nil || source != nil || lu != "" {
		t.Fatalf("sans en-tête : source=%v circuit=%q err=%v", source, lu, err)
	}
}

func TestRequeteDNS(t *testing.T) {
	q, err := requeteA("exemple.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(q) < 12 || q[12] != 7 {
		t.Fatalf("requête mal formée : %x", q)
	}
	if _, err := lireEntete(reponseFactice(0, true)); err != nil {
		t.Fatal(err)
	}
	if _, err := lireEntete(reponseFactice(2, false)); err != nil {
		t.Fatal(err)
	}
	res, _ := lireEntete(reponseFactice(2, false))
	if res.Rcode != 2 || res.AD {
		t.Fatalf("en-tête mal lu : %+v", res)
	}
	_ = base64.RawURLEncoding
}

// Relecture Claude du 23/11 : /etat est public ; le contact d'un bénévole et
// le défi d'un candidat n'y figurent jamais (l'ancien test ne regardait l'état
// qu'après admission, quand il n'y avait plus aucun candidat).
func TestEtatPublicSansContactNiDefi(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	c, err := r.inscrire(n.adresse(), "benevole@exemple.invalid", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(r.routes())
	defer s.Close()
	rep, err := http.Get(s.URL + "/etat")
	if err != nil {
		t.Fatal(err)
	}
	brut, _ := io.ReadAll(rep.Body)
	rep.Body.Close()
	texte := string(brut)
	if !strings.Contains(texte, n.adresse()) {
		t.Fatalf("candidat absent de l'état : %s", texte)
	}
	if strings.Contains(texte, "benevole@exemple.invalid") || strings.Contains(texte, c.Defi) {
		t.Fatalf("l'état public expose le contact ou le défi : %s", texte)
	}
	// L'état interne, lui, garde le contact (pour joindre le bénévole).
	r.mu.Lock()
	garde := r.etat.Candidats[n.adresse()].Contact
	r.mu.Unlock()
	if garde != "benevole@exemple.invalid" {
		t.Fatalf("contact perdu dans l'état interne : %q", garde)
	}
}

// Relecture du 24/11, point 5a : rappeler confirmer ne doit jamais remettre à zéro
// le compte à rebours de la quarantaine (ici une vraie durée, pas une nanoseconde).
func TestConfirmerRejoueNeRepoussePasLaQuarantaine(t *testing.T) {
	r, _, _ := registreDeTest(t)
	horloge := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	r.cfg.Maintenant = func() time.Time { return horloge }
	r.cfg.Quarantaine = 72 * time.Hour
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	debut := r.etat.Candidats[n.adresse()].Depuis
	horloge = horloge.Add(48 * time.Hour)
	if _, err := r.confirmer(n.adresse()); err != nil {
		t.Fatalf("seconde confirmation : %v", err)
	}
	if got := r.etat.Candidats[n.adresse()].Depuis; !got.Equal(debut) {
		t.Fatalf("Depuis remis à %v (attendu %v) : admission repoussée par un tiers", got, debut)
	}
	if r.etat.Candidats[n.adresse()].Defi != "" {
		t.Fatal("défi conservé après confirmation")
	}
}

// Relecture du 24/11, réouverture point 5a : appeler inscrire sur un candidat
// confirmé doit être refusé sans modifier Depuis ni supprimer le candidat.
// Pour un candidat non encore confirmé, le défi existant et Depuis doivent être conservés.
func TestInscriptionSurCandidatConfirmeRefuseeEtDepuisInchange(t *testing.T) {
	r, _, _ := registreDeTest(t)
	horloge := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	r.cfg.Maintenant = func() time.Time { return horloge }
	r.cfg.Quarantaine = 72 * time.Hour

	// 1. Inscription et confirmation d'un premier nœud.
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	debut := r.etat.Candidats[n.adresse()].Depuis

	// 48 heures plus tard, un tiers tente de réinscrire l'adresse confirmée.
	horloge = horloge.Add(48 * time.Hour)
	if _, err := r.inscrire(n.adresse(), "tiers@exemple.invalid", "127.0.0.2"); err == nil {
		t.Fatal("réinscription d'un candidat confirmé acceptée")
	}

	c := r.etat.Candidats[n.adresse()]
	if c == nil {
		t.Fatal("candidat confirmé effacé par la réinscription")
	}
	if !c.Confirme {
		t.Fatal("candidat confirmé redevenu non confirmé")
	}
	if got := c.Depuis; !got.Equal(debut) {
		t.Fatalf("Depuis modifié : %v (attendu %v)", got, debut)
	}

	// 2. Pour un candidat non encore confirmé, réinscrire conserve le défi existant.
	n2 := nouveauFauxNoeud(t)
	c2, err := r.inscrire(n2.adresse(), "contact-original", "127.0.0.3")
	if err != nil {
		t.Fatalf("première inscription n2 : %v", err)
	}
	defi2 := c2.Defi
	depuis2 := c2.Depuis

	horloge = horloge.Add(1 * time.Hour)
	c2Bis, err := r.inscrire(n2.adresse(), "tiers@exemple.invalid", "127.0.0.4")
	if err != nil {
		t.Fatalf("seconde inscription n2 : %v", err)
	}
	if c2Bis.Defi != defi2 {
		t.Fatalf("défi modifié pour candidat non confirmé : %q (attendu %q)", c2Bis.Defi, defi2)
	}
	if !c2Bis.Depuis.Equal(depuis2) {
		t.Fatalf("Depuis modifié pour candidat non confirmé : %v (attendu %v)", c2Bis.Depuis, depuis2)
	}
	if r.etat.Candidats[n2.adresse()].Defi != defi2 {
		t.Fatalf("défi en base modifié pour candidat non confirmé : %q (attendu %q)", r.etat.Candidats[n2.adresse()].Defi, defi2)
	}
}

// Point 5b-c : une seule grammaire, et une seule écriture par cible.
func TestNormalisationAdresses(t *testing.T) {
	r, _, _ := registreDeTest(t)
	onion := strings.Repeat("a", 56) + ".onion"
	if a, ok := r.normaliser("  " + strings.ToUpper(onion) + " "); !ok || a != onion {
		t.Fatalf("onion non normalisée : %q %v", a, ok)
	}
	if a, ok := r.normaliser("localhost:080"); !ok || a != "127.0.0.1:80" {
		t.Fatalf("adresse locale non canonique : %q %v", a, ok)
	}
	r.cfg.AdressesLocales = false
	for _, mauvaise := range []string{"127.0.0.1:80", "10.0.0.1:80", "exemple.test:80", onion + ":80"} {
		if _, ok := r.normaliser(mauvaise); ok {
			t.Fatalf("%q accepté hors des bancs de test", mauvaise)
		}
	}
}

// Mission 28, point 3 : la référence DNSSEC du contrôleur est injoignable.
// La faute est imputable au contrôleur : la passe est abandonnée et AUCUN
// compteur du bénévole ne bouge (ni échec, ni date du dernier succès).
func TestReferenceInjoignableNAllereAucunCompteur(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	avant, ok := r.instantane().Admis[n.adresse()]
	if !ok {
		t.Fatal("nœud honnête non admis")
	}

	// La référence ne répond plus : port fermé, échec immédiat.
	r.cfg.Reference = "127.0.0.1:1"
	if _, err := r.passe(); err == nil {
		t.Fatal("passe sans référence : aucune erreur")
	}
	apres, ok := r.instantane().Admis[n.adresse()]
	if !ok {
		t.Fatal("nœud évincé alors que la faute vient du contrôleur")
	}
	if apres.SondesKO != avant.SondesKO || apres.SuiteKO != avant.SuiteKO ||
		apres.SondesOK != avant.SondesOK || !apres.DernierOK.Equal(avant.DernierOK) {
		t.Fatalf("compteurs modifiés par une panne de la référence : avant %+v, après %+v", avant, apres)
	}
}

// Mission 103 : la référence DNSSEC du contrôleur répond SERVFAIL (RCODE 2)
// sur un nom attendu signé (horloge fausse, ancre périmée, panne locale).
// La faute est imputable au contrôleur : la passe est abandonnée et AUCUN
// compteur du bénévole ne bouge (pas d'éviction du pool, pas de suppression
// des candidats).
func TestReferenceServfailSurNomSigneAbandonnePasseEtNAltereAucunCompteur(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	avant, ok := r.instantane().Admis[n.adresse()]
	if !ok {
		t.Fatal("nœud honnête non admis")
	}

	// Un second nœud en cours de quarantaine (candidat).
	n2 := nouveauFauxNoeud(t)
	candidat, err := r.inscrire(n2.adresse(), "", "127.0.0.2")
	if err != nil {
		t.Fatal(err)
	}

	// La référence répond mais renvoie SERVFAIL (RCODE 2) sur un nom signé.
	r.cfg.Reference = nouveauFauxReferenceAvec(t, reponseFactice(2, false))
	if _, err := r.passe(); !errors.Is(err, errReference) {
		t.Fatalf("passe avec référence SERVFAIL : err attendue %v, eu %v", errReference, err)
	}
	apres, ok := r.instantane().Admis[n.adresse()]
	if !ok {
		t.Fatal("nœud évincé alors que la faute vient de la référence du contrôleur")
	}
	if apres.SondesKO != avant.SondesKO || apres.SuiteKO != avant.SuiteKO ||
		apres.SondesOK != avant.SondesOK || !apres.DernierOK.Equal(avant.DernierOK) {
		t.Fatalf("compteurs modifiés par une panne SERVFAIL de la référence : avant %+v, après %+v", avant, apres)
	}
	// Le candidat ne doit pas être supprimé.
	if _, ok := r.instantane().Candidats[candidat.Adresse]; !ok {
		t.Fatal("candidat supprimé lors d'une panne SERVFAIL de la référence")
	}
}

// Mission 103 : un SERVFAIL passager côté nœud (charge temporaire, coupure amont)
// est une indisponibilité (errIndisponible), pas un mensonge DNSSEC (errMensonge).
// Il ne doit pas provoquer une éviction immédiate (EchecsMax=1).
func TestNoeudServfailPassagerEstIndisponibleEtNonMensonge(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.instantane().Admis[n.adresse()]; !ok {
		t.Fatal("nœud honnête non admis")
	}

	// Le nœud renvoie temporairement SERVFAIL (RCODE 2).
	n.fixe.Store(reponseFactice(2, false))
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	e := r.instantane()
	if _, ok := e.Admis[n.adresse()]; !ok {
		t.Fatal("nœud évincé immédiatement après un seul SERVFAIL passager")
	}
	if _, ok := e.Evinces[n.adresse()]; ok {
		t.Fatal("nœud placé dans les évincés pour un SERVFAIL")
	}
	a := e.Admis[n.adresse()]
	if a.SuiteKO != 1 || a.SondesKO != 1 {
		t.Fatalf("compteurs d'indisponibilité inattendus : %+v", a)
	}
}

// Mission 28, point 3 : les échecs consécutifs se remettent à zéro après un
// succès, et IndispoMax évince un nœud durablement injoignable (le compteur
// historique SondesKO, lui, reste pour la disponibilité publiée).
func TestIndisponibilitesConsecutivesPuisEviction(t *testing.T) {
	r, _, _ := registreDeTest(t) // IndispoMax = 2
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}

	// Réponse inexploitable : le nœud est indisponible, pas le contrôleur.
	n.fixe.Store([]byte("pas un message DNS"))
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	a, ok := r.instantane().Admis[n.adresse()]
	if !ok {
		t.Fatal("nœud évincé après un seul échec alors que IndispoMax vaut 2")
	}
	if a.SuiteKO != 1 || a.SondesKO != 1 {
		t.Fatalf("échec non compté : %+v", a)
	}

	// Un succès remet les échecs consécutifs à zéro, sans effacer l'historique.
	n.fixe.Store(reponseFactice(0, true))
	if _, err := r.passe(); err != nil {
		t.Fatal(err)
	}
	a, ok = r.instantane().Admis[n.adresse()]
	if !ok {
		t.Fatal("nœud évincé après un succès")
	}
	if a.SuiteKO != 0 {
		t.Fatalf("échecs consécutifs non remis à zéro : %+v", a)
	}
	if a.SondesKO != 1 {
		t.Fatalf("historique d'échecs effacé : %+v", a)
	}

	// Deux échecs consécutifs : éviction et pool mis à jour.
	n.fixe.Store([]byte("pas un message DNS"))
	for i := 0; i < 2; i++ {
		if _, err := r.passe(); err != nil {
			t.Fatal(err)
		}
	}
	e := r.instantane()
	if _, ok := e.Admis[n.adresse()]; ok {
		t.Fatal("nœud injoignable toujours admis après IndispoMax")
	}
	if _, ok := e.Evinces[n.adresse()]; !ok {
		t.Fatal("nœud injoignable non conservé comme évincé")
	}
}

// Mission 28, point 3 : le quota journalier se décompte à la confirmation.
// Une inscription non confirmée ne consomme rien ; la confirmation qui dépasse
// le quota est refusée.
func TestQuotaJournalierALaConfirmation(t *testing.T) {
	r, _, _ := registreDeTest(t)
	r.cfg.MaxInscriptionsJour = 1

	n1 := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n1)
	if e := r.instantane(); e.TotalJour != 1 {
		t.Fatalf("quota non décompté à la confirmation : %d", e.TotalJour)
	}

	// Une inscription non confirmée ne consomme pas le quota.
	n2 := nouveauFauxNoeud(t)
	c2, err := r.inscrire(n2.adresse(), "", "127.0.0.2")
	if err != nil {
		t.Fatalf("inscription refusée alors que le quota n'est décompté qu'à la confirmation : %v", err)
	}
	if e := r.instantane(); e.TotalJour != 1 {
		t.Fatalf("quota décompté à l'inscription : %d", e.TotalJour)
	}
	n2.defi.Store(c2.Defi)
	if _, err := r.confirmer(c2.Adresse); err == nil {
		t.Fatal("confirmation acceptée au-delà du quota journalier")
	}
}

// Mission 28, point 3 : rétention. Les candidats non confirmés anciens et les
// évincés anciens sont purgés ; les confirmés et les récents restent.
func TestRetentionPurgeCandidatsEtEvinces(t *testing.T) {
	r, _, _ := registreDeTest(t)
	r.cfg.RetentionCandidats = time.Hour
	r.cfg.RetentionEvinces = time.Hour
	maintenant := time.Now().UTC()
	ancien := maintenant.Add(-2 * time.Hour)

	r.etat.Candidats["127.0.0.1:1"] = &candidat{Adresse: "127.0.0.1:1", Depuis: ancien}
	r.etat.Candidats["127.0.0.1:2"] = &candidat{Adresse: "127.0.0.1:2", Depuis: ancien, Confirme: true}
	r.etat.Candidats["127.0.0.1:3"] = &candidat{Adresse: "127.0.0.1:3", Depuis: maintenant}
	r.etat.Evinces["127.0.0.1:4"] = ancien
	r.etat.Evinces["127.0.0.1:5"] = maintenant

	r.changerJour(maintenant)

	e := r.instantane()
	if _, ok := e.Candidats["127.0.0.1:1"]; ok {
		t.Fatal("candidat non confirmé ancien non purgé")
	}
	if _, ok := e.Candidats["127.0.0.1:2"]; !ok {
		t.Fatal("candidat confirmé purgé")
	}
	if _, ok := e.Candidats["127.0.0.1:3"]; !ok {
		t.Fatal("candidat récent purgé")
	}
	if _, ok := e.Evinces["127.0.0.1:4"]; ok {
		t.Fatal("évincé ancien non purgé")
	}
	if _, ok := e.Evinces["127.0.0.1:5"]; !ok {
		t.Fatal("évincé récent purgé")
	}
}

// Mission 28 / Mission 104 : chaque sonde utilise un identifiant DNS aléatoire
// posé sur le câble, que le nœud ne peut pas anticiper, et qui doit correspondre
// à la mesure.
func TestSondeIdentifiantDNSAleatoire(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	vus := map[uint16]bool{}
	vusCable := map[uint16]bool{}
	for i := 0; i < 8; i++ {
		_, mesures, err := r.sonderAvecMesures(n.adresse(), []string{"exemple.test"})
		if err != nil {
			t.Fatal(err)
		}
		if len(mesures) != 1 || mesures[0].DnsID == 0 {
			t.Fatalf("identifiant DNS absent de la mesure : %+v", mesures)
		}
		vus[mesures[0].DnsID] = true
		cableID := n.dernierIDRecu()
		if cableID == 0 {
			t.Fatalf("identifiant DNS posé sur le câble est nul : %d", cableID)
		}
		if cableID != mesures[0].DnsID {
			t.Fatalf("identifiant DNS sur le câble (%d) ne correspond pas à la mesure (%d)", cableID, mesures[0].DnsID)
		}
		vusCable[cableID] = true
	}
	if len(vus) < 2 || len(vusCable) < 2 {
		t.Fatal("identifiant DNS identique à chaque sonde")
	}
}

// Mission 104 : si le nœud renvoie une réponse avec l'identifiant 0 (alors que la sonde
// a tiré et envoyé un identifiant DNS non nul), la sonde doit rejeter la réponse.
func TestSondeReponseIdentifiantZeroRejeteeQuandDnsIDNonNul(t *testing.T) {
	r, _, _ := registreDeTest(t)
	n := nouveauFauxNoeud(t)
	inscrireEtConfirmer(t, r, n)
	// On force le nœud à renvoyer un ID fixe strict égal à 0
	n.fixe.Store(reponseFacticeAvecID(0, 0, true))
	n.idStricte.Store(true)
	_, mesures, err := r.sonderAvecMesures(n.adresse(), []string{"exemple.test"})
	if len(mesures) == 0 {
		t.Fatal("aucune mesure enregistrée")
	}
	if err == nil {
		t.Fatalf("réponse avec ID=0 acceptée alors que la mesure attendait ID=%d", mesures[0].DnsID)
	}
	if mesures[0].Correct {
		t.Fatal("mesure marquée correcte malgré une réponse avec ID=0 au lieu du DnsID tiré")
	}
}

// Mission agy 108 : limitation de débit sur /inscription/confirmer par source et par adresse,
// et plafond global du nombre de candidats non confirmés.
func TestLimitesConfirmationEtPlafondCandidats(t *testing.T) {
	r, _, _ := registreDeTest(t)
	horloge := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	r.cfg.Maintenant = func() time.Time { return horloge }
	r.cfg.MaxParIP = 200

	// 1. Limite sur /inscription/confirmer par adresse et par source (une tentative par minute)
	n1 := nouveauFauxNoeud(t)
	c1, err := r.inscrire(n1.adresse(), "", "127.0.0.1")
	if err != nil {
		t.Fatalf("inscription n1: %v", err)
	}

	routes := r.routes()

	postConfirmer := func(adresse, circuit string) (int, string) {
		corps, _ := json.Marshal(map[string]string{"adresse_instance": adresse})
		req := httptest.NewRequest(http.MethodPost, "/inscription/confirmer", bytes.NewReader(corps))
		if circuit != "" {
			req = req.WithContext(context.WithValue(req.Context(), cleCircuit, circuit))
		}
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Première tentative : défi absent, nœud contacté, 422
	code, rep := postConfirmer(c1.Adresse, "circuit-a")
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("attendu 422 premier essai, obtenu %d (%s)", code, rep)
	}
	if n1.appelsDefi.Load() != 1 {
		t.Fatalf("attendu 1 appel sortant, obtenu %d", n1.appelsDefi.Load())
	}

	// Deuxième tentative immédiate (même adresse, même source) : doit être rejetée en 429 SANS requête sortante
	code, rep = postConfirmer(c1.Adresse, "circuit-a")
	if code != http.StatusTooManyRequests {
		t.Fatalf("attendu 429 deuxième essai immédiat, obtenu %d (%s)", code, rep)
	}
	if n1.appelsDefi.Load() != 1 {
		t.Fatalf("requête sortante émise lors du rejet de débit (appels=%d)", n1.appelsDefi.Load())
	}

	// Troisième tentative immédiate (même adresse, autre source circuit-b) : bloquée par adresse
	code, rep = postConfirmer(c1.Adresse, "circuit-b")
	if code != http.StatusTooManyRequests {
		t.Fatalf("attendu 429 tentative par autre circuit pour même adresse, obtenu %d (%s)", code, rep)
	}
	if n1.appelsDefi.Load() != 1 {
		t.Fatalf("requête sortante émise lors du rejet par adresse (appels=%d)", n1.appelsDefi.Load())
	}

	// Quatrième tentative immédiate (autre adresse c2, même source circuit-a) : bloquée par source
	n2 := nouveauFauxNoeud(t)
	c2, err := r.inscrire(n2.adresse(), "", "127.0.0.1")
	if err != nil {
		t.Fatalf("inscription n2: %v", err)
	}
	code, rep = postConfirmer(c2.Adresse, "circuit-a")
	if code != http.StatusTooManyRequests {
		t.Fatalf("attendu 429 tentative depuis même circuit pour autre adresse, obtenu %d (%s)", code, rep)
	}
	if n2.appelsDefi.Load() != 0 {
		t.Fatalf("requête sortante émise vers n2 lors du rejet par source (appels=%d)", n2.appelsDefi.Load())
	}

	// Après expiration du délai (1 minute) : tentative à nouveau autorisée
	horloge = horloge.Add(time.Minute + time.Second)
	code, _ = postConfirmer(c1.Adresse, "circuit-a")
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("attendu 422 après expiration du délai, obtenu %d", code)
	}
	if n1.appelsDefi.Load() != 2 {
		t.Fatalf("attendu 2 appels sortants au total vers n1, obtenu %d", n1.appelsDefi.Load())
	}

	// 2. Plafond global du nombre de candidats non confirmés (défaut = 100)
	// Actuellement deux candidats non confirmés : c1 et c2.
	// On en remplit jusqu'au plafond de 100.
	for i := 3; i <= 100; i++ {
		addr := fmt.Sprintf("127.0.0.1:%d", 20000+i)
		if _, err := r.inscrire(addr, "", "127.0.0.1"); err != nil {
			t.Fatalf("inscription candidat %d : %v", i, err)
		}
	}
	// Le 101e candidat non confirmé doit être rejeté par le plafond
	addrDepassement := "127.0.0.1:39999"
	if _, err := r.inscrire(addrDepassement, "", "127.0.0.1"); err == nil {
		t.Fatal("inscription du 101e candidat non confirmé acceptée sans plafond")
	}

	// Confirmation d'un candidat (n1) : le nombre de non confirmés passe à 99
	n1.defi.Store(c1.Defi)
	horloge = horloge.Add(time.Minute + time.Second)
	code, rep = postConfirmer(c1.Adresse, "circuit-a")
	if code != http.StatusOK {
		t.Fatalf("confirmation n1 attendue 200, obtenu %d (%s)", code, rep)
	}

	// Maintenant une nouvelle inscription doit pouvoir prendre la place libérée
	if _, err := r.inscrire(addrDepassement, "", "127.0.0.1"); err != nil {
		t.Fatalf("inscription après confirmation d'un candidat refusée : %v", err)
	}
}

// Mission 111 (Constat 12) : plafond d'admis au registre (10 par défaut)
// et file d'attente FIFO au-delà pour protéger la publication Onionbalance.
func TestPlafondAdmisEtFileAttente(t *testing.T) {
	dir := t.TempDir()
	reference := nouveauFauxReference(t)
	cfg := config{
		AdressesLocales:     true,
		Quarantaine:         time.Microsecond,
		SondesMin:           1,
		EchecsMax:           1,
		IndispoMax:          2,
		MaxInscriptionsJour: 20,
		MaxParIP:            20,
		Reference:           reference,
		Domaines:            []string{"exemple.test"},
		Client:              &http.Client{Timeout: 2 * time.Second},
	}
	r, err := nouveauRegistre(filepath.Join(dir, "registre.json"), filepath.Join(dir, "communaute.txt"), cfg)
	if err != nil {
		t.Fatal(err)
	}

	noeuds := make([]*fauxNoeud, 11)
	for i := range noeuds {
		noeuds[i] = nouveauFauxNoeud(t)
		c, err := r.inscrire(noeuds[i].adresse(), "", "127.0.0.1")
		if err != nil {
			t.Fatalf("inscription %d: %v", i, err)
		}
		noeuds[i].defi.Store(c.Defi)
		if _, err := r.confirmer(c.Adresse); err != nil {
			t.Fatalf("confirmation %d: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond)
	}

	change, err := r.passe()
	if err != nil || !change {
		t.Fatalf("passe : change=%v err=%v", change, err)
	}

	etat := r.instantane()
	if len(etat.Admis) > 10 {
		t.Fatalf("plafond dépassé : %d admis (attendu au plus 10)", len(etat.Admis))
	}
	if len(etat.Admis) != 10 {
		t.Fatalf("admis attendus 10, obtenu %d", len(etat.Admis))
	}
	if len(etat.Candidats) != 1 {
		t.Fatalf("candidat en file d'attente attendu 1, obtenu %d", len(etat.Candidats))
	}

	if _, ok := etat.Candidats[noeuds[10].adresse()]; !ok {
		t.Fatalf("le 11e nœud %s devrait être en file d'attente", noeuds[10].adresse())
	}

	poolBrut, err := os.ReadFile(filepath.Join(dir, "communaute.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(poolBrut), noeuds[10].adresse()) {
		t.Fatalf("le pool communauté ne doit pas contenir le 11e nœud en attente : %s", poolBrut)
	}

	// Éviction d'un admis : le nœud en file d'attente doit être promu
	premierAdmis := noeuds[0].adresse()
	noeuds[0].menteur.Store(true)
	change, err = r.passe()
	if err != nil || !change {
		t.Fatalf("passe après éviction : change=%v err=%v", change, err)
	}

	etatApres := r.instantane()
	if len(etatApres.Admis) != 10 {
		t.Fatalf("admis après promotion attendus 10, obtenu %d", len(etatApres.Admis))
	}
	if _, ok := etatApres.Admis[premierAdmis]; ok {
		t.Fatalf("le menteur %s n'a pas été évincé", premierAdmis)
	}
	if _, ok := etatApres.Admis[noeuds[10].adresse()]; !ok {
		t.Fatalf("le 11e nœud %s aurait dû être promu de la file d'attente", noeuds[10].adresse())
	}
	if len(etatApres.Candidats) != 0 {
		t.Fatalf("file d'attente devrait être vide, reste %d", len(etatApres.Candidats))
	}

	poolApres, err := os.ReadFile(filepath.Join(dir, "communaute.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(poolApres), noeuds[10].adresse()) {
		t.Fatalf("le pool communauté doit contenir le nœud promu : %s", poolApres)
	}
	if strings.Contains(string(poolApres), premierAdmis) {
		t.Fatalf("le pool communauté ne doit plus contenir le menteur : %s", poolApres)
	}

	// Vérification avec plafond configurable (MaxAdmis = 2)
	cfg2 := config{
		AdressesLocales:     true,
		Quarantaine:         time.Microsecond,
		SondesMin:           1,
		EchecsMax:           1,
		IndispoMax:          2,
		MaxInscriptionsJour: 10,
		MaxParIP:            10,
		MaxAdmis:            2,
		Reference:           reference,
		Domaines:            []string{"exemple.test"},
		Client:              &http.Client{Timeout: 2 * time.Second},
	}
	r2, err := nouveauRegistre(filepath.Join(dir, "reg2.json"), filepath.Join(dir, "pool2.txt"), cfg2)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		n := nouveauFauxNoeud(t)
		c, err := r2.inscrire(n.adresse(), "", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		n.defi.Store(c.Defi)
		if _, err := r2.confirmer(c.Adresse); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r2.passe(); err != nil {
		t.Fatal(err)
	}
	e2 := r2.instantane()
	if len(e2.Admis) != 2 || len(e2.Candidats) != 1 {
		t.Fatalf("MaxAdmis=2: attendu 2 admis et 1 candidat, obtenu %d admis et %d candidats", len(e2.Admis), len(e2.Candidats))
	}
}
