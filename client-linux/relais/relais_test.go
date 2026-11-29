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
)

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
