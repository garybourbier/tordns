package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestCircuitDepuisEntete(t *testing.T) {
	cas := []struct {
		valeur  string
		attendu uint32
		ok      bool
	}{
		// Tor place l'identifiant de circuit sur les 32 derniers bits.
		{"fc00:dead:beef:4dad::1:2", 0x00010002, true},
		{"fc00:dead:beef:4dad:0:0:ffff:ffff", 0xffffffff, true},
		{"127.0.0.1", 0x7f000001, true},
		{"", 0, false},
		{"pas-une-ip", 0, false},
	}
	for _, c := range cas {
		got, ok := circuitDepuisEntete(c.valeur)
		if ok != c.ok || (ok && got != c.attendu) {
			t.Errorf("circuitDepuisEntete(%q) = (%#x, %v), attendu (%#x, %v)", c.valeur, got, ok, c.attendu, c.ok)
		}
	}
}

func TestLimiteurCircuitsIsoleLesCircuits(t *testing.T) {
	l := nouveauLimiteurCircuits(1, 2, 16, time.Minute)
	if !l.autoriser(1) || !l.autoriser(1) {
		t.Fatal("les deux premiers jetons du circuit 1 devraient passer")
	}
	if l.autoriser(1) {
		t.Fatal("le troisième appel du circuit 1 devrait être refusé (rafale 2)")
	}
	if !l.autoriser(2) {
		t.Fatal("le circuit 2 ne doit pas être pénalisé par le circuit 1")
	}
}

func TestLimiteurCircuitsTableBornee(t *testing.T) {
	// Table bornée à 2 entrées : les deux premiers circuits sont admis.
	l := nouveauLimiteurCircuits(1, 2, 2, time.Minute)
	if !l.autoriser(1) || !l.autoriser(2) {
		t.Fatal("les deux premiers circuits devraient être admis")
	}

	// Circuit 1 actif plus récemment que le circuit 2.
	time.Sleep(10 * time.Millisecond)
	if !l.autoriser(1) {
		t.Fatal("le circuit 1 devrait être autorisé")
	}

	// Table pleine (2/2) sans entrées expirées (TTL 1m).
	// Un nouveau venu (circuit 3) ne doit pas être refusé (déni de service) :
	// il doit être admis en évincant l'entrée la moins récemment active (LRU = circuit 2).
	if !l.autoriser(3) {
		t.Fatal("un nouveau circuit doit être admis même quand la table est pleine (éviction LRU)")
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.seaux) > 2 {
		t.Fatalf("la taille de la table (%d) ne doit pas dépasser le maximum (2)", len(l.seaux))
	}
	if _, ok := l.seaux[1]; !ok {
		t.Fatal("le circuit 1 actif récemment aurait dû être conservé")
	}
	if _, ok := l.seaux[2]; ok {
		t.Fatal("le circuit 2 (le moins récemment actif) aurait dû être évincé")
	}
	if _, ok := l.seaux[3]; !ok {
		t.Fatal("le nouveau circuit 3 doit être présent dans la table")
	}
}

func TestLimiteurCircuitsBorneEnCours(t *testing.T) {
	// Débit large (100 req/s, rafale 100), mais limité à 4 requêtes simultanées.
	l := nouveauLimiteurCircuits(100, 100, 16, time.Minute, 4)
	for i := 0; i < 4; i++ {
		if !l.autoriser(1) {
			t.Fatalf("requête %d du circuit 1 aurait dû être acceptée", i+1)
		}
	}
	// La 5e requête en cours doit être refusée bien que le seau contienne assez de jetons.
	if l.autoriser(1) {
		t.Fatal("la 5e requête simultanée du circuit 1 aurait dû être refusée par le plafond en cours")
	}
	// Un autre circuit (circuit 2) ne doit pas être bloqué par le circuit 1.
	if !l.autoriser(2) {
		t.Fatal("le circuit 2 devrait être accepté indépendamment du circuit 1")
	}
	// Libération d'une place pour le circuit 1.
	l.liberer(1)
	if !l.autoriser(1) {
		t.Fatal("après libération, une nouvelle requête du circuit 1 aurait dû être acceptée")
	}
}

func TestIsolationCircuitLentHandler(t *testing.T) {
	// Résolveur amont fictif qui ne répond pas (simule autorité lente/muette)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	r := &resolveur{
		adresse: pc.LocalAddr().String(),
		delai:   300 * time.Millisecond,
	}
	limiteur := nouveauLimiteur(100, 100)
	// Limite par circuit = 2, plafond global = 4
	circuits := nouveauLimiteurCircuits(100, 100, 16, time.Minute, 2)
	concurrence := make(chan struct{}, 4)

	mux := nouveauMux(r, limiteur, circuits, concurrence)

	dnsMsg, err := messageRequete("example.com", 1)
	if err != nil {
		t.Fatal(err)
	}

	creerRequete := func(circuit string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(dnsMsg))
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("X-TorDNS-Circuit", circuit)
		return req
	}

	// Lancer 2 requêtes en parallèle sur le circuit 1
	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, creerRequete("127.0.0.1"))
			if w.Code != http.StatusBadGateway && w.Code != http.StatusOK {
				t.Errorf("attendu 502/200, reçu %d", w.Code)
			}
		}()
	}

	// Laisser le temps aux deux requêtes de s'engager
	time.Sleep(30 * time.Millisecond)

	// La 3e requête sur le circuit 1 doit recevoir 429 (trop de requêtes en cours pour ce circuit)
	w3 := httptest.NewRecorder()
	mux.ServeHTTP(w3, creerRequete("127.0.0.1"))
	if w3.Code != http.StatusTooManyRequests {
		t.Fatalf("la 3e requête du circuit 1 aurait dû recevoir 429, reçu %d", w3.Code)
	}

	// Le circuit 2 ne doit pas être bloqué (les 4 places globales ne sont pas occupées)
	wAutre := httptest.NewRecorder()
	mux.ServeHTTP(wAutre, creerRequete("127.0.0.2"))
	if wAutre.Code == http.StatusTooManyRequests {
		t.Fatalf("le circuit 2 a reçu 429 : le circuit 1 a saturé tout le parallélisme !")
	}

	wg.Wait()
}

func TestDelaiAmontInferieurAWriteTimeout(t *testing.T) {
	delaiAmont := time.Duration(envNombre("DELAI_AMONT_S", 4)) * time.Second
	writeTimeout := 10 * time.Second
	if 2*delaiAmont >= writeTimeout {
		t.Fatalf("pire cas amont (%v) >= WriteTimeout (%v)", 2*delaiAmont, writeTimeout)
	}
}
