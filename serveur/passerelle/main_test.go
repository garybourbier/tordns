package main

import (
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
