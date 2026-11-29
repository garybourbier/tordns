package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ecrire(t *testing.T, chemin, contenu string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(chemin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chemin, []byte(contenu), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEtatSansDonnees(t *testing.T) {
	donnees := t.TempDir()
	code := t.TempDir()

	e := construire(donnees, code)
	if e.Logiciel != "TorDNS" {
		t.Fatalf("logiciel %q", e.Logiciel)
	}
	if e.Version != "inconnue" {
		t.Fatalf("version %q, attendu inconnue", e.Version)
	}
	if e.Adresse != "en préparation" {
		t.Fatalf("adresse %q", e.Adresse)
	}
	if e.Inscription != "absente" {
		t.Fatalf("inscription %q, attendu absente", e.Inscription)
	}
	if e.PremierBoot {
		t.Fatal("premier démarrage annoncé terminé sans marqueur")
	}
}

func TestEtatComplet(t *testing.T) {
	donnees := t.TempDir()
	code := t.TempDir()

	ecrire(t, filepath.Join(code, "noeud", "VERSION"), "0.8.0\n")
	ecrire(t, filepath.Join(donnees, "tor", "hs", "hostname"),
		"exempleexempleexempleexempleexempleexempleexempleexemple.onion\n")
	ecrire(t, filepath.Join(donnees, "premier-demarrage.ok"), "")
	ecrire(t, filepath.Join(donnees, "registre.json"),
		`{"adresse":"exemple.onion","etat":"quarantaine"}`)
	ecrire(t, filepath.Join(donnees, "maj-etat.json"), `{"version":"0.8.1"}`)

	e := construire(donnees, code)
	if e.Version != "0.8.0" {
		t.Fatalf("version %q", e.Version)
	}
	if e.Adresse != "exempleexempleexempleexempleexempleexempleexempleexemple.onion" {
		t.Fatalf("adresse %q", e.Adresse)
	}
	if e.Inscription != "quarantaine" {
		t.Fatalf("inscription %q", e.Inscription)
	}
	if !e.PremierBoot {
		t.Fatal("marqueur de premier démarrage ignoré")
	}
	if e.MiseAJour != "version 0.8.1 disponible" {
		t.Fatalf("mises à jour %q", e.MiseAJour)
	}

	// Le JSON doit rester court et ne contenir aucun nom de requête.
	brut, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(brut) > 512 {
		t.Fatalf("état de %d octets, trop bavard", len(brut))
	}
}

func TestRegistreIllisible(t *testing.T) {
	donnees := t.TempDir()
	ecrire(t, filepath.Join(donnees, "registre.json"), "pas du json")
	if e := construire(donnees, t.TempDir()); e.Inscription != "absente" {
		t.Fatalf("inscription %q, attendu absente", e.Inscription)
	}
}

func TestMiseAJourJouee(t *testing.T) {
	donnees := t.TempDir()
	ecrire(t, filepath.Join(donnees, "maj-etat.json"), `{"jouee":"0.8.0"}`)
	if e := construire(donnees, t.TempDir()); e.MiseAJour != "à jour (0.8.0)" {
		t.Fatalf("mises à jour %q", e.MiseAJour)
	}
}

func TestEstLAN(t *testing.T) {
	tests := []struct {
		addr    string
		attendu bool
	}{
		{"127.0.0.1:1234", true},
		{"10.0.1.2:80", true},
		{"192.168.0.1:80", true},
		{"172.16.0.1:80", true},
		{"172.31.255.254:80", true},
		{"169.254.1.1:80", true},
		{"[::1]:80", true},
		{"[fe80::1234]:80", true},
		{"[fc00::1]:80", true},
		{"[fd12:3456:789a::1]:80", true},
		{"8.8.8.8:80", false},
		{"1.1.1.1:80", false},
		{"203.0.113.1:80", false},
		{"[2001:db8::1]:80", false},
		{"[2606:4700:4700::1111]:80", false},
		{"invalide", false},
	}

	for _, tt := range tests {
		if got := estLAN(tt.addr); got != tt.attendu {
			t.Errorf("estLAN(%q) = %v, attendu %v", tt.addr, got, tt.attendu)
		}
	}
}

func TestGestionnaireRefuseAccesExterne(t *testing.T) {
	donnees := t.TempDir()
	code := t.TempDir()
	ecrire(t, filepath.Join(donnees, "tor", "hs", "hostname"), "secretinstanceaddress1234567890.onion\n")

	handler := nouveauGestionnaire(donnees, code)

	externes := []string{
		"203.0.113.1:1234",
		"8.8.8.8:54321",
		"198.51.100.25:80",
		"[2001:db8::1]:12345",
	}

	for _, addr := range externes {
		for _, chemin := range []string{"/", "/etat"} {
			req := httptest.NewRequest("GET", chemin, nil)
			req.RemoteAddr = addr
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("accès externe depuis %s sur %s accepté (statut %d, attendu 403)", addr, chemin, rec.Code)
			}
			if strings.Contains(rec.Body.String(), ".onion") {
				t.Fatalf("adresse .onion fuitée vers %s sur %s", addr, chemin)
			}
		}
	}
}

func TestGestionnaireAccepteLAN(t *testing.T) {
	donnees := t.TempDir()
	code := t.TempDir()
	ecrire(t, filepath.Join(donnees, "tor", "hs", "hostname"), "instance.onion\n")

	handler := nouveauGestionnaire(donnees, code)

	locaux := []string{
		"127.0.0.1:12345",
		"10.0.0.42:54321",
		"192.168.1.100:80",
		"172.16.5.1:9000",
		"169.254.10.20:80",
		"[::1]:12345",
		"[fe80::1]:80",
		"[fc00::42]:80",
	}

	for _, addr := range locaux {
		for _, chemin := range []string{"/", "/etat"} {
			req := httptest.NewRequest("GET", chemin, nil)
			req.RemoteAddr = addr
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("accès local depuis %s sur %s rejeté (statut %d)", addr, chemin, rec.Code)
			}
		}
	}
}

func TestAdresseHiddenService(t *testing.T) {
	donnees := t.TempDir()
	ecrire(t, filepath.Join(donnees, "tor", "hidden_service", "hostname"), "hs-standard.onion\n")
	e := construire(donnees, t.TempDir())
	if e.Adresse != "hs-standard.onion" {
		t.Fatalf("adresse %q, attendu hs-standard.onion", e.Adresse)
	}
}

func TestMiseAJourVersionEntiere(t *testing.T) {
	donnees := t.TempDir()
	// maj-etat.json tel qu'écrit par tordns-maj (Version int64)
	ecrire(t, filepath.Join(donnees, "maj-etat.json"), `{"version":2,"images":{"unbound":"test"}}`)
	e := construire(donnees, t.TempDir())
	if e.MiseAJour == "illisible" {
		t.Fatalf("mises à jour illisible pour version entière")
	}
	if e.MiseAJour != "version 2 disponible" {
		t.Fatalf("mises à jour %q, attendu 'version 2 disponible'", e.MiseAJour)
	}
}
