package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ecrireSommes(t *testing.T, dossier string, noms []string) {
	t.Helper()
	var lignes []string
	for _, nom := range noms {
		brut, err := os.ReadFile(filepath.Join(dossier, nom))
		if err != nil {
			t.Fatal(err)
		}
		somme := sha256.Sum256(brut)
		lignes = append(lignes, hex.EncodeToString(somme[:])+"  "+nom)
	}
	if err := os.WriteFile(filepath.Join(dossier, "SHA256SUMS"), []byte(strings.Join(lignes, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNomCible(t *testing.T) {
	cas := map[string]string{
		"tordns-client-0.8.0-linux-amd64.tar.gz":       "client-linux-amd64",
		"tordns-client-0.8.0-linux-armv7.tar.gz":       "client-linux-armv7",
		"tordns-client-0.8.0-windows-x86_64-setup.exe": "client-windows-x86_64",
		"tordns-client-0.8.0-macos-universel":          "client-macos",
		"tordns-client-0.8.0-android-arm64-v8a.apk":    "client-android-arm64-v8a",
		"tordns-client-0.8.0-android-universel.apk":    "client-android-universel",
		"tordns-client-0.8.0-macos-universel.pkg":      "client-macos-pkg",
		"autre.txt": "",
	}
	for fichier, attendu := range cas {
		if obtenu := nomCible(fichier); obtenu != attendu {
			t.Errorf("%s : cible %q, attendu %q", fichier, obtenu, attendu)
		}
	}
}

func TestManifesteDepuisReleaseLocale(t *testing.T) {
	dossier := t.TempDir()
	noms := []string{
		"tordns-client-0.0.0-test-linux-amd64.tar.gz",
		"tordns-client-0.0.0-test-linux-arm64.tar.gz",
		"tordns-client-0.0.0-test-windows-x86_64-setup.exe",
		"tordns-client-0.0.0-test-android-universel.apk",
		"tordns-client-0.0.0-test-macos-universel",
	}
	for _, nom := range noms {
		if err := os.WriteFile(filepath.Join(dossier, nom), []byte("contenu "+nom), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ecrireSommes(t, dossier, noms)
	images := "serveur-unbound=ghcr.io/garybourbier/tordns-serveur-unbound@sha256:" + strings.Repeat("a", 64) + "\n"
	if err := os.WriteFile(filepath.Join(dossier, "images.txt"), []byte(images), 0o644); err != nil {
		t.Fatal(err)
	}

	cibles, imgs, err := manifesteDepuisRelease(dossier, "https://exemple.invalid/releases/v0.0.0-test", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, nom := range []string{"client-linux-amd64", "client-linux-arm64", "client-windows-x86_64", "client-android-universel", "client-macos"} {
		if _, ok := cibles[nom]; !ok {
			t.Errorf("cible %s absente", nom)
		}
	}
	if cibles["client-linux-amd64"].URL != "https://exemple.invalid/releases/v0.0.0-test/tordns-client-0.0.0-test-linux-amd64.tar.gz" {
		t.Errorf("URL inattendue : %s", cibles["client-linux-amd64"].URL)
	}
	if imgs["unbound"] == "" {
		t.Error("image unbound absente")
	}
}

func TestManifesteDepuisReleaseCiblesMobilesEtWindows(t *testing.T) {
	dossier := t.TempDir()
	noms := []string{
		"tordns-client-0.8.0-android-universel.apk",
		"tordns-client-0.8.0-windows-x86_64-setup.exe",
	}
	for _, nom := range noms {
		if err := os.WriteFile(filepath.Join(dossier, nom), []byte("contenu "+nom), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ecrireSommes(t, dossier, noms)
	images := "serveur-unbound=ghcr.io/garybourbier/tordns-serveur-unbound@sha256:" + strings.Repeat("a", 64) + "\n"
	if err := os.WriteFile(filepath.Join(dossier, "images.txt"), []byte(images), 0o644); err != nil {
		t.Fatal(err)
	}

	cibles, _, err := manifesteDepuisRelease(dossier, "https://exemple.invalid/releases/v0.8.0", false)
	if err != nil {
		t.Fatal(err)
	}
	// Les clients mobiles (Android, iOS) et Windows s'attendent aux cibles génériques
	// client-android et client-windows dans le manifeste issu de --depuis-release.
	for _, cibleAttendue := range []string{"client-android", "client-windows", "client-android-universel", "client-windows-x86_64"} {
		if _, ok := cibles[cibleAttendue]; !ok {
			t.Errorf("cible indispensable %s absente du manifeste généré", cibleAttendue)
		}
	}
	if cibles["client-android"].URL != cibles["client-android-universel"].URL {
		t.Errorf("URL client-android (%s) != client-android-universel (%s)", cibles["client-android"].URL, cibles["client-android-universel"].URL)
	}
	if cibles["client-windows"].URL != cibles["client-windows-x86_64"].URL {
		t.Errorf("URL client-windows (%s) != client-windows-x86_64 (%s)", cibles["client-windows"].URL, cibles["client-windows-x86_64"].URL)
	}
}

func TestManifesteDepuisReleaseMappeServicesNoeud(t *testing.T) {
	dossier := t.TempDir()
	nom := "tordns-client-0.0.0-test-linux-amd64.tar.gz"
	if err := os.WriteFile(filepath.Join(dossier, nom), []byte("contenu "+nom), 0o644); err != nil {
		t.Fatal(err)
	}
	ecrireSommes(t, dossier, []string{nom})
	digest := strings.Repeat("a", 64)
	imagesTxt := strings.Join([]string{
		"serveur-unbound=ghcr.io/garybourbier/tordns-serveur-unbound@sha256:" + digest,
		"serveur-passerelle=ghcr.io/garybourbier/tordns-serveur-passerelle@sha256:" + digest,
		"noeud-etat=ghcr.io/garybourbier/tordns-noeud-etat@sha256:" + digest,
		"noeud-tor=ghcr.io/garybourbier/tordns-noeud-tor@sha256:" + digest,
		"serveur-tor-client=ghcr.io/garybourbier/tordns-serveur-tor-client@sha256:" + digest,
		"controleur-registre=ghcr.io/garybourbier/tordns-controleur-registre@sha256:" + digest,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dossier, "images.txt"), []byte(imagesTxt), 0o644); err != nil {
		t.Fatal(err)
	}

	_, imgs, err := manifesteDepuisRelease(dossier, "https://exemple.invalid/releases/v0.0.0-test", false)
	if err != nil {
		t.Fatal(err)
	}
	// Les clés doivent correspondre aux services du docker-compose du nœud
	servicesAttendus := []string{"unbound", "passerelle", "etat", "tor", "maj-tor"}
	for _, s := range servicesAttendus {
		if imgs[s] == "" {
			t.Errorf("service attendu %q absent de m.Images : %+v", s, imgs)
		}
	}
	// Les slugs de release et images de contrôleur ne doivent pas être conservés tels quels
	for _, absent := range []string{"serveur-unbound", "noeud-tor", "controleur-registre"} {
		if _, ok := imgs[absent]; ok {
			t.Errorf("clé %q ne devrait pas être présente dans m.Images", absent)
		}
	}
}

func TestManifesteDepuisReleaseRefuseFichierAltere(t *testing.T) {
	dossier := t.TempDir()
	nom := "tordns-client-0.0.0-test-linux-amd64.tar.gz"
	chemin := filepath.Join(dossier, nom)
	if err := os.WriteFile(chemin, []byte("avant"), 0o644); err != nil {
		t.Fatal(err)
	}
	ecrireSommes(t, dossier, []string{nom})
	if err := os.WriteFile(chemin, []byte("après"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manifesteDepuisRelease(dossier, "https://exemple.invalid", false); err == nil {
		t.Fatal("fichier altéré accepté")
	}
}

func TestLireSommesRefuseTraversee(t *testing.T) {
	dossier := t.TempDir()
	contenu := strings.Repeat("a", 64) + "  ../evasion\n"
	if err := os.WriteFile(filepath.Join(dossier, "SHA256SUMS"), []byte(contenu), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := lireSommes(filepath.Join(dossier, "SHA256SUMS")); err == nil {
		t.Fatal("traversée acceptée")
	}
}
