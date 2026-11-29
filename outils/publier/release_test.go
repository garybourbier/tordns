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
		"tordns-client-0.8.0-linux-amd64.tar.gz":              "client-linux-amd64",
		"tordns-client-0.8.0-linux-armv7.tar.gz":              "client-linux-armv7",
		"tordns-client-0.8.0-windows-x86_64-setup.exe":        "client-windows-x86_64",
		"tordns-client-0.8.0-macos-universel":                 "client-macos",
		"tordns-client-0.8.0-android-arm64-v8a.apk":           "client-android-arm64-v8a",
		"tordns-client-0.8.0-android-universel.apk":           "client-android-universel",
		"tordns-client-0.8.0-macos-universel.pkg":             "client-macos-pkg",
		"tordns-client-0.8.0-android-arm64-v8a-non-signe.apk": "",
		"tordns-client-0.8.0-android-universel-non-signe.apk": "",
		"tordns-0.8.0-r1-openwrt-mipsel_24kc.apk":             "",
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

func TestFusionnerSommes(t *testing.T) {
	dossier := t.TempDir()

	// 1. Fichier SHA256SUMS original (issu de la CI, 5 cibles de test)
	origNoms := []string{
		"tordns-client-0.8.0-linux-amd64.tar.gz",
		"tordns-client-0.8.0-windows-x86_64-setup.exe",
		"tordns-0.8.0-r1-openwrt-mipsel_24kc.apk",
		"tordns-client-0.8.0-android-arm64-v8a-non-signe.apk",
		"tordns-client-0.8.0-android-arm64-v8a.apk",
	}
	dossierOrig := filepath.Join(dossier, "orig")
	if err := os.MkdirAll(dossierOrig, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, nom := range origNoms {
		if err := os.WriteFile(filepath.Join(dossierOrig, nom), []byte("contenu non signe "+nom), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ecrireSommes(t, dossierOrig, origNoms)
	sommesOrig, err := lireSommes(filepath.Join(dossierOrig, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}

	// 2. Dossier des APK signés par Gary
	dossierSignes := filepath.Join(dossier, "signes")
	if err := os.MkdirAll(dossierSignes, 0o755); err != nil {
		t.Fatal(err)
	}
	// On ne met QUE l'APK signé avec un nouveau contenu
	apkSigneNom := "tordns-client-0.8.0-android-arm64-v8a.apk"
	if err := os.WriteFile(filepath.Join(dossierSignes, apkSigneNom), []byte("CONTENU SIGNE PAR GARY"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Fusion des sommes
	sortieFichier := filepath.Join(dossier, "SHA256SUMS_fusionne")
	if err := FusionnerFichierSommes(filepath.Join(dossierOrig, "SHA256SUMS"), dossierSignes, sortieFichier); err != nil {
		t.Fatalf("FusionnerFichierSommes a échoué : %v", err)
	}

	sommesFusionnees, err := lireSommes(sortieFichier)
	if err != nil {
		t.Fatalf("lecture des sommes fusionnées : %v", err)
	}

	// Vérification 1 : toutes les cibles d'origine sont encore là (5 fichiers)
	if len(sommesFusionnees) != len(origNoms) {
		t.Fatalf("attendu %d fichiers, obtenu %d dans SHA256SUMS fusionné", len(origNoms), len(sommesFusionnees))
	}

	// Vérification 2 : les fichiers non signés et autres plateformes ont conservé leur empreinte exacte
	for _, nonTouche := range []string{
		"tordns-client-0.8.0-linux-amd64.tar.gz",
		"tordns-client-0.8.0-windows-x86_64-setup.exe",
		"tordns-0.8.0-r1-openwrt-mipsel_24kc.apk",
		"tordns-client-0.8.0-android-arm64-v8a-non-signe.apk",
	} {
		if sommesFusionnees[nonTouche] != sommesOrig[nonTouche] {
			t.Errorf("l'empreinte de %s a été altérée : obtenu %s, attendu %s",
				nonTouche, sommesFusionnees[nonTouche], sommesOrig[nonTouche])
		}
	}

	// Vérification 3 : l'APK signé a une nouvelle empreinte qui correspond à son contenu
	h := sha256.Sum256([]byte("CONTENU SIGNE PAR GARY"))
	sommeAttendue := hex.EncodeToString(h[:])
	if sommesFusionnees[apkSigneNom] != sommeAttendue {
		t.Errorf("l'empreinte de %s n'a pas été mise à jour : obtenu %s, attendu %s",
			apkSigneNom, sommesFusionnees[apkSigneNom], sommeAttendue)
	}
	if sommesFusionnees[apkSigneNom] == sommesOrig[apkSigneNom] {
		t.Errorf("l'empreinte de l'APK signé est identique à celle de l'APK non signé")
	}
}

func TestCommandeFusionnerSommes(t *testing.T) {
	dossier := t.TempDir()
	origPath := filepath.Join(dossier, "SHA256SUMS_orig")
	hA := sha256.Sum256([]byte("A"))
	hB := sha256.Sum256([]byte("B"))
	content := hex.EncodeToString(hA[:]) + "  fichierA.tar.gz\n" + hex.EncodeToString(hB[:]) + "  fichierB.apk\n"
	if err := os.WriteFile(origPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	signeDir := filepath.Join(dossier, "signes")
	if err := os.MkdirAll(signeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hBSigne := sha256.Sum256([]byte("B_SIGNE"))
	if err := os.WriteFile(filepath.Join(signeDir, "fichierB.apk"), []byte("B_SIGNE"), 0o644); err != nil {
		t.Fatal(err)
	}

	sortiePath := filepath.Join(dossier, "SHA256SUMS_out")
	err := commandeFusionnerSommes([]string{
		"--original", origPath,
		"--dossier", signeDir,
		"--sortie", sortiePath,
	})
	if err != nil {
		t.Fatalf("commandeFusionnerSommes erreur : %v", err)
	}

	sommes, err := lireSommes(sortiePath)
	if err != nil {
		t.Fatal(err)
	}
	if sommes["fichierA.tar.gz"] != hex.EncodeToString(hA[:]) {
		t.Errorf("fichierA altéré : %s", sommes["fichierA.tar.gz"])
	}
	if sommes["fichierB.apk"] != hex.EncodeToString(hBSigne[:]) {
		t.Errorf("fichierB non mis à jour : %s", sommes["fichierB.apk"])
	}
}
