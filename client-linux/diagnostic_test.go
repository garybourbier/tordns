package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ecrireFichier(t *testing.T, racine, chemin, contenu string) {
	t.Helper()
	c := filepath.Join(racine, chemin)
	if err := os.MkdirAll(filepath.Dir(c), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c, []byte(contenu), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnosticMachineQuiFuit(t *testing.T) {
	racine := t.TempDir()
	ecrireFichier(t, racine, "etc/resolv.conf", "nameserver 192.0.2.53\nnameserver ::1\n")
	ecrireFichier(t, racine, "run/systemd/resolve/stub-resolv.conf", "nameserver 127.0.0.53\n")
	ecrireFichier(t, racine, "etc/chromium/policies/managed/doh.json",
		`{"DnsOverHttpsMode":"secure"}`)
	constats := diagnosticer(racine)
	fuites := 0
	var textes []string
	for _, c := range constats {
		textes = append(textes, c.texte)
		if c.fuite {
			fuites++
		}
	}
	if fuites < 4 {
		t.Fatalf("%d fuites, attendu au moins 4 : %v", fuites, textes)
	}
	joint := strings.Join(textes, "\n")
	for _, attendu := range []string{"192.0.2.53", "::1", "systemd-resolved", "DoH"} {
		if !strings.Contains(joint, attendu) {
			t.Fatalf("constat manquant pour %q :\n%s", attendu, joint)
		}
	}
	if afficherDiagnostic(constats) == 0 {
		t.Fatal("le bilan doit signaler les fuites")
	}
}

func TestDiagnosticMachineCorrigee(t *testing.T) {
	racine := t.TempDir()
	ecrireFichier(t, racine, "etc/resolv.conf", "nameserver 127.0.0.1\n")
	constats := diagnosticer(racine)
	for _, c := range constats {
		if c.fuite {
			t.Fatalf("fuite inattendue sur une machine corrigée : %s", c.texte)
		}
	}
	if afficherDiagnostic(constats) != 0 {
		t.Fatal("aucune fuite ne doit être comptée")
	}
}

func TestDiagnosticPolitiqueDoHDesactivee(t *testing.T) {
	racine := t.TempDir()
	ecrireFichier(t, racine, "etc/resolv.conf", "nameserver 127.0.0.1\n")
	ecrireFichier(t, racine, "etc/chromium/policies/managed/doh.json",
		`{"DnsOverHttpsMode":"off"}`)
	for _, c := range diagnosticer(racine) {
		if c.fuite {
			t.Fatalf("une politique DoH « off » ne doit pas compter : %s", c.texte)
		}
	}
}

func TestControlerDemarrage(t *testing.T) {
	racine := t.TempDir()
	ecrireFichier(t, racine, "etc/resolv.conf", "nameserver 192.168.1.1\n")
	fuites := controlerDemarrage(racine)
	if len(fuites) == 0 {
		t.Fatal("controlerDemarrage aurait dû détecter une fuite au démarrage")
	}
	trouve := false
	for _, f := range fuites {
		if strings.Contains(f.texte, "192.168.1.1") {
			trouve = true
			break
		}
	}
	if !trouve {
		t.Fatalf("fuite 192.168.1.1 attendue, obtenu : %v", fuites)
	}

	racinePropre := t.TempDir()
	ecrireFichier(t, racinePropre, "etc/resolv.conf", "nameserver 127.0.0.1\n")
	if fuitesPropre := controlerDemarrage(racinePropre); len(fuitesPropre) != 0 {
		t.Fatalf("aucune fuite attendue sur machine propre, obtenu : %v", fuitesPropre)
	}
}

func TestServiceEtEmpaquetageLinux(t *testing.T) {
	service, err := os.ReadFile("tordns-client.service")
	if err != nil {
		t.Fatal(err)
	}
	s := string(service)
	for _, attendu := range []string{"User=tordns", "Group=tordns", "EnvironmentFile=/etc/tordns/client.env"} {
		if !strings.Contains(s, attendu) {
			t.Fatalf("tordns-client.service doit contenir %q", attendu)
		}
	}

	ci, err := os.ReadFile(filepath.Join("..", "scripts", "ci", "client-linux.sh"))
	if err != nil {
		t.Fatal(err)
	}
	c := string(ci)
	for _, attendu := range []string{
		`"$STAGE/lib"`,
		`"$STAGE/etc"`,
		`postinst`,
		`useradd`,
		`daemon-reload`,
		`./etc ./lib ./usr`,
	} {
		if !strings.Contains(c, attendu) {
			t.Fatalf("scripts/ci/client-linux.sh doit contenir %q", attendu)
		}
	}
}
