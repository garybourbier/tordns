package openwrt

import (
	"os"
	"testing"
)

func TestSecuriteScriptInitD(t *testing.T) {
	contenu, err := os.ReadFile("files/etc/init.d/tordns")
	if err != nil {
		t.Fatalf("lecture de files/etc/init.d/tordns : %v", err)
	}

	if err := VerifierScriptInitD(string(contenu)); err != nil {
		t.Fatalf("vérification de files/etc/init.d/tordns a échoué : %v", err)
	}
}

func TestSecuriteMakefile(t *testing.T) {
	contenu, err := os.ReadFile("Makefile")
	if err != nil {
		t.Fatalf("lecture de Makefile : %v", err)
	}

	if err := VerifierMakefile(string(contenu)); err != nil {
		t.Fatalf("vérification de Makefile a échoué : %v", err)
	}
}

func TestSimulationCycleDeVie(t *testing.T) {
	if err := TesterComportementShell("files/etc/init.d/tordns"); err != nil {
		t.Fatalf("test simulation shell a échoué : %v", err)
	}
}
