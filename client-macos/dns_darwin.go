//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func executer(nom string, args ...string) (string, error) {
	sortie, err := exec.Command(nom, args...).CombinedOutput()
	if err != nil {
		return string(sortie), fmt.Errorf("%s : %w (%s)", strings.Join(append([]string{nom}, args...), " "), err, strings.TrimSpace(string(sortie)))
	}
	return string(sortie), nil
}

func servicesReseau() ([]string, error) { return servicesReseauAvec(executer) }

func preparerEtatDNS(chemin string, services []string) (etatDNS, error) {
	return preparerEtatAvec(executer, chemin, services)
}

func appliquerDNS(services, adresses []string) error {
	return appliquerDNSAvec(executer, services, adresses)
}

func restaurerDNS(etat etatDNS) error {
	services, _ := servicesReseau()
	return restaurerDNSAvec(executer, etat, services)
}

func restaurerDepuisEtat(chemin string) error {
	etat, err := lireEtatDNS(chemin)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		etat = etatDNS{Services: map[string][]string{}}
	}
	if err := restaurerDNS(etat); err != nil {
		return err
	}
	if chemin != "" {
		_ = os.Remove(chemin)
	}
	return nil
}

func diagnosticer() []constat {
	texte, err := executer("scutil", "--dns")
	if err != nil {
		return []constat{{true, "scutil --dns illisible : " + err.Error()}}
	}
	return analyserScutil(texte)
}
