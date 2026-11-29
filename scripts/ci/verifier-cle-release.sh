#!/usr/bin/env bash
# TorDNS — vérifie qu'aucun binaire de publication ne contient la clé de test factice.
#   scripts/ci/verifier-cle-release.sh [dossier_ou_fichier]
set -euo pipefail

RACINE=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
CLE_TEST="3b6ed1b0c0d0f7a05b1a5c3f1bb1a0b1b1b0c0d0e0f00112233445566778899a"
CIBLE=${1:-"$RACINE/dist"}

[ -e "$CIBLE" ] || { echo "ERREUR : cible introuvable : $CIBLE" >&2; exit 1; }

echecs=0
verifier_fichier() {
	local f="$1"
	if command -v strings >/dev/null 2>&1; then
		if strings "$f" | grep -q "$CLE_TEST"; then
			echo "ERREUR : clé de test présente dans $f" >&2
			echecs=$((echecs + 1))
		fi
	else
		if grep -qF "$CLE_TEST" "$f" 2>/dev/null; then
			echo "ERREUR : clé de test présente dans $f" >&2
			echecs=$((echecs + 1))
		fi
	fi
}

if [ -f "$CIBLE" ]; then
	verifier_fichier "$CIBLE"
else
	while IFS= read -r f; do
		verifier_fichier "$f"
	done < <(find "$CIBLE" -type f \( -name "*.exe" -o -name "tordns-client*" \) ! -name "*.tar.gz" ! -name "*.deb" ! -name "*.pkg" ! -name "*.sig" ! -name "*.txt" ! -name "*.json")
fi

if [ "$echecs" -gt 0 ]; then
	echo "ÉCHEC : $echecs binaire(s) compilé(s) avec la clé de test au lieu de la clé de production" >&2
	exit 1
fi

echo "OK : aucun binaire ne contient la clé de test"
echo "code=0"
