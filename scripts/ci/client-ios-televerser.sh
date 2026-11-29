#!/usr/bin/env bash
# Téléverse l'IPA généré vers TestFlight avec altool.
# Exige macOS et les variables TORDNS_APPLE_ID et TORDNS_APPLE_MOT_DE_PASSE.
#
# Sans ces identifiants ou si l'IPA n'existe pas, l'envoi est sauté.
set -euo pipefail

RACINE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
CLIENT="$RACINE/client-ios"
IPA="$CLIENT/build/export/TorDNS.ipa"

etape() { printf '\n== %s ==\n' "$1"; }

if [ "$(uname -s)" != Darwin ]; then
	echo "ERREUR : le téléversement TestFlight exige macOS (xcrun altool)." >&2
	exit 1
fi

command -v xcrun >/dev/null || {
	echo "ERREUR : xcrun manquant." >&2
	exit 1
}

if [ -z "${TORDNS_APPLE_ID:-}" ] || [ -z "${TORDNS_APPLE_MOT_DE_PASSE:-}" ]; then
	etape "Téléversement TestFlight sauté (identifiants Apple absents)"
	echo "NON PROUVÉ : aucun identifiant ni mot de passe d'application fourni."
	exit 0
fi

if [ ! -f "$IPA" ]; then
	etape "Téléversement TestFlight sauté (IPA absent : $IPA)"
	exit 0
fi

etape "Téléversement vers TestFlight"
xcrun altool --upload-app \
	--type ios \
	--file "$IPA" \
	--username "$TORDNS_APPLE_ID" \
	--password "$TORDNS_APPLE_MOT_DE_PASSE"

etape "Téléversement TestFlight terminé"
