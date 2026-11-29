#!/usr/bin/env bash
# Compile et archive le client iOS pour signature et distribution (TestFlight).
# Exige macOS et la variable d'environnement TORDNS_TEAM_ID.
#
# Sans TORDNS_TEAM_ID, l'archive est sautée (aucun échec en CI/CD).
set -euo pipefail

RACINE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
CLIENT="$RACINE/client-ios"

etape() { printf '\n== %s ==\n' "$1"; }

if [ "$(uname -s)" != Darwin ]; then
	echo "ERREUR : l'archivage iOS exige macOS (xcodebuild, xcodegen, SDK iOS)." >&2
	exit 1
fi

for outil in xcodebuild xcodegen cargo; do
	command -v "$outil" >/dev/null || {
		echo "ERREUR : $outil manquant." >&2
		exit 1
	}
done

if [ -z "${TORDNS_TEAM_ID:-}" ]; then
	etape "Archive signée iOS sautée (TORDNS_TEAM_ID absent)"
	echo "NON PROUVÉ : aucun identifiant d'équipe Apple fourni."
	exit 0
fi

etape "1. Tests du crate partagé et du pont C (hôte)"
(cd "$RACINE/outils/arti-rust" && cargo test --locked --quiet)
(cd "$CLIENT/rust" && cargo test --locked --quiet)

etape "2. Projet Xcode"
(cd "$CLIENT" && xcodegen generate --spec project.yml --quiet)

etape "3. Archive signée et export IPA"
mkdir -p "$CLIENT/build"
(cd "$CLIENT" && xcodebuild \
	-project TorDNS.xcodeproj \
	-scheme TorDNS \
	-configuration Release \
	-destination "generic/platform=iOS" \
	-archivePath "$CLIENT/build/TorDNS.xcarchive" \
	TORDNS_TEAM_ID="$TORDNS_TEAM_ID" \
	archive)
(cd "$CLIENT" && xcodebuild -exportArchive \
	-archivePath "$CLIENT/build/TorDNS.xcarchive" \
	-exportPath "$CLIENT/build/export" \
	-exportOptionsPlist Config/ExportOptions.plist)

etape "Archive terminée : $CLIENT/build/export/TorDNS.ipa"
