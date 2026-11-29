#!/usr/bin/env bash
# Tests hôte (JVM) des briques pures : DNS, cache LRU, paquets IPv4/UDP, amorçage.
# Aucun Android, aucun appareil, aucun réseau.
set -euo pipefail
RACINE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SORTIE="$RACINE/build/tests-classes"
LIBRAIRIES="${LIBRAIRIES:-$RACINE/build/libs}"
mkdir -p "$SORTIE"
LIBRAIRIES="$LIBRAIRIES" "$RACINE/scripts/telecharger-libs.sh"
javac --release 11 -Xlint:all -Werror -d "$SORTIE" \
    "$RACINE/app/src/main/java/org/tordns/client/DnsMessage.java" \
    "$RACINE/app/src/main/java/org/tordns/client/DnsCache.java" \
    "$RACINE/app/src/main/java/org/tordns/client/Paquet.java" \
    "$RACINE/app/src/main/java/org/tordns/client/Diagnostic.java" \
    "$RACINE/app/src/main/java/org/tordns/client/TorVpnDemarrage.java" \
    "$RACINE/tests/TestLocal.java"
# Validateur DNSSEC et résolveur : dnsjava + slf4j viennent de build/libs/ (Maven Central,
# empreinte épinglée ; le cache rend les tests suivants hors ligne).
javac --release 11 -Xlint:all -Werror -classpath "$SORTIE:$LIBRAIRIES/*" -d "$SORTIE" \
    "$RACINE/app/src/main/java/org/tordns/client/Dnssec.java" \
    "$RACINE/app/src/main/java/org/tordns/client/Arti.java" \
    "$RACINE/app/src/main/java/org/tordns/client/Resolveur.java" \
    "$RACINE/tests/TestDnssec.java" \
    "$RACINE/tests/TestAmorcage.java"
java -cp "$SORTIE:$LIBRAIRIES/*" org.tordns.client.TestLocal
# Les cas de conformité DNSSEC viennent de testvectors/, à la racine du dépôt.
TOR_DNS_RACINE="$RACINE/.." java -cp "$SORTIE:$LIBRAIRIES/*" org.tordns.client.TestDnssec
# Tests de résilience d'amorçage Tor (retries avec attente croissante, arrêt propre).
java -cp "$SORTIE:$LIBRAIRIES/*" org.tordns.client.TestAmorcage
