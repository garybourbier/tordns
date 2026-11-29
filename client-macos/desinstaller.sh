#!/usr/bin/env bash
# Désinstalle le client macOS et restaure les DNS d'origine sauvegardés.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "ERREUR : lancer avec sudo." >&2; exit 1; }
launchctl bootout system/org.tordns.client 2>/dev/null || true
if [ -x "/Library/Application Support/TorDNS/bin/tordns-client" ]; then
	"/Library/Application Support/TorDNS/bin/tordns-client" -restaurer-dns || true
elif [ -x /usr/local/bin/tordns-client ]; then
	/usr/local/bin/tordns-client -restaurer-dns || true
fi
rm -f /Library/LaunchDaemons/org.tordns.client.plist
rm -rf "/Library/Application Support/TorDNS/bin"
rm -f /usr/local/libexec/tordns-client-darwin
rm -f /usr/local/bin/tordns-client /usr/local/bin/tordns-client-maj /usr/local/bin/tordns-desinstaller
rm -f "/Library/Application Support/TorDNS/dns-original.json"
rm -f /var/log/tordns-client.log
rm -f "/Library/Application Support/TorDNS/desinstaller.sh" # anciennes installations
echo "Client TorDNS retiré. La configuration client.env est conservée."
