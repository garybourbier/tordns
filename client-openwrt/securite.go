package openwrt

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// VerifierScriptInitD vérifie les règles de sécurité du script de service OpenWrt :
// 1. stop_service ne doit JAMAIS réinitialiser noresolv='0', commiter dhcp ou supprimer la règle nftables.
// 2. Le script ne doit pas supprimer aveuglément tous les 127.0.0.1#* (pour préserver les relais locaux comme DoH sur 5053).
// 3. La configuration d'origine doit être sauvegardée avant modification.
// 4. Une commande de restauration (restaurer) doit exister pour la désinstallation.
func VerifierScriptInitD(contenu string) error {
	// Extraction du corps de stop_service
	reStop := regexp.MustCompile(`(?s)stop_service\s*\(\)\s*\{(.*?)\}`)
	matchStop := reStop.FindStringSubmatch(contenu)
	if len(matchStop) < 2 {
		return fmt.Errorf("fonction stop_service introuvable dans le script init.d")
	}
	corpsStop := matchStop[1]

	// Vérification : stop_service ne doit pas ouvrir la configuration
	if strings.Contains(corpsStop, "noresolv") {
		return fmt.Errorf("stop_service modifie noresolv : risque d'ouverture en clair au redémarrage")
	}
	if strings.Contains(corpsStop, "commit dhcp") {
		return fmt.Errorf("stop_service commite dhcp en flash : risque de persistance en clair")
	}
	if strings.Contains(corpsStop, "rm ") && (strings.Contains(corpsStop, "CONF_NFT") || strings.Contains(corpsStop, ".nft")) {
		return fmt.Errorf("stop_service supprime la règle nftables : risque de fuite au redémarrage")
	}

	// Vérification : retirer_serveurs ne doit pas supprimer tous les 127.0.0.1#*
	if strings.Contains(contenu, "127.0.0.1#*) ;;") {
		return fmt.Errorf("retirer_serveurs supprime aveuglément tous les 127.0.0.1#*, y compris les relais locaux existants")
	}

	// Vérification : sauvegarde de l'état d'origine présente
	if !strings.Contains(contenu, "sauvegarder_dnsmasq") && !strings.Contains(contenu, "FICHIER_ORIGINE") {
		return fmt.Errorf("aucune sauvegarde de l'état d'origine de dnsmasq détectée")
	}

	// Vérification : commande de restauration présente
	if !strings.Contains(contenu, "restaurer") {
		return fmt.Errorf("commande de restauration (restaurer) absente")
	}

	return nil
}

// VerifierMakefile vérifie que le Makefile OpenWrt déclare Package/tordns/prerm pour restaurer à la désinstallation.
func VerifierMakefile(contenu string) error {
	if !strings.Contains(contenu, "Package/tordns/prerm") {
		return fmt.Errorf("Package/tordns/prerm manquant dans le Makefile")
	}
	if !strings.Contains(contenu, "restaurer") {
		return fmt.Errorf("Package/tordns/prerm n'appelle pas restaurer")
	}
	return nil
}

// TesterComportementShell simule l'environnement OpenWrt et vérifie l'exécution du script init.d.
func TesterComportementShell(initScriptPath string) error {
	scriptAbs, err := filepath.Abs(initScriptPath)
	if err != nil {
		return err
	}

	testSh := fmt.Sprintf(`
set -e
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

# Simuler /lib/functions.sh
mkdir -p "$TMPDIR/lib"
cat >"$TMPDIR/lib/functions.sh" <<'EOF'
config_load() { :; }
config_get_bool() { eval "$1=\${4:-1}"; }
config_get() { eval "$1=\${4:-}"; }
EOF

# Simuler uci avec fichier d'état
STATE_FILE="$TMPDIR/uci_state"
cat >"$STATE_FILE" <<'EOF'
dhcp.@dnsmasq[0].noresolv=0
dhcp.@dnsmasq[0].server=127.0.0.1#5053 9.9.9.9
EOF

cat >"$TMPDIR/uci" <<'EOF'
#!/bin/sh
STATE="$TMPDIR/uci_state"
cmd="$1"; shift
case "$cmd" in
	-q)
		sub="$1"; shift
		case "$sub" in
			get)
				key="$1"
				val=$(awk -v k="$key=" 'index($0, k) == 1 { print substr($0, length(k) + 1) }' "$STATE" 2>/dev/null)
				[ -n "$val" ] && echo "$val"
				;;
			set)
				key=$(echo "$1" | cut -d= -f1)
				val=$(echo "$1" | cut -d= -f2- | tr -d "'\"")
				awk -v k="$key=" 'index($0, k) != 1' "$STATE" >"$STATE.tmp" 2>/dev/null || true
				echo "$key=$val" >>"$STATE.tmp"
				mv "$STATE.tmp" "$STATE"
				;;
			delete)
				key="$1"
				awk -v k="$key=" 'index($0, k) != 1' "$STATE" >"$STATE.tmp" 2>/dev/null || true
				mv "$STATE.tmp" "$STATE"
				;;
			add_list)
				key=$(echo "$1" | cut -d= -f1)
				val=$(echo "$1" | cut -d= -f2- | tr -d "'\"")
				old=$(awk -v k="$key=" 'index($0, k) == 1 { print substr($0, length(k) + 1) }' "$STATE" 2>/dev/null)
				awk -v k="$key=" 'index($0, k) != 1' "$STATE" >"$STATE.tmp" 2>/dev/null || true
				if [ -n "$old" ]; then
					echo "$key=$old $val" >>"$STATE.tmp"
				else
					echo "$key=$val" >>"$STATE.tmp"
				fi
				mv "$STATE.tmp" "$STATE"
				;;
			commit)
				echo "commit:$1" >>"$TMPDIR/commits"
				;;
		esac
		;;
esac
EOF
chmod +x "$TMPDIR/uci"

# Dossiers simulés
mkdir -p "$TMPDIR/etc/tordns" "$TMPDIR/etc/nftables.d"
echo "modele nft" > "$TMPDIR/etc/tordns/anti-fuite.nft.template"

export PATH="$TMPDIR:$PATH"
export TMPDIR

# Exécuter un sous-shell testant les fonctions
sh -c '
. "%s"

# Remplacer les chemins pour le bac à sable
CONF_NFT="$TMPDIR/etc/nftables.d/10-tordns.nft"
TEMPLATE_NFT="$TMPDIR/etc/tordns/anti-fuite.nft.template"
FICHIER_ORIGINE="$TMPDIR/etc/tordns/dnsmasq.orig"

PORT=5353
DNSMASQ=1
ANTI_FUITE=1
LAN_IFACE=br-lan

# 1. Configuration initiale
configurer_dnsmasq
configurer_anti_fuite

# Vérifier que le relais local sur 5053 a été conservé et 5353 ajouté
servers=$(uci -q get dhcp.@dnsmasq[0].server)
case "$servers" in
	*"127.0.0.1#5053"*"127.0.0.1#5353"*) ;;
	*) echo "ERREUR: 127.0.0.1#5053 perdu ou 127.0.0.1#5353 non ajouté ($servers)" >&2; exit 1 ;;
esac

noresolv=$(uci -q get dhcp.@dnsmasq[0].noresolv)
[ "$noresolv" = "1" ] || { echo "ERREUR: noresolv != 1 ($noresolv)" >&2; exit 1; }
[ -f "$CONF_NFT" ] || { echo "ERREUR: CONF_NFT non créé" >&2; exit 1; }
[ -f "$FICHIER_ORIGINE" ] || { echo "ERREUR: FICHIER_ORIGINE non créé" >&2; exit 1; }

# 2. Appel de stop_service
: >"$TMPDIR/commits"
stop_service

# Vérifier que stop_service N A PAS touché à noresolv, N A PAS commité et N A PAS supprimé CONF_NFT
noresolv_apres=$(uci -q get dhcp.@dnsmasq[0].noresolv)
[ "$noresolv_apres" = "1" ] || { echo "ERREUR: stop_service a remis noresolv à $noresolv_apres" >&2; exit 1; }
[ ! -s "$TMPDIR/commits" ] || { echo "ERREUR: stop_service a commité en flash" >&2; exit 1; }
[ -f "$CONF_NFT" ] || { echo "ERREUR: stop_service a supprimé la règle anti-fuite nftables" >&2; exit 1; }

# 3. Appel de restaurer (désinstallation)
restaurer

# Vérifier que la config originale est restituée
noresolv_restaure=$(uci -q get dhcp.@dnsmasq[0].noresolv)
[ "$noresolv_restaure" = "0" ] || { echo "ERREUR: restaurer n a pas remis noresolv à 0 ($noresolv_restaure)" >&2; exit 1; }
servers_restaures=$(uci -q get dhcp.@dnsmasq[0].server)
case "$servers_restaures" in
	*"127.0.0.1#5053"*) ;;
	*) echo "ERREUR: 127.0.0.1#5053 absent après restauration ($servers_restaures)" >&2; exit 1 ;;
esac
case "$servers_restaures" in
	*"127.0.0.1#5353"*) echo "ERREUR: 127.0.0.1#5353 encore présent après restauration" >&2; exit 1 ;;
	*) ;;
esac
[ ! -f "$CONF_NFT" ] || { echo "ERREUR: CONF_NFT non nettoyé par restaurer" >&2; exit 1; }
'
`, scriptAbs)

	cmd := exec.Command("sh", "-c", testSh)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("échec simulation shell (%v) : %s", err, string(out))
	}
	return nil
}
