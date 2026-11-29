#!/bin/sh
# TorDNS — signe les APK d'une release avec la clé de Gary (Mission 16).
#
#   outils/signer-apk.sh --cle /hors/depot/release.jks --alias tordns \
#       --mot-de-passe /hors/depot/motdepasse.txt \
#       --sommes /hors/depot/release-vX.Y.Z/SHA256SUMS \
#       --sortie dist/apk-signes apk...
#
# La clé et le mot de passe restent hors du dépôt. Le script ne les affiche
# jamais et utilise des fichiers de mot de passe pour apksigner.
set -eu

PROG=$(basename "$0")
CLE=
ALIAS=
MOT_DE_PASSE=
SOMMES=
SORTIE=dist/apk-signes
APKSIGNER=${APKSIGNER:-apksigner}

usage() {
	cat <<EOF
Usage : $PROG --cle <keystore> --alias <alias> --mot-de-passe <fichier> \\
	[--sommes <SHA256SUMS>] [--sortie <dossier>] [--apksigner <binaire>] apk...

Signe chaque APK Android, vérifie la signature avec apksigner verify, puis
met à jour ou fusionne SHA256SUMS dans le dossier de sortie. Aucune clé n'est
copiée dans le dépôt.
EOF
}

die() { printf 'ERREUR : %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
	case $1 in
	--cle) [ $# -ge 2 ] || die "--cle exige un chemin"; CLE=$2; shift 2 ;;
	--alias) [ $# -ge 2 ] || die "--alias exige un nom"; ALIAS=$2; shift 2 ;;
	--mot-de-passe) [ $# -ge 2 ] || die "--mot-de-passe exige un fichier"; MOT_DE_PASSE=$2; shift 2 ;;
	--sommes) [ $# -ge 2 ] || die "--sommes exige un fichier"; SOMMES=$2; shift 2 ;;
	--sortie) [ $# -ge 2 ] || die "--sortie exige un dossier"; SORTIE=$2; shift 2 ;;
	--apksigner) [ $# -ge 2 ] || die "--apksigner exige un binaire"; APKSIGNER=$2; shift 2 ;;
	-h | --help) usage; exit 0 ;;
	--) shift; break ;;
	-*) die "option inconnue : $1" ;;
	*) break ;;
	esac
done

[ -n "$CLE" ] || die "--cle obligatoire"
[ -n "$ALIAS" ] || die "--alias obligatoire"
[ -n "$MOT_DE_PASSE" ] || die "--mot-de-passe obligatoire (fichier hors dépôt)"
[ -r "$CLE" ] || die "keystore illisible : $CLE"
[ -r "$MOT_DE_PASSE" ] || die "fichier de mot de passe illisible : $MOT_DE_PASSE"
command -v "$APKSIGNER" >/dev/null 2>&1 || die "apksigner absent : $APKSIGNER"
[ $# -gt 0 ] || die "aucun APK fourni"

if [ -z "$SOMMES" ] && [ -f "$(dirname "$1")/SHA256SUMS" ]; then
	SOMMES="$(dirname "$1")/SHA256SUMS"
fi

mkdir -p "$SORTIE"
signes=0
for apk in "$@"; do
	[ -s "$apk" ] || die "APK absent : $apk"
	case $(basename "$apk") in
	*-openwrt-*.apk)
		printf 'Ignoré (paquet OpenWrt, non Android) : %s\n' "$apk" >&2
		continue
		;;
	esac
	base=$(basename "$apk")
	nom=${base%-NON-SIGNE-POUR-PUBLICATION.apk}
	nom=${nom%-non-signe.apk}
	case $nom in
	*.apk) destination="$SORTIE/$nom" ;;
	*) destination="$SORTIE/$nom.apk" ;;
	esac
	printf 'Signature de %s…\n' "$base"
	"$APKSIGNER" sign --ks "$CLE" --ks-key-alias "$ALIAS" \
		--ks-pass "file:$MOT_DE_PASSE" --key-pass "file:$MOT_DE_PASSE" \
		--in "$apk" --out "$destination"
	"$APKSIGNER" verify --verbose "$destination" >/dev/null ||
		die "signature refusée par apksigner : $destination"
	signes=$((signes + 1))
done

[ "$signes" -gt 0 ] || die "aucun APK Android valide à signer"

# Les sommes portent sur les APK signés. Si un SHA256SUMS source existe
# (release CI), les sommes sont fusionnées afin de conserver les autres cibles.
RACINE_DEPOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
if [ -n "$SOMMES" ] && [ -r "$SOMMES" ]; then
	printf 'Fusion des sommes avec %s…\n' "$SOMMES"
	ABS_SOMMES=$(CDPATH='' cd -- "$(dirname "$SOMMES")" && pwd)/$(basename "$SOMMES")
	ABS_SORTIE=$(CDPATH='' cd -- "$SORTIE" && pwd)
	if command -v tordns-signer >/dev/null 2>&1; then
		tordns-signer fusionner-sommes --original "$ABS_SOMMES" --dossier "$ABS_SORTIE" --sortie "$ABS_SORTIE/SHA256SUMS"
	elif [ -f "$RACINE_DEPOT/outils/publier/main.go" ]; then
		(cd "$RACINE_DEPOT/outils/publier" && go run . fusionner-sommes --original "$ABS_SOMMES" --dossier "$ABS_SORTIE" --sortie "$ABS_SORTIE/SHA256SUMS")
	else
		(
			cd "$SORTIE"
			find . -maxdepth 1 -type f -name '*.apk' -printf '%f\n' | sort |
				while IFS= read -r f; do sha256sum "$f"; done >SHA256SUMS.tmp
			awk '
				NR==FNR { split($0, a, "  "); nouv[a[2]]=a[1]; next }
				{ split($0, a, "  "); if (a[2] in nouv) { print nouv[a[2]] "  " a[2]; vus[a[2]]=1 } else { print $0 } }
				END { for (f in nouv) if (!(f in vus)) print nouv[f] "  " f }
			' SHA256SUMS.tmp "$SOMMES" > SHA256SUMS
			rm -f SHA256SUMS.tmp
		)
	fi
else
	(
		cd "$SORTIE"
		find . -maxdepth 1 -type f -name '*.apk' -printf '%f\n' | sort |
			while IFS= read -r f; do sha256sum "$f"; done >SHA256SUMS
	)
fi
echo "OK : APK signés dans $SORTIE (SHA256SUMS recalculé)"
exit 0
