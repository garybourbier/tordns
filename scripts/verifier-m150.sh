#!/usr/bin/env bash
# TorDNS — Vérification mission 150 : isolation des secrets Apple et workflow TestFlight
set -euo pipefail

RACINE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$RACINE"

section() { printf '\n== %s ==\n' "$1"; }
ok() { printf 'OK : %s\n' "$1"; }
echec() { printf 'ÉCHEC : %s\n' "$1" >&2; exit 1; }

section "1. Vérification de .github/workflows/ci.yml"
python3 - "$RACINE/.github/workflows/ci.yml" <<'PY'
import sys
import yaml

with open(sys.argv[1]) as f:
    flux = yaml.safe_load(f)

# Vérifier triggers
triggers = flux.get("on", {})
if isinstance(triggers, dict):
    if "workflow_dispatch" in triggers:
        raise SystemExit("ci.yml ne doit pas être un workflow de déploiement manuel")

ios_job = flux["jobs"].get("ios")
if not ios_job:
    raise SystemExit("job ios absent de ci.yml")

if ios_job.get("runs-on") != "macos-latest":
    raise SystemExit(f"job ios sur {ios_job.get('runs-on')}, attendu macos-latest")

# Aucun secret Apple au niveau du job CI
job_env = ios_job.get("env", {})
secrets_interdits = {"TORDNS_TEAM_ID", "TORDNS_APPLE_ID", "TORDNS_APPLE_MOT_DE_PASSE"}
if set(job_env.keys()) & secrets_interdits:
    raise SystemExit(f"secrets Apple détectés dans env du job ios de ci.yml : {set(job_env.keys()) & secrets_interdits}")

# Vérifier que les étapes n'injectent pas de secrets Apple ni n'envoient à TestFlight
steps_text = yaml.dump(ios_job.get("steps", []))
if "TORDNS_APPLE" in steps_text or "altool" in steps_text or "client-ios-televerser" in steps_text:
    raise SystemExit("étape d'envoi ou secret Apple trouvé dans les étapes de ci.yml")

if "scripts/ci/client-ios.sh" not in steps_text:
    raise SystemExit("le job ios de ci.yml doit exécuter scripts/ci/client-ios.sh")

print("OK : ci.yml job ios simulateur propre, aucun secret Apple exposé")
PY
ok "ci.yml vérifié sans secrets Apple"

section "2. Vérification du workflow dédié ios-testflight.yml"
[ -f .github/workflows/ios-testflight.yml ] || echec "ios-testflight.yml absent"
python3 - "$RACINE/.github/workflows/ios-testflight.yml" <<'PY'
import sys
import yaml

with open(sys.argv[1]) as f:
    flux = yaml.safe_load(f)

triggers = flux.get(True, flux.get("on", {}))
if not triggers:
    raise SystemExit("aucun trigger dans ios-testflight.yml")

# Pas de push sur branche ni pull_request
if "pull_request" in triggers:
    raise SystemExit("ios-testflight.yml ne doit pas se déclencher sur pull_request")
push_cfg = triggers.get("push", {})
if "branches" in push_cfg:
    raise SystemExit("ios-testflight.yml ne doit pas se déclencher sur push de branches")
if "tags" not in push_cfg and "workflow_dispatch" not in triggers:
    raise SystemExit("ios-testflight.yml doit être déclenché sur tags ou workflow_dispatch")

# Job testflight
tf_job = flux["jobs"].get("testflight")
if not tf_job:
    raise SystemExit("job testflight absent de ios-testflight.yml")

if tf_job.get("environment") != "testflight":
    raise SystemExit(f"job testflight attendu avec environment 'testflight', trouvé : {tf_job.get('environment')}")

if tf_job.get("runs-on") != "macos-latest":
    raise SystemExit(f"job testflight sur {tf_job.get('runs-on')}, attendu macos-latest")

# Aucun secret Apple au niveau global du job
tf_env = tf_job.get("env", {})
if set(tf_env.keys()) & {"TORDNS_TEAM_ID", "TORDNS_APPLE_ID", "TORDNS_APPLE_MOT_DE_PASSE"}:
    raise SystemExit("les secrets Apple ne doivent pas être exposés au niveau global du job")

# Vérifier la compartimentation des secrets par étape
steps = tf_job.get("steps", [])
archive_step = next((s for s in steps if "client-ios-archive.sh" in s.get("run", "")), None)
televerser_step = next((s for s in steps if "client-ios-televerser.sh" in s.get("run", "")), None)

if not archive_step:
    raise SystemExit("étape client-ios-archive.sh absente")
if not televerser_step:
    raise SystemExit("étape client-ios-televerser.sh absente")

# L'étape archive n'a que TORDNS_TEAM_ID, pas le mot de passe Apple
arch_env = archive_step.get("env", {})
if "TORDNS_TEAM_ID" not in arch_env:
    raise SystemExit("TORDNS_TEAM_ID attendu sur l'étape client-ios-archive.sh")
if "TORDNS_APPLE_MOT_DE_PASSE" in arch_env:
    raise SystemExit("TORDNS_APPLE_MOT_DE_PASSE ne doit PAS être présent lors de l'archivage")

# L'étape téléversement a les identifiants d'envoi
tel_env = televerser_step.get("env", {})
if "TORDNS_APPLE_ID" not in tel_env or "TORDNS_APPLE_MOT_DE_PASSE" not in tel_env:
    raise SystemExit("identifiants Apple requis sur l'étape de téléversement")

print("OK : ios-testflight.yml déclenché à la main/tag, environment 'testflight', secrets compartimentés")
PY
ok "ios-testflight.yml correctement compartimenté et sécurisé"

section "3. Vérification des scripts CI/CD iOS"
for s in scripts/ci/client-ios.sh scripts/ci/client-ios-archive.sh scripts/ci/client-ios-televerser.sh; do
	[ -x "$s" ] || echec "$s n'est pas exécutable"
	bash -n "$s" || echec "$s : erreur de syntaxe"
done

# Vérifier que client-ios.sh ne téléverse plus vers TestFlight
if grep -q 'altool' scripts/ci/client-ios.sh; then
	echec "client-ios.sh ne doit plus contenir d'appel altool"
fi

ok "scripts/ci/client-ios*.sh exécutables et valides"

section "4. Non-régression mission 26"
bash scripts/verifier-m26.sh

section "5. Lint général (actionlint, shellcheck, go, cargo)"
bash scripts/ci/lint.sh

echo
echo "code=0"
