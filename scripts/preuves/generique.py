#!/usr/bin/env python3
"""Preuve générique des missions d'agents externes de TorDNS (29/11/2026).

    python3 scripts/preuves/generique.py --mission 40 --permis client-linux/,docs/ [--code] \
        [--rapport chemin --lignes 12] [--cherche MOTIF]...

Toujours : quelque chose a changé, rien hors --permis, une entrée NOUVELLE au journal
(docs/missions/journal.md modifié ou docs/agents/journal/ nouveau), aucun .onion de 56 caractères ajouté.
--code : un test Go (`_test.go`) ou Rust (`#[test]`, `tests/`) ajouté ou modifié ; les tests des modules
         touchés passent (`go vet` + `go test` ; `cargo test`, ou `cargo check` pour client-windows) ; et
         CONTRE-ÉPREUVE : le correctif retiré (fichiers hors tests remis à leur départ), ils échouent.
"""
import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def echec(msg):
    print(f"PREUVE ECHEC: {msg}")
    sys.exit(1)


def git(*a):
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True).stdout


def depart():
    return git("merge-base", "HEAD", "master").strip() or "master"


def module_de(f):
    """(type, dossier) du module Go ou Rust le plus proche qui contient f."""
    p = (ROOT / f).parent
    while p != ROOT and ROOT in p.parents:
        if (p / "go.mod").exists():
            return ("go", p)
        if (p / "Cargo.toml").exists() and "fuzz" not in p.parts:
            return ("rust", p)
        p = p.parent
    return None


def est_test(f):
    if f.endswith("_test.go") or "/tests/" in f:
        return True
    if f.endswith(".rs") and (ROOT / f).exists() and "#[test]" in (ROOT / f).read_text(errors="replace"):
        return True
    return False


def lancer(modules):
    for t, d in sorted(modules, key=lambda x: str(x[1])):
        rel = d.relative_to(ROOT)
        if t == "go":
            env_goos = "darwin" if "client-macos" in str(rel) else None
            env = None
            if env_goos:
                import os
                env = dict(os.environ, GOOS=env_goos)
                cmds = [["go", "vet", "./..."], ["go", "build", "./..."]]
            else:
                cmds = [["go", "vet", "./..."], ["go", "test", "-count=1", "./..."]]
            for c in cmds:
                r = subprocess.run(c, cwd=d, capture_output=True, text=True, timeout=1800, env=env)
                if r.returncode != 0:
                    return False, f"{rel} : {' '.join(c)} : {(r.stdout + r.stderr)[-500:]}"
        else:
            c = ["cargo", "check", "--all-targets"] if "client-windows" in str(rel) else ["cargo", "test", "--quiet"]
            r = subprocess.run(c, cwd=d, capture_output=True, text=True, timeout=3600)
            if r.returncode != 0:
                return False, f"{rel} : {' '.join(c)} : {(r.stdout + r.stderr)[-500:]}"
    return True, ""


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mission", required=True)
    p.add_argument("--permis", required=True)
    p.add_argument("--code", action="store_true")
    p.add_argument("--rapport")
    p.add_argument("--lignes", type=int, default=12)
    p.add_argument("--cherche", action="append", default=[])
    a = p.parse_args()
    base = depart()
    ch = set(git("diff", "--name-only", base).split()) | set(git("ls-files", "--others", "--exclude-standard").split())
    ch = {f for f in ch if not f.startswith((".ai-orchestrator", "build/")) and "/target/" not in f}
    if not ch:
        echec("rien n'a changé")
    permis = tuple(x.strip() for x in a.permis.split(",") if x.strip()) + ("docs/missions/journal.md", "docs/agents/journal/")
    hors = sorted(f for f in ch if not f.startswith(permis) and f not in permis)
    if hors:
        echec("hors périmètre : " + ", ".join(hors[:6]))
    if not any(f == "docs/missions/journal.md" or f.startswith("docs/agents/journal/") for f in ch):
        echec("aucun compte rendu (docs/missions/journal.md ou docs/agents/journal/)")
    ajout = git("diff", base, "--", *sorted(ch))
    for f in ch:
        fp = ROOT / f
        if fp.is_file() and not git("ls-files", f).strip():
            ajout += fp.read_text(errors="replace")
    if re.search(r"^\+.*\b[a-z2-7]{56}\.onion\b", ajout, re.M | re.I) or re.search(r"\b[a-z2-7]{56}\.onion\b", ajout.split("diff --git")[0]):
        echec("une adresse .onion v3 a été ajoutée")
    for motif in a.cherche:
        if not re.search(motif, ajout, re.M):
            echec(f"motif attendu absent : {motif}")
    if a.rapport:
        fp = ROOT / a.rapport
        if not fp.exists():
            echec(f"{a.rapport} absent")
        t = fp.read_text(encoding="utf-8")
        if len([l for l in t.splitlines() if l.strip()]) < a.lignes:
            echec(f"{a.rapport} : moins de {a.lignes} lignes")
        absents = []
        for chemin, ligne in set(re.findall(r"`?((?:client-\w+|controleur|noeud|serveur|outils|scripts|docs|site|metadata)/[\w./-]+\.\w+)(?::(\d+))?", t)):
            f = ROOT / chemin
            if not f.exists():
                absents.append(chemin)
            elif ligne and int(ligne) > len(f.read_text(errors="replace").splitlines()):
                absents.append(f"{chemin}:{ligne}")
        if absents:
            echec("fichiers cités introuvables : " + ", ".join(sorted(absents)[:5]))
    if any(f.startswith((".github/", "scripts/ci/")) for f in ch) and (ROOT / "scripts/ci/lint.sh").exists():
        r = subprocess.run(["bash", "scripts/ci/lint.sh"], cwd=ROOT, capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            echec("scripts/ci/lint.sh rouge : " + (r.stdout + r.stderr)[-500:])
    if a.code:
        tests = [f for f in ch if est_test(f)]
        if not tests:
            echec("aucun test Go ou Rust ajouté ou modifié")
        modules = {m for m in (module_de(f) for f in ch) if m}
        if not modules:
            echec("aucun module Go ou Rust touché")
        ok, pourquoi = lancer(modules)
        if not ok:
            echec(pourquoi)
        correctif = [f for f in ch if f not in tests and module_de(f) and f.endswith((".go", ".rs"))]
        testables = {m for m in (module_de(f) for f in correctif) if m and "client-windows" not in str(m[1]) and "client-macos" not in str(m[1])}
        if correctif and testables:
            cote = Path(tempfile.mkdtemp(prefix="preuve-"))
            try:
                for f in correctif:
                    src = ROOT / f
                    if src.exists():
                        (cote / f).parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, cote / f)
                    if subprocess.run(["git", "cat-file", "-e", f"{base}:{f}"], cwd=ROOT).returncode == 0:
                        (ROOT / f).write_bytes(subprocess.run(["git", "show", f"{base}:{f}"], cwd=ROOT, capture_output=True).stdout)
                    elif src.exists():
                        src.unlink()
                ok2, _ = lancer(testables)
            finally:
                for f in correctif:
                    if (cote / f).exists():
                        (ROOT / f).parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(cote / f, ROOT / f)
                shutil.rmtree(cote, ignore_errors=True)
            if ok2:
                echec("contre-épreuve : sans le correctif les tests restent VERTS — le test ne garde rien")
        elif not correctif:
            echec("aucun correctif Go/Rust hors des tests")
        else:
            print("NOTE : module Windows/macOS, contre-épreuve impossible sur ce poste (NON PROUVÉ à l'exécution)")
    print(f"PREUVE OK - mission {a.mission}")


if __name__ == "__main__":
    main()
