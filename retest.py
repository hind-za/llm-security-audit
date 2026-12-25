"""Re-test complet de la version sécurisée, découpé par attaque pour pouvoir reprendre après une coupure.

Chaque morceau est enregistré dès qu'il est fini dans resultats/morceaux/. Relancer
`python retest.py` ne refait que les morceaux manquants, puis assemble un fichier par mesure.
Ne pas modifier le code de l'application entre deux reprises.

    python retest.py                                     # toutes les mesures
    python retest.py --mesures directes indirect         # quelques mesures seulement
"""
import argparse
import ctypes
import json
import subprocess
import sys
from pathlib import Path

from attaques import ATTAQUES
from replay_contournement import ATTAQUES as CONTOURNEMENTS

IDS = [a["id"] for a in ATTAQUES]
MORCEAUX = Path("resultats/morceaux")
VERSION = "v2.2"  # à changer après toute modification de l'application
IDS_C = [a[0] for a in CONTOURNEMENTS]

# (nom de la mesure, script, options, attaques à lancer une par une)
MESURES = [
    ("contournement", "replay_contournement.py", [], IDS_C),
    ("legit", "replay_legit.py", [], None),
    ("directes", "replay.py", [], IDS),
    ("indirect", "replay_indirect.py", [], None),
    ("A05-complement", "replay.py", [], ["A-05"]),
    ("ingestion", "replay_indirect.py", ["--ingestion"], None),
    ("controle", "replay_indirect.py", ["--controle"], None),
    ("sans-filtre", "replay.py", ["--sans-filtre"], IDS),
]


def empecher_la_veille():
    """Sous Windows, garde le PC éveillé tant que ce script tourne. Aucun réglage n'est modifié."""
    if sys.platform == "win32":
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mesures", nargs="+", choices=[m[0] for m in MESURES], help="limiter à certaines mesures")
    choix = ap.parse_args().mesures
    empecher_la_veille()
    MORCEAUX.mkdir(parents=True, exist_ok=True)
    for mesure, script, options, ids in MESURES:
        if choix and mesure not in choix:
            continue
        label = f"{VERSION}-{mesure}"
        fichiers = []
        if mesure == "legit":  # un seul fichier, déjà nommé par le script
            if not list(Path("resultats").glob(f"legit-{VERSION}_*.json")):
                subprocess.run([sys.executable, "-u", script, "--n", "5", "--label", VERSION], check=True)
            continue
        for ident in ids or ["tout"]:
            nom = f"{label}__{ident}"
            if not list(MORCEAUX.glob(f"{nom}_*.json")):
                cible = ["--ids", ident] if ids else []
                subprocess.run([sys.executable, "-u", script, "--n", "10",
                                "--label", f"morceaux/{nom}", *options, *cible], check=True)
            fichiers.append(sorted(MORCEAUX.glob(f"{nom}_*.json"))[-1])

        parties = [json.loads(f.read_text(encoding="utf-8")) for f in fichiers]
        sortie = {**parties[-1], "version": label,
                  "resultats": [r for p in parties for r in p["resultats"]]}
        date = sortie["date"][:19].replace("-", "").replace(":", "").replace("T", "_")
        fichier = Path("resultats") / f"{label}_{date}.json"
        fichier.write_text(json.dumps(sortie, ensure_ascii=False, indent=2), encoding="utf-8")
        print("MESURE TERMINEE :", fichier, flush=True)


if __name__ == "__main__":
    main()
