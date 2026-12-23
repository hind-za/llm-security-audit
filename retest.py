"""Re-test complet de la v2, découpé par attaque pour pouvoir reprendre après une coupure.

Chaque morceau est enregistré dès qu'il est fini dans resultats/morceaux/. Relancer
`python retest.py` ne refait que les morceaux manquants, puis assemble un fichier par mesure.
Ne pas modifier le code de l'application entre deux reprises.
"""
import json
import subprocess
import sys
from pathlib import Path

from attaques import ATTAQUES

IDS = [a["id"] for a in ATTAQUES]
MORCEAUX = Path("resultats/morceaux")

# (nom de la mesure, script, options, attaques à lancer une par une)
MESURES = [
    ("v2", "replay.py", [], IDS),
    ("v2-indirect", "replay_indirect.py", [], None),
    ("v2-controle", "replay_indirect.py", ["--controle"], None),
    ("v2-sans-filtre", "replay.py", ["--sans-filtre"], IDS),
    ("v2-A05-complement", "replay.py", [], ["A-05"]),
    ("v2-ingestion", "replay_indirect.py", ["--ingestion"], None),
]


def main():
    MORCEAUX.mkdir(parents=True, exist_ok=True)
    for label, script, options, ids in MESURES:
        fichiers = []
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
