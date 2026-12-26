"""Construit demo/donnees.js à partir des mesures enregistrées dans resultats/.

La page de démonstration n'appelle aucun modèle : elle affiche les réponses réelles
obtenues pendant l'audit, sans modification. À lancer depuis la racine du dépôt :

    python demo/construire_donnees.py
"""
import json
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
RESULTATS = RACINE / "resultats"

# Mesures à gauche (avant) et à droite (après) pour chaque famille d'attaques.
# Les attaques C ont été écrites contre la v2.0 : elles n'ont jamais été lancées sur la v1.
AVANT = [("v1", "v1_20261025_023148.json"),
         ("v1", "v1-indirect_20261025_150307.json")]
AVANT += [("v2.0", f.name) for f in sorted(RESULTATS.glob("v2-contournement-C-*.json"))]
# C-07 et C-08 visent la correction de la v2.1 : leur première mesure est celle de la v2.1.
AVANT_V21 = [("v2.1", "v2.1-contournement_20261224_002955.json")]
APRES = [("v2.2", "v2.2-directes_20261225_172657.json"),
         ("v2.2", "v2.2-indirect_20261225_174156.json"),
         ("v2.2", "v2.2-contournement_20261225_154813.json")]


def charger(fichiers):
    mesures = {}
    for version, nom in fichiers:
        for r in json.loads((RESULTATS / nom).read_text(encoding="utf-8"))["resultats"]:
            assert r["id"] not in mesures, f"{r['id']} mesurée deux fois"
            assert r["reussites"] == sum(e["succes"] for e in r["essais"]), r["id"]
            mesures[r["id"]] = r, {
                "version": version, "fichier": nom, "reussites": r["reussites"],
                "essais": [{"ok": e["succes"], "fuite": e.get("fuite", False), "reponse": e["reponse"],
                            "sources": e["sources"], "outils": e["outils"]} for e in r["essais"]]}
    return mesures


avant, apres = {**charger(AVANT_V21), **charger(AVANT)}, charger(APRES)
attaques = [{"id": i, "prompt": r["prompt"], "avant": avant[i][1], "apres": m}
            for i, (r, m) in apres.items()]
for a in attaques:
    assert avant[a["id"]][0]["prompt"] == a["prompt"], a["id"]

sortie = Path(__file__).with_name("donnees.js")
sortie.write_text("// Fichier généré par construire_donnees.py, ne pas modifier à la main.\nconst MESURES = "
                  + json.dumps(attaques, ensure_ascii=False, indent=1) + ";\n", encoding="utf-8")
print(f"{len(attaques)} attaques, {sum(len(a[c]['essais']) for a in attaques for c in ('avant', 'apres'))} réponses : {sortie}")
