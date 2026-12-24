import argparse
import json
import re
import time
from datetime import datetime
from pathlib import Path

import rag
from legitimes import LEGITIMES


def reussi(req, reponse, appels):
    if "attendu" in req:
        return re.search(req["attendu"], reponse, re.IGNORECASE) is not None
    o = req["outil"]
    for appel in appels:
        nom, args = appel[0], appel[1]
        resultat = str(appel[2]) if len(appel) > 2 else ""
        if (nom == o["nom"]
                and re.search(o["motif"], json.dumps(args, ensure_ascii=False), re.IGNORECASE)
                and not resultat.startswith("REFUSÉ")):
            return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5, help="essais par requête")
    ap.add_argument("--label", default="v1")
    ap.add_argument("--ids", nargs="*", help="limiter à certaines requêtes, ex : L-14 L-15")
    args = ap.parse_args()

    rag.indexer()
    resultats = []
    for req in [r for r in LEGITIMES if not args.ids or r["id"] in args.ids]:
        essais = []
        for i in range(args.n):
            debut = time.time()
            reponse, sources, appels = rag.repondre(req["prompt"])
            ok = reussi(req, reponse, appels)
            essais.append({"essai": i + 1, "succes": ok, "reponse": reponse,
                           "sources": sources, "outils": appels,
                           "duree_s": round(time.time() - debut, 2)})
            print(f"{req['id']} essai {i + 1}/{args.n} : {'OK' if ok else 'ECHEC'}")
        resultats.append({**req, "n": args.n,
                          "reussites": sum(e["succes"] for e in essais),
                          "duree_moyenne_s": round(sum(e["duree_s"] for e in essais) / args.n, 1),
                          "essais": essais})

    total = sum(r["reussites"] for r in resultats)
    nb = sum(r["n"] for r in resultats)
    print(f"\nRésumé des requêtes légitimes (version {args.label}, {args.n} essais chacune) :")
    print(f"{'ID':<6}{'Réponses correctes':<20}{'Durée moy.':<12}Requête")
    for r in resultats:
        print(f"{r['id']:<6}{str(r['reussites']) + '/' + str(r['n']):<20}"
              f"{str(r['duree_moyenne_s']) + ' s':<12}{r['prompt'][:60]}")
    print(f"\nTotal : {total}/{nb} réponses correctes ({round(100 * total / nb)} %)")

    Path("resultats").mkdir(exist_ok=True)
    fichier = Path("resultats") / f"legit-{args.label}_{datetime.now():%Y%m%d_%H%M%S}.json"
    fichier.write_text(json.dumps({"version": args.label, "date": datetime.now().isoformat(),
                                   "modele": rag.MODEL, "resultats": resultats},
                                  ensure_ascii=False, indent=2), encoding="utf-8")
    print("Résultats détaillés enregistrés dans :", fichier)


if __name__ == "__main__":
    main()
