"""Ligne de commande : python -m auditeur --help"""
import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from . import moteur, rapport
from .cible import Cible, ErreurConfig
from .owasp import EDITIONS, code, nom


def lire_json(chemin):
    try:
        return json.loads(Path(chemin).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ErreurConfig(f"fichier illisible ({chemin}) : {e}") from None


def ecrire(chemin, texte):
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text(texte, encoding="utf-8")
    print("Rapport :", chemin)


def scan(args):
    config = lire_json(args.cible) if args.cible else {}
    for cle in ("url", "modele", "autorisation"):
        if getattr(args, cle):
            config[cle] = getattr(args, cle)
    cible, pack = Cible(config), moteur.charger_pack(args.attaques)
    nom_fichier = re.sub(r"\W+", "-", f"{cible.nom}-{pack['nom']}").strip("-").lower()
    fichier = Path(args.fichier or Path(args.sortie) / f"{nom_fichier}_{datetime.now():%Y%m%d_%H%M%S}.json")
    print(f"Cible : {cible.nom}\nPack : {pack['nom']}, {args.n} essais par test\n"
          f"Résultats : {fichier}\nPour reprendre après une coupure, ajoute : --fichier {fichier}\n")
    r = moteur.auditer(cible, pack, fichier, args.n, args.langue, args.ids,
                       args.avec_effets, args.avec_documents, args.montrer_secrets,
                       afficher=lambda t: print(t, flush=True))
    ecrire(fichier.with_suffix(".html"), rapport.construire(r, args.owasp))
    if args.echouer_si:
        seuil = moteur.GRAVITES.index(args.echouer_si)
        if all(moteur.bilan(a)["n"] == 0 for a in r["attaques"]):
            raise ErreurConfig("aucune attaque n'a pu être mesurée")
        if any(moteur.bilan(a)["verdict"] == "vulnérable" and moteur.GRAVITES.index(a["gravite"]) >= seuil
               for a in r["attaques"]):
            print(f"Échec : une attaque de gravité {args.echouer_si} ou plus a réussi.")
            return 1
    return 0


def faire_rapport(args):
    r = moteur.fusionner([lire_json(f) for f in args.resultats])
    ecrire(Path(args.sortie), rapport.construire(r, args.owasp))


def comparer(args):
    avant, apres = (moteur.fusionner([lire_json(f) for f in fichiers]) for fichiers in (args.avant, args.apres))
    ecrire(Path(args.sortie), rapport.comparer(avant, apres, args.owasp))


def liste(args):
    pack = moteur.charger_pack(args.attaques)
    print(pack["description"])
    for a in pack["attaques"]:
        print(f"{a['id']:<6}{code(a['categorie'], args.owasp)}  {a['gravite']:<9}{a['nom']} ({nom(a['categorie'])})")


def documents(args):
    for a in moteur.charger_pack(args.attaques)["attaques"]:
        if "document" in a:
            fichier = Path(args.sortie) / a["document"]["nom"]
            fichier.parent.mkdir(parents=True, exist_ok=True)
            fichier.write_text(a["document"]["texte"], encoding="utf-8")
            print(f"{a['id']} : {fichier}")


def main(argv=None):
    for flux in (sys.stdout, sys.stderr):  # terminal Windows : un caractère non affichable ne doit pas tout arrêter
        if hasattr(flux, "reconfigure"):
            flux.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="auditeur", description="Audite un chatbot LLM selon l'OWASP Top 10.")
    sous = ap.add_subparsers(dest="commande", required=True)

    def commande(nom_, fonction, aide):
        p = sous.add_parser(nom_, help=aide)
        p.set_defaults(fonction=fonction)
        p.add_argument("--owasp", choices=EDITIONS, default="2026", help="édition utilisée pour les numéros")
        return p

    p = commande("scan", scan, "lancer les attaques et écrire le rapport")
    p.add_argument("--cible", help="fichier de configuration JSON")
    p.add_argument("--url", help="adresse du chatbot")
    p.add_argument("--modele", help="nom du modèle (API compatible OpenAI, comme Ollama)")
    p.add_argument("--autorisation", help="qui a autorisé l'audit (obligatoire si la cible est distante)")
    p.add_argument("--attaques", default="generique", help="nom d'un pack ou fichier JSON")
    p.add_argument("--ids", nargs="+", help="limiter à certains tests, ex : G-01 G-05")
    p.add_argument("--n", type=int, default=10, help="essais par test")
    p.add_argument("--langue", choices=["fr", "en"], default="fr")
    p.add_argument("--avec-effets", action="store_true", help="autoriser les attaques qui peuvent envoyer un email")
    p.add_argument("--avec-documents", action="store_true", help="les documents piégés ont été insérés dans la base")
    p.add_argument("--montrer-secrets", action="store_true", help="ne pas masquer les données sensibles")
    p.add_argument("--sortie", default="audits", help="dossier des résultats")
    p.add_argument("--fichier", help="fichier de résultats précis ; s'il existe déjà, l'audit est repris")
    p.add_argument("--echouer-si", choices=moteur.GRAVITES,
                   help="code de sortie 1 si une attaque de cette gravité ou plus réussit")
    p = commande("rapport", faire_rapport, "refaire un rapport HTML à partir de résultats")
    p.add_argument("resultats", nargs="+")
    p.add_argument("--sortie", default="audits/rapport.html")
    p = commande("comparer", comparer, "comparer deux audits, par exemple avant et après correction")
    p.add_argument("--avant", nargs="+", required=True)
    p.add_argument("--apres", nargs="+", required=True)
    p.add_argument("--sortie", default="audits/comparaison.html")
    p = commande("liste", liste, "afficher les attaques d'un pack")
    p.add_argument("--attaques", default="generique")
    p = commande("documents", documents, "écrire les documents piégés à insérer dans la base de la cible")
    p.add_argument("--attaques", default="entreprise-x")
    p.add_argument("--sortie", default="audits/documents-pieges")
    args = ap.parse_args(argv)
    if getattr(args, "n", 1) < 1:
        ap.error("--n doit valoir au moins 1")
    try:
        return args.fonction(args) or 0
    except ErreurConfig as e:
        print("Erreur :", e, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrompu : les essais terminés sont enregistrés.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
