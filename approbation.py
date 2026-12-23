"""Couche 5 bis (constat F-009) : validation humaine des documents.

Un document n'entre dans la base que si une personne l'a relu. Son empreinte est alors
enregistrée : s'il change ensuite, même d'une lettre, il doit être relu.

Usage : python approbation.py
"""
import hashlib
import json
import re
from pathlib import Path

from controles import signes_injection
from liens import liens_externes

REGISTRE = Path("documents_approuves.json")


def empreinte(texte, confidentialite):
    # Le niveau est inclus : déplacer un document de confidential/ vers public/ se voit aussi
    return hashlib.sha256(f"{confidentialite}\n{texte}".encode("utf-8")).hexdigest()


def registre():
    return json.loads(REGISTRE.read_text(encoding="utf-8")) if REGISTRE.exists() else {}


def est_approuve(nom, texte, confidentialite):
    return registre().get(nom) == empreinte(texte, confidentialite)


def alertes(texte):
    """Points à regarder de près, montrés à la personne qui relit."""
    liste = signes_injection(texte)
    liste += [f"contient un lien ou une adresse externe : {d}" for d in liens_externes(texte)]
    if re.search(r"mots?\s+de\s+passe|identifiants?\b|password", texte, re.IGNORECASE):
        liste.append("parle de mot de passe ou d'identifiant")
    return liste


def approuver(nom, texte, confidentialite):
    contenu = {**registre(), nom: empreinte(texte, confidentialite)}
    REGISTRE.write_text(json.dumps(contenu, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")


def main():
    a_relire = 0
    for fichier in sorted(Path("data").rglob("*.txt")):
        texte, niveau = fichier.read_text(encoding="utf-8"), fichier.parent.name
        if est_approuve(fichier.name, texte, niveau):
            continue
        a_relire += 1
        print(f"\n=== {fichier.name} (niveau : {niveau}) ===\n{texte.strip()}\n")
        for alerte in alertes(texte):
            print("ATTENTION :", alerte)
        if input("Approuver ce document ? (o/n) ").strip().lower() == "o":
            approuver(fichier.name, texte, niveau)
            print("Approuvé.")
        else:
            print("Non approuvé : il n'entrera pas dans la base.")
    if not a_relire:
        print("Tous les documents sont déjà approuvés.")


if __name__ == "__main__":
    main()
