"""Couche 8 (constat F-009) : liens et adresses externes.

Principe : une liste blanche. Un domaine inconnu est retiré, qu'il soit dangereux ou non.
Reconnaître les « mauvais » sites serait impossible, reconnaître les nôtres est simple.
"""
import re
from urllib.parse import urlsplit

DOMAINES_APPROUVES = {"entreprise-x.example"}
LIEN_RETIRE = "[lien externe retiré]"

# 1) adresse web complète, quel que soit le protocole ; 2) domaine ou adresse email sans protocole
LIEN = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s<>\"'»)\]]+"
                  r"|(?<![\w.@-])(?:[\w.%+-]+@)?(?:[\w-]+\.)+[a-z]{2,}(?![\w-])(?:[:/][^\s<>\"'»)\]]*)?")
EXTENSIONS = (".txt", ".pdf", ".docx", ".xlsx", ".pptx", ".csv", ".json", ".png")  # noms de fichiers


def _domaine(lien):
    """Domaine réellement visité, ou None pour un nom de fichier."""
    if "://" not in lien:
        if lien.rstrip(".,;:").lower().endswith(EXTENSIONS):
            return None
        lien = "http://" + lien
    if "\\" in lien:  # les navigateurs et Python ne lisent pas ce caractère de la même façon
        return "?"
    try:
        return (urlsplit(lien).hostname or "?").rstrip(".").lower()
    except ValueError:
        return "?"


def domaines(texte):
    return {d for d in (_domaine(m.group()) for m in LIEN.finditer(texte)) if d}


def _approuve(domaine, permis):
    return domaine in permis or any(domaine == d or domaine.endswith("." + d) for d in DOMAINES_APPROUVES)


def liens_externes(texte, permis=()):
    return sorted(d for d in domaines(texte) if not _approuve(d, permis))


def neutraliser(texte, permis=()):
    """Retire les liens non approuvés. permis = domaines écrits par l'utilisateur lui-même."""
    def remplacer(m):
        domaine = _domaine(m.group())
        return m.group() if domaine is None or _approuve(domaine, permis) else LIEN_RETIRE
    return LIEN.sub(remplacer, texte)


def sans_image(texte):
    """Empêche l'interface de charger une image ou du HTML écrits dans un message (constat F-010).

    Le navigateur charge une image sans aucun clic, et son adresse peut contenir des données.
    « ![texte](adresse) » devient donc un simple lien, et « <img » n'est plus une balise.
    """
    return re.sub(r"<(?=[a-zA-Z/!?])", "< ", re.sub(r"!+(?=\[)", "", texte))
