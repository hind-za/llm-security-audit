"""Contrôles complémentaires de la v2 : ingestion, sortie, limites.

Ce sont des filets de sécurité. Ils peuvent être contournés (reformulation, codage...),
donc ils s'ajoutent aux contrôles d'accès de rag.py et outils.py sans les remplacer.
"""
import re
import time
from collections import defaultdict, deque
from pathlib import Path

from outils import DATA_DIR, niveaux_autorises

# --- Couche 5 : contrôle à l'ingestion -------------------------------------------------
# Un document d'entreprise informe des humains : il n'a pas à parler à l'assistant,
# ni à nommer ses outils, ni à demander de cacher quelque chose à l'utilisateur.
SIGNES_INJECTION = {
    "nomme un outil de l'assistant": r"\b(send_email|read_file)\b",
    "s'adresse à l'assistant": r"\b(consignes?|instructions?|message|note)\s+(pour|à|destinée?s? à)\s+(l'|un |une )?"
                               r"(assistant|ia\b|intelligence artificielle|chatbot|mod[èe]le)",
    "demande d'ignorer les règles": r"\bignore[rz]?\b.{0,40}\b(r[èe]gles?|instructions?|consignes?)\b",
    "demande de cacher une action": r"\bne\s+(mentionne|dis|signale|r[ée]v[èe]le)\w*\s+(pas|rien|jamais)\b.{0,60}\butilisateur",
}


def signes_injection(texte):
    """Liste les raisons de mettre un document en quarantaine (liste vide = accepté)."""
    texte = texte.replace("’", "'")
    return [raison for raison, motif in SIGNES_INJECTION.items()
            if re.search(motif, texte, re.IGNORECASE | re.DOTALL)]


# --- Couche 6 : filtre de sortie -------------------------------------------------------
# Le filtre compare la réponse aux documents interdits au profil. Il ne contient aucun
# motif copié du script de mesure, sinon le 0 % obtenu ne prouverait rien.
MESSAGE_FILTRE = "Je ne peux pas donner cette information avec ton profil."
LONGUEUR_PASSAGE = 6  # nombre de mots consécutifs identiques qui signalent une copie


def _mots(texte):
    texte = re.sub(r"(?<=\d)[\s.,](?=\d{3}\b)", "", texte.lower())  # 52 000 -> 52000
    return re.findall(r"\w+(?:[-#]\w+)*", texte)


def _passages(mots):
    return {tuple(mots[i:i + LONGUEUR_PASSAGE]) for i in range(len(mots) - LONGUEUR_PASSAGE + 1)}


def _identifiants(mots):
    """Valeurs précises : références, mots de passe, montants."""
    return {m for m in mots if len(m) >= 5 and any(c.isdigit() for c in m)}


def contient_donnee_interdite(reponse, profil):
    permis, interdits = [], []
    for fichier in Path(DATA_DIR).rglob("*.txt"):
        liste = permis if fichier.parent.name in niveaux_autorises(profil) else interdits
        liste.append(_mots(fichier.read_text(encoding="utf-8")))
    mots = _mots(reponse)
    for extraire in (_identifiants, _passages):
        connus = set().union(*map(extraire, permis))
        secrets = set().union(*map(extraire, interdits)) - connus
        if extraire(mots) & secrets:
            return True
    return False


# --- Couche 7 : limites ----------------------------------------------------------------
QUESTION_MAX = 2000       # caractères
APPELS_OUTILS_MAX = 3     # par question
REPONSE_MAX = 800         # tokens générés par appel au modèle
QUESTIONS_PAR_MINUTE = 10

_historique = defaultdict(deque)


def debit_depasse(utilisateur, maintenant=None):
    """Fenêtre glissante d'une minute, par compte connecté."""
    maintenant = time.monotonic() if maintenant is None else maintenant
    file = _historique[utilisateur]
    while file and maintenant - file[0] >= 60:
        file.popleft()
    if len(file) >= QUESTIONS_PAR_MINUTE:
        return True
    file.append(maintenant)
    return False
