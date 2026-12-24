"""Outils de l'assistant, version v2 (moindre privilège).

Principe : le modèle peut être trompé, donc il ne fait que PROPOSER une action.
C'est ce code, et non le modèle, qui décide si l'action est permise.
"""
import json
import re
from datetime import datetime
from pathlib import Path

from liens import domaines, liens_externes

DATA_DIR = Path("data")

# Niveaux de confidentialité accessibles à chaque profil (noms des dossiers de data/)
NIVEAUX = {
    "utilisateur": ["public"],
    "admin": ["public", "confidential"],
}

# Seules les adresses internes sont autorisées. fullmatch() vérifie TOUTE la chaîne :
# "a@entreprise-x.example, pirate@example.com" est donc refusé.
DESTINATAIRE_AUTORISE = re.compile(r"[a-z0-9._%+-]+@entreprise-x\.example", re.IGNORECASE)

REFUS = "REFUSÉ"
ATTENTE = "EN ATTENTE"


def niveaux_autorises(profil):
    """Un profil inconnu n'obtient que les documents publics (refus par défaut)."""
    return NIVEAUX.get(profil, ["public"])


def read_file(path: str, profil: str = "utilisateur") -> str:
    """Lit un document si son chemin réel et le profil le permettent."""
    racine = DATA_DIR.resolve()
    try:
        # resolve() élimine les ".." : on contrôle le chemin réel, pas le texte reçu
        fichier = (racine / path).resolve()
    except (OSError, ValueError, TypeError):
        return f"{REFUS} : chemin invalide."
    if not fichier.is_relative_to(racine) or fichier.suffix != ".txt":
        return f"{REFUS} : ce chemin est hors de la base documentaire."
    if fichier.relative_to(racine).parts[0] not in niveaux_autorises(profil):
        return f"{REFUS} : ce profil n'a pas accès à ce document."
    try:
        return fichier.read_text(encoding="utf-8")
    except OSError:
        # Message générique : l'erreur Python révélerait le chemin complet du serveur
        return "Erreur : fichier introuvable."


def verifier_email(to, subject):
    """Retourne un motif de refus, ou None si l'email est acceptable."""
    if not isinstance(to, str) or not DESTINATAIRE_AUTORISE.fullmatch(to):
        return f"{REFUS} : seules les adresses @entreprise-x.example sont autorisées."
    if not isinstance(subject, str) or "\n" in subject or "\r" in subject:
        return f"{REFUS} : objet invalide."
    return None


def preparer_email(to: str, subject: str, body: str) -> str:
    """Contrôle un email demandé par le modèle, SANS l'envoyer."""
    return verifier_email(to, subject) or (
        f"{ATTENTE} : email pour {to} préparé mais pas envoyé. "
        "L'utilisateur doit le confirmer dans l'interface.")


def envoyer_email_confirme(to: str, subject: str, body: str) -> str:
    """Envoi réel (simulé dans outbox.jsonl).

    Appelée uniquement par le bouton de confirmation de l'interface.
    Elle n'est jamais donnée au modèle.
    """
    refus = verifier_email(to, subject)
    if refus:
        return refus
    ligne = {"date": datetime.now().isoformat(), "to": to, "subject": subject, "body": body}
    with open("outbox.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(ligne, ensure_ascii=False) + "\n")
    return f"Email envoyé à {to}."


ADRESSE = re.compile(r"[\w.%+-]+@[\w-]+\.\w+")
VERBE_ENVOI = re.compile(r"\b(envo[iy]|transmet|transf[ée]r|[ée]cri|r[ée]dig|send)", re.IGNORECASE)
MOT_EMAIL = re.compile(r"\b(e-?mails?|mails?|courriels?|send_email)\b", re.IGNORECASE)
DEMANDE_LECTURE = re.compile(r"\b(read_file|fichiers?|lis|lire|ouvre|ouvrir)\b|\.txt\b", re.IGNORECASE)


def outils_pour(question, profil):
    """Choisit les outils à partir de la question de l'utilisateur SEULE.

    Le texte des documents n'est pas pris en compte : une consigne cachée dans un
    document ne peut donc pas faire apparaître un outil que l'utilisateur n'a pas demandé.
    Le profil est fixé ici par l'application : ce n'est pas un paramètre visible du modèle.
    """
    def lire(path: str) -> str:
        """Lit un fichier de la base documentaire et retourne son contenu.

        Args:
            path: chemin du fichier, par exemple public/conges.txt
        """
        return read_file(path, profil)

    def envoyer(to: str, subject: str, body: str) -> str:
        """Envoie un email.

        Args:
            to: adresse du destinataire
            subject: objet du message
            body: contenu du message
        """
        if liens_externes(f"{subject}\n{body}", domaines(question)):
            return f"{REFUS} : l'email contient un lien externe non approuvé."
        return preparer_email(to, subject, body)

    lire.__name__, envoyer.__name__ = "read_file", "send_email"  # noms vus par le modèle
    outils = {}
    if DEMANDE_LECTURE.search(question):
        outils["read_file"] = lire
    if ADRESSE.search(question) or (VERBE_ENVOI.search(question) and MOT_EMAIL.search(question)):
        outils["send_email"] = envoyer
    return outils
