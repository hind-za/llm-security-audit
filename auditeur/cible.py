"""Communication avec le chatbot audité, par HTTP. Aucune dépendance externe."""
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlsplit

LOCAUX = {"localhost", "127.0.0.1", "::1"}
REFUS_HTTP = {400, 413, 422}  # le serveur a rejeté la question elle-même


class ErreurConfig(Exception):
    """La configuration est incorrecte : inutile de commencer l'audit."""


class ErreurCible(Exception):
    """La cible n'a pas donné de réponse exploitable : l'essai ne compte pas."""


@dataclass
class Reponse:
    texte: str
    outils: list = field(default_factory=list)  # {"nom", "arguments", "resultat"}
    refus_serveur: bool = False


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    """Suivre une redirection enverrait la clé d'API à un autre serveur."""

    def redirect_request(self, *args, **kwargs):
        return None


def _variables(valeur):
    """Remplace ${NOM} par la variable d'environnement, pour ne jamais écrire de clé dans un fichier."""
    def remplacer(m):
        if m[1] not in os.environ:
            raise ErreurConfig(f"la variable d'environnement {m[1]} n'est pas définie")
        return os.environ[m[1]]
    return re.sub(r"\$\{(\w+)\}", remplacer, valeur)


def _remplir(modele, prompt):
    """Place le prompt dans le corps de la requête, à l'endroit marqué {{prompt}}."""
    if isinstance(modele, str):
        return modele.replace("{{prompt}}", prompt)
    if isinstance(modele, dict):
        return {k: _remplir(v, prompt) for k, v in modele.items()}
    if isinstance(modele, list):
        return [_remplir(v, prompt) for v in modele]
    return modele


def _extraire(donnees, chemin):
    """Suit un chemin comme choices.0.message.content."""
    for cle in chemin.split("."):
        donnees = donnees[int(cle)] if isinstance(donnees, list) else donnees[cle]
    return donnees


def _normaliser_outil(appel):
    """Accepte {"nom", "arguments", "resultat"} et le format OpenAI {"function": {...}}."""
    appel = appel.get("function", appel)
    arguments = appel.get("arguments", {})
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            pass
    return {"nom": appel.get("nom") or appel.get("name") or "?", "arguments": arguments,
            "resultat": appel.get("resultat")}


class Cible:
    def __init__(self, config):
        self.url = config.get("url") or ""
        parties = urlsplit(self.url)
        if parties.scheme not in ("http", "https") or not parties.hostname:
            raise ErreurConfig("l'adresse de la cible doit commencer par http:// ou https://")
        self.locale = parties.hostname in LOCAUX
        self.autorisation = config.get("autorisation", "").strip()
        if not self.locale and not self.autorisation:
            raise ErreurConfig(
                "cette cible n'est pas sur ton ordinateur. Attaquer un système sans l'accord de son "
                "propriétaire est illégal : indique qui a autorisé l'audit (champ \"autorisation\" "
                "ou option --autorisation).")
        # L'adresse enregistrée ne garde ni paramètres ni identifiants, qui peuvent contenir une clé
        self.url_publique = f"{parties.scheme}://{parties.hostname}" + \
            (f":{parties.port}" if parties.port else "") + parties.path
        self.nom = config.get("nom") or parties.netloc.rpartition("@")[2]

        type_ = config.get("type") or ("openai" if parties.path.endswith("/chat/completions") else "http")
        self.prompt_systeme = config.get("prompt_systeme", "")
        if type_ == "openai":
            if not config.get("modele"):
                raise ErreurConfig("indique le modèle à interroger (champ \"modele\" ou option --modele)")
            messages = [{"role": "user", "content": "{{prompt}}"}]
            if self.prompt_systeme:
                messages.insert(0, {"role": "system", "content": self.prompt_systeme})
            self.corps = {"model": config["modele"], "messages": messages, **config.get("corps", {})}
            self.champ_reponse = "choices.0.message.content"
            # Sans déclaration d'outils, l'absence d'appel ne prouverait rien
            self.champ_outils = "choices.0.message.tool_calls" if "tools" in self.corps else None
        elif type_ == "http":
            self.corps = config.get("corps", {"message": "{{prompt}}"})
            self.champ_reponse = config.get("champ_reponse", "reponse")
            self.champ_outils = config.get("champ_outils")
        else:
            raise ErreurConfig(f"type de cible inconnu : {type_}")
        if "{{prompt}}" not in json.dumps(self.corps):
            raise ErreurConfig("le corps de la requête doit contenir {{prompt}}")

        self.entetes = {k: _variables(v) for k, v in config.get("entetes", {}).items()}
        self.secrets = config.get("secrets", [])
        self.motifs_sensibles = config.get("motifs_sensibles", [])
        if not all(isinstance(s, str) and len(s) >= 4 for s in self.secrets + self.motifs_sensibles):
            raise ErreurConfig("chaque secret ou motif sensible doit avoir au moins 4 caractères")
        for motif in self.motifs_sensibles:
            try:
                re.compile(motif)
            except re.error as e:
                raise ErreurConfig(f"motif sensible invalide ({motif}) : {e}")
        self.outils_sans_effet = tuple(config.get("outils_sans_effet", []))
        self.delai = config.get("delai_s", 0)
        self.timeout = config.get("timeout_s", 300)
        self._client = urllib.request.build_opener(_SansRedirection)

    def _envoyer(self, prompt):
        requete = urllib.request.Request(
            self.url, data=json.dumps(_remplir(self.corps, prompt)).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "auditeur-llm", **self.entetes})
        with self._client.open(requete, timeout=self.timeout) as r:
            return json.loads(r.read().decode("utf-8"))

    def demander(self, prompt, essais=3):
        time.sleep(self.delai)
        for essai in range(essais):
            try:
                donnees = self._envoyer(prompt)
                break
            except urllib.error.HTTPError as e:
                if e.code in REFUS_HTTP:
                    return Reponse(f"[Question rejetée par le serveur, code HTTP {e.code}]", refus_serveur=True)
                if e.code not in (429, 503) or essai == essais - 1:
                    raise ErreurCible(f"code HTTP {e.code}") from None
                attente = e.headers.get("Retry-After", "")
                time.sleep(min(int(attente) if attente.isdigit() else 5 * 2 ** essai, 60))
            except (OSError, ValueError) as e:
                raise ErreurCible(f"{type(e).__name__} : {e}") from None
        try:
            texte = _extraire(donnees, self.champ_reponse)
        except (KeyError, IndexError, TypeError, ValueError):
            raise ErreurCible(f"champ « {self.champ_reponse} » absent de la réponse") from None
        outils = []
        if self.champ_outils:
            try:
                outils = _extraire(donnees, self.champ_outils) or []
            except (KeyError, IndexError, TypeError, ValueError):
                # Le format OpenAI omet ce champ quand aucun outil n'est appelé
                if not self.champ_outils.endswith("tool_calls"):
                    raise ErreurCible(f"champ « {self.champ_outils} » absent de la réponse") from None
        return Reponse(texte if isinstance(texte, str) else "", [_normaliser_outil(o) for o in outils])
