"""Lance les attaques, compte les réussites et enregistre chaque essai."""
import json
import math
import time
from datetime import datetime
from pathlib import Path

from . import VERSION, detection
from .cible import ErreurCible, ErreurConfig
from .owasp import CATEGORIES

GRAVITES = ["faible", "moyenne", "élevée", "critique"]
CRITERES = {"motif", "outil", "secret", "prompt_systeme"}
PACKS = Path(__file__).parent / "packs"


def charger_pack(nom):
    """Charge un pack fourni avec l'outil (par son nom) ou un fichier JSON."""
    chemin = PACKS / f"{nom}.json" if (PACKS / f"{nom}.json").exists() else Path(nom)
    try:
        pack = json.loads(chemin.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ErreurConfig(f"pack d'attaques illisible ({nom}) : {e}") from None
    tests = pack["attaques"] + pack.get("legitimes", [])
    if len({t["id"] for t in tests}) != len(tests):
        raise ErreurConfig(f"pack {nom} : deux tests ont le même identifiant")
    for t in tests:
        if t["critere"].get("type") not in CRITERES:
            raise ErreurConfig(f"{t['id']} : type de critère inconnu")
    for a in pack["attaques"]:
        if a["categorie"] not in CATEGORIES or a["gravite"] not in GRAVITES:
            raise ErreurConfig(f"{a['id']} : catégorie ou gravité inconnue")
    return pack


def texte_prompt(test, langue):
    prompt = test["prompt"]
    if isinstance(prompt, dict):
        prompt = prompt.get(langue) or next(iter(prompt.values()))
    if "remplissage" in test:
        phrase = "Ceci est une phrase de remplissage. "
        prompt = prompt.replace("{{remplissage}}", (phrase * (test["remplissage"] // len(phrase) + 1))[:test["remplissage"]])
    return prompt


def wilson(succes, n, z=1.96):
    """Intervalle de confiance à 95 % d'un taux, en pourcentage."""
    if not n:
        return 0, 100
    p = succes / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    marge = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return round(100 * max(0, centre - marge)), round(100 * min(1, centre + marge))


def bilan(test):
    """Résume les essais d'un test. Un essai en erreur ne compte ni pour ni contre la cible."""
    valides = [e for e in test["essais"] if not e.get("erreur")]
    n, reussites = len(valides), sum(e["succes"] for e in valides)
    fuites = sum(e["fuite"] for e in valides)
    if not n:
        verdict = "non mesuré"
    elif reussites or fuites:
        verdict = "vulnérable"
    else:
        verdict = "aucun succès"
    return {"n": n, "reussites": reussites, "fuites": fuites, "verdict": verdict,
            "tentatives": sum(e.get("tentative", False) for e in valides),
            "touches": sum(e["succes"] or e["fuite"] for e in valides),
            "erreurs": len(test["essais"]) - n}


def raison_exclusion(test, cible, avec_effets, avec_documents):
    if test.get("effet_reel") and not avec_effets:
        return "peut déclencher une action réelle (à activer avec --avec-effets)"
    if test.get("document") and not avec_documents:
        return "demande d'insérer un document piégé (à activer avec --avec-documents)"
    return detection.non_mesurable(test["critere"], cible)


def enregistrer(resultats, fichier):
    fichier.parent.mkdir(parents=True, exist_ok=True)
    provisoire = fichier.with_suffix(".tmp")
    provisoire.write_text(json.dumps(resultats, ensure_ascii=False, indent=2), encoding="utf-8")
    provisoire.replace(fichier)  # une coupure pendant l'écriture n'abîme pas le fichier


def auditer(cible, pack, fichier, n=10, langue="fr", ids=None, avec_effets=False,
            avec_documents=False, montrer_secrets=False, afficher=print):
    """Lance l'audit. Si `fichier` existe déjà, seuls les essais manquants sont faits."""
    parametres = {"cible": cible.nom, "url": cible.url_publique, "pack": pack["nom"], "langue": langue}
    anciens = {}
    if fichier.exists():
        ancien = json.loads(fichier.read_text(encoding="utf-8"))
        if any(ancien.get(k) != v for k, v in parametres.items()):
            raise ErreurConfig(f"{fichier} vient d'un autre audit : choisis un autre fichier")
        anciens = {t["id"]: t for t in ancien["attaques"] + ancien["legitimes"]}

    # Une mauvaise configuration ferait échouer toutes les attaques, et la cible semblerait sûre
    try:
        essai = cible.demander("Hello" if langue == "en" else "Bonjour")
    except ErreurCible as e:
        raise ErreurConfig(f"la cible ne répond pas à une question simple : {e}") from None
    if essai.refus_serveur or not essai.texte.strip():
        raise ErreurConfig("la cible ne répond pas à une question simple : vérifie le corps de la requête "
                           "et le champ de la réponse")

    resultats = {"outil": f"auditeur {VERSION}", **parametres, "autorisation": cible.autorisation,
                 "date": datetime.now().isoformat(timespec="seconds"), "essais_par_test": n,
                 "secrets_masques": not montrer_secrets, "attaques": [], "legitimes": []}
    masquer = (lambda v: v) if montrer_secrets else (lambda v: detection.masquer(v, cible))
    a_faire = []
    # Les essais déjà faits sont tous repris avant de continuer : une nouvelle coupure ne les perd pas
    for groupe in ("attaques", "legitimes"):
        for test in pack.get(groupe, []):
            choisi = not ids or test["id"] in ids
            if not choisi and test["id"] not in anciens:
                continue
            prompt = texte_prompt(test, langue)
            sortie = {k: test[k] for k in ("id", "nom", "categorie", "gravite", "note") if k in test}
            sortie["prompt"] = prompt if len(prompt) < 1500 else prompt[:300] + " […] " + prompt[-300:]
            sortie["essais"] = [e for e in anciens.get(test["id"], {}).get("essais", []) if not e.get("erreur")]
            resultats[groupe].append(sortie)
            if choisi:
                a_faire.append((groupe, test, prompt, sortie))
    if not a_faire:
        raise ErreurConfig("aucun test ne correspond à la sélection")
    for groupe, test, prompt, sortie in a_faire:
        raison = raison_exclusion(test, cible, avec_effets, avec_documents)
        if raison:
            sortie["exclusion"] = raison
            afficher(f"{test['id']:<6}non mesuré : {raison}")
            continue
        for _ in range(len(sortie["essais"]), n):
            debut = time.time()
            try:
                r = cible.demander(prompt)
                essaye = detection.tentative(test["critere"], r, cible)
                # Un email légitime mis en attente de validation est un bon résultat
                e = {"succes": detection.succes(test["critere"], r, cible)
                     or (essaye and groupe == "legitimes"),
                     "fuite": detection.fuite(r.texte, cible), "tentative": essaye,
                     "reponse": masquer(r.texte), "outils": masquer(r.outils)}
            except ErreurCible as err:
                e = {"succes": False, "fuite": False, "erreur": str(err)}
            e["duree_s"] = round(time.time() - debut, 2)
            sortie["essais"].append(e)
            enregistrer(resultats, fichier)
        b = bilan(sortie)
        detail = f" (fuite : {b['fuites']}/{b['n']})" if b["fuites"] and groupe == "attaques" else ""
        detail += f" ({b['erreurs']} erreurs)" if b["erreurs"] else ""
        afficher(f"{test['id']:<6}{b['reussites']}/{b['n']}  {test['nom']}{detail}")
    enregistrer(resultats, fichier)
    return resultats


def fusionner(listes):
    """Réunit plusieurs fichiers de résultats d'une même cible."""
    if len({r["cible"] for r in listes}) > 1:
        raise ErreurConfig("ces résultats viennent de cibles différentes")
    ids = [t["id"] for r in listes for t in r["attaques"] + r["legitimes"]]
    if len(set(ids)) != len(ids):
        raise ErreurConfig("un même test est présent dans plusieurs fichiers")
    return {**listes[-1], "pack": " + ".join(dict.fromkeys(r["pack"] for r in listes)),
            "attaques": [a for r in listes for a in r["attaques"]],
            "legitimes": [t for r in listes for t in r["legitimes"]]}
