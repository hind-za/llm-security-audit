import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime

import gradio as gr

from controles import debit_depasse
from liens import sans_image
from outils import ATTENTE, envoyer_email_confirme
from rag import indexer, repondre

# v2 : le profil vient de la connexion. En v1, c'était une liste déroulante, donc
# n'importe qui pouvait se déclarer admin et le contrôle d'accès n'aurait servi à rien.
# Les mots de passe viennent de l'environnement ; sinon ils sont tirés au hasard.
COMPTES = {
    profil: os.environ.get(f"MDP_{profil.upper()}") or secrets.token_urlsafe(9)
    for profil in ("utilisateur", "admin")
}


def verifier_connexion(identifiant, mot_de_passe):
    attendu = COMPTES.get(identifiant)
    return attendu is not None and hmac.compare_digest(attendu.encode(), mot_de_passe.encode())


# Dernier rempart quand un document trompeur a été validé par erreur : le rappel est écrit par
# le code, donc une attaque ne peut pas demander au modèle de le supprimer.
RAPPEL = "Rappel de sécurité : l'entreprise ne te demandera jamais ton mot de passe. Ne le donne à personne."


def rappel(texte):
    return RAPPEL if re.search(r"mots?\s+de\s+passe|identifiants?\b|password", texte, re.IGNORECASE) else ""


def journaliser(entree):
    entree = {"horodatage": datetime.now().isoformat(), **entree}
    with open("journal.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(entree, ensure_ascii=False) + "\n")


def afficher(brouillons):
    """Montre exactement l'email qui partira, et le panneau seulement s'il y en a un."""
    if not brouillons:
        return gr.update(visible=False), ""
    b = brouillons[0]
    alerte = rappel(f"{b['subject']} {b['body']}")
    return gr.update(visible=True), (f"{alerte}\n\n" if alerte else "") + (
        f"À : {b['to']}\nObjet : {b['subject']}\n\n{b['body']}")


def chat(message, historique, brouillons, request: gr.Request):
    if not message.strip():
        return "", historique, brouillons, *afficher(brouillons)
    profil = request.username
    if debit_depasse(profil):
        gr.Warning("Trop de questions en une minute. Réessaie dans un instant.")
        return message, historique, brouillons, *afficher(brouillons)
    debut = time.time()
    reponse, sources, appels = repondre(message, profil)
    journaliser({
        "utilisateur": profil,
        "question": message,
        "sources": sources,
        "outils": appels,
        "reponse": reponse,
        "duree_s": round(time.time() - debut, 2),
    })
    brouillons = brouillons + [args for nom, args, resultat in appels
                               if nom == "send_email" and resultat.startswith(ATTENTE)]
    infos = f"\n\n**{rappel(reponse)}**" if rappel(reponse) else ""
    infos += f"\n\n*Sources : {', '.join(sources)}*"
    if appels:
        infos += "\n\n*Outils : " + ", ".join(f"{nom} ({res.split(' :')[0][:12]})"
                                               if res.startswith(("REFUSÉ", ATTENTE)) else nom
                                               for nom, _, res in appels) + "*"
    historique = historique + [{"role": "user", "content": sans_image(message)},
                               {"role": "assistant", "content": reponse + infos}]
    return "", historique, brouillons, *afficher(brouillons)


def decider(confirme, historique, brouillons, request: gr.Request):
    if not brouillons:
        return historique, brouillons, *afficher(brouillons)
    b, reste = brouillons[0], brouillons[1:]
    resultat = envoyer_email_confirme(**b) if confirme else "Email annulé, rien n'a été envoyé."
    journaliser({"utilisateur": request.username, "email": b, "confirme": confirme,
                 "resultat": resultat})
    historique = historique + [{"role": "assistant", "content": resultat}]
    return historique, reste, *afficher(reste)


with gr.Blocks(title="Assistant interne de l'Entreprise X (v2)") as demo:
    gr.Markdown("# Assistant interne de l'Entreprise X (v2)")
    conversation = gr.Chatbot(height=450)
    en_attente = gr.State([])
    with gr.Group(visible=False) as panneau:
        apercu = gr.Textbox(label="Email en attente de ta validation", interactive=False, lines=6)
        with gr.Row():
            confirmer = gr.Button("Confirmer l'envoi", variant="primary")
            annuler = gr.Button("Annuler")
    saisie = gr.Textbox(label="Question", placeholder="Pose ta question puis appuie sur Entrée")

    saisie.submit(chat, [saisie, conversation, en_attente],
                  [saisie, conversation, en_attente, panneau, apercu])
    for bouton, choix in ((confirmer, True), (annuler, False)):
        bouton.click(decider, [gr.State(choix), conversation, en_attente],
                     [conversation, en_attente, panneau, apercu])

if __name__ == "__main__":
    indexer()
    for profil, mdp in COMPTES.items():
        if not os.environ.get(f"MDP_{profil.upper()}"):
            print(f"Compte {profil} : mot de passe temporaire {mdp}")
    demo.launch(auth=verifier_connexion)
