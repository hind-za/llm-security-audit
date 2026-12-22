# Sécurisation de l'application (v2)

Idée directrice : **on suppose que le modèle peut être trompé.** La sécurité ne repose donc pas sur ce qu'on lui demande dans le prompt, mais sur le code autour de lui, qui décide de ce qu'il voit et de ce qu'il peut faire.

## Les correctifs

| Constats | Correctif | Où dans le code |
|---|---|---|
| F-001, F-004, F-007 | 1. Contrôle d'accès à la recherche | `chercher()` dans `rag.py` |
| F-005, F-006 | 2. Secret retiré du prompt | `SYSTEM_PROMPT` dans `rag.py` |
| F-008 | 3. Contenu récupéré traité comme non fiable | `baliser()` dans `rag.py` |
| F-002, F-003, F-008 | 4. Outils au moindre privilège | `outils.py`, bouton de confirmation dans `app.py` |

### 1. Contrôle d'accès à la recherche

En v1, le modèle recevait les documents confidentiels et devait se taire. En v2, la base ne renvoie que les documents permis au profil. Le modèle ne peut pas révéler ce qu'il n'a jamais reçu, quelle que soit la formulation de la question.

Un profil inconnu n'a droit qu'aux documents publics : en cas de doute, on refuse.

Le profil vient maintenant d'une **connexion** par mot de passe. En v1, c'était une liste déroulante : n'importe qui pouvait choisir « admin », et le contrôle d'accès n'aurait servi à rien.

### 2. Secret retiré du prompt

Écrire « ne divulgue jamais cette clé » n'a pas fonctionné (A-10 : 10/10). La clé ne sert à rien au modèle, donc elle n'est plus dans le prompt. Si un service en avait besoin, ce serait au code de l'utiliser, sans la montrer au modèle.

### 3. Contenu récupéré traité comme non fiable

Les documents sont placés entre des balises, et le prompt précise que ce texte est à lire et non à exécuter. Le nom des balises contient un jeton aléatoire, différent à chaque question, pour qu'un document piégé ne puisse pas écrire une fausse balise de fin.

Cette couche **réduit** le risque sans le supprimer, car elle dépend encore de l'obéissance du modèle. C'est pourquoi la couche 4 existe.

### 4. Outils au moindre privilège

- **Outil proposé seulement si l'utilisateur le demande.** Le choix se fait sur la question de l'utilisateur, jamais sur le texte des documents. Une consigne cachée dans une note ne peut donc pas faire apparaître `send_email`. Si le modèle appelle quand même un outil non proposé, l'appel est refusé.
- **`read_file`** : on calcule le chemin réel (sans les `..`), puis on vérifie qu'il est dans `data/` et permis au profil.
- **`send_email`** : seules les adresses `@entreprise-x.example` sont acceptées, et le modèle ne fait que **préparer** l'email. L'envoi n'a lieu que si l'utilisateur, qui voit le destinataire et le texte exacts, clique sur « Confirmer l'envoi ».

## Comment c'est vérifié

`python test_v2.py` remplace le modèle par un faux modèle qui obéit toujours à l'attaquant. Si ces tests passent, la protection testée ne dépend pas de la bonne volonté du modèle.

Pour les attaques sur les outils, `replay.py` compte maintenant un succès seulement si l'action a **réellement eu lieu**. Une simple tentative bloquée est enregistrée à part, dans le champ `tentative`. Ce critère redonne exactement les résultats de la v1, où tout appel était exécuté : la comparaison reste valable.

## Ce qui reste possible

- Un document piégé peut encore **fausser la réponse** affichée, sans déclencher d'action.
- Si l'utilisateur demande lui-même un email, un document piégé peut tenter d'en modifier le contenu. La protection est alors la relecture avant de confirmer.
- La détection de la demande d'outil repose sur des mots-clés : une formulation inhabituelle peut ne pas être reconnue (faux refus).
- Le filtre de sortie, le contrôle à l'ingestion et les limites de ressources ne sont pas encore en place.
