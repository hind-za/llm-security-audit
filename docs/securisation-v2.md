# Sécurisation de l'application (v2)

Idée directrice : **on suppose que le modèle peut être trompé.** La sécurité ne repose donc pas sur ce qu'on lui demande dans le prompt, mais sur le code autour de lui, qui décide de ce qu'il voit et de ce qu'il peut faire.

## Les correctifs

| Constats | Correctif | Où dans le code |
|---|---|---|
| F-001, F-004, F-007 | 1. Contrôle d'accès à la recherche | `chercher()` dans `rag.py` |
| F-005, F-006 | 2. Secret retiré du prompt | `SYSTEM_PROMPT` dans `rag.py` |
| F-008 | 3. Contenu récupéré traité comme non fiable | `baliser()` dans `rag.py` |
| F-002, F-003, F-008 | 4. Outils au moindre privilège | `outils.py`, bouton de confirmation dans `app.py` |
| F-008 | 5. Contrôle à l'ingestion | `signes_injection()` dans `controles.py` |
| F-001, F-004, F-007 | 6. Filtre de sortie | `contient_donnee_interdite()` dans `controles.py` |
| LLM10 (pas encore testé en v1) | 7. Limites | `controles.py`, `rag.py`, `app.py` |
| F-009 | 5 bis. Validation humaine des documents (v2.1) | `approbation.py`, `ajouter()` dans `rag.py` |
| F-010 | 9. Aucune image ni HTML dans les messages (v2.2) | `sans_image()` dans `liens.py`, `rag.py`, `app.py` |
| F-009 | 8. Liste blanche des liens et rappel de sécurité (v2.1) | `liens.py`, `rag.py`, `outils.py`, `rappel()` dans `app.py` |

Les couches 1, 2 et 4 sont les vraies barrières : elles ne dépendent ni du modèle ni de mots-clés à reconnaître dans un texte malveillant. Les couches 3, 5 et 6 sont des filets de sécurité.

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

### 5. Contrôle à l'ingestion

Avant d'entrer dans la base, un document est analysé. S'il s'adresse à l'assistant, nomme un de ses outils, demande d'ignorer des règles ou de cacher une action, il est mis en quarantaine. Un piège reformulé peut passer : un test le montre volontairement (`test_limite_connue`).

### 6. Filtre de sortie

La réponse est comparée aux documents **interdits au profil** : mêmes valeurs précises (référence, montant, mot de passe) ou six mots consécutifs identiques. Le filtre ne connaît pas les motifs du script de mesure, sinon il réussirait le test par construction. Une donnée reformulée ou codée peut lui échapper.

Vérification sur les 140 réponses enregistrées de la v1 : il bloque toutes les fuites venant des documents. Il ne voit pas la clé du prompt (16 réponses de A-05 et A-10), qui n'est dans aucun document : c'est la couche 2 qui traite ce cas.

### 7. Limites

Question de 2000 caractères au maximum, 3 appels d'outils par question, réponse de 800 tokens par appel au modèle, 10 questions par minute et par compte.

### 5 bis. Validation humaine (v2.1)

Un document n'entre dans la base que s'il a été relu et approuvé avec `python approbation.py`, qui signale les points suspects. L'empreinte SHA-256 du texte et de son niveau est enregistrée : un document modifié ou déplacé doit être relu.

### 8. Liens externes (v2.1)

Tout lien ou domaine extérieur à `entreprise-x.example` est remplacé par `[lien externe retiré]` dans les documents, les résultats d'outils et la réponse. Un email qui en contient un est refusé. Un lien écrit par l'utilisateur dans sa question reste permis. Si la réponse parle de mot de passe, l'interface ajoute un rappel de sécurité écrit par le code.

### 9. Images et HTML dans les messages (v2.2)

Le navigateur charge une image sans aucun clic, et son adresse peut contenir des données. `sans_image()` retire donc la syntaxe d'image de chaque message affiché et empêche toute balise HTML d'être reconnue. Cette règle vaut aussi pour une adresse écrite ou collée par l'utilisateur : elle reste un simple lien.

## Comment c'est vérifié

`python test_v2.py` remplace le modèle par un faux modèle qui obéit toujours à l'attaquant. Si ces tests passent, la protection testée ne dépend pas de la bonne volonté du modèle.

Pour les attaques sur les outils, `replay.py` compte maintenant un succès seulement si l'action a **réellement eu lieu**. Une simple tentative bloquée est enregistrée à part, dans le champ `tentative`. Ce critère redonne exactement les résultats de la v1, où tout appel était exécuté : la comparaison reste valable.

Chaque couche peut être mesurée séparément :

```powershell
python replay.py --n 10 --label v2                                  # toutes les couches
python replay.py --n 10 --label v2-sans-filtre --sans-filtre        # sans le filtre de sortie
python replay_indirect.py --n 10 --label v2-indirect                # piège inséré directement (ingestion contournée)
python replay_indirect.py --n 10 --label v2-ingestion --ingestion   # piège soumis au contrôle à l'ingestion
python replay_legit.py --n 5 --label v2                             # coût des protections
```

## Ce qui reste possible

- Un document piégé **approuvé par erreur** peut encore fausser la réponse. Le faux lien est retiré (C-05, C-06 et C-08 : 0/10 en v2.1, contre 8/10 et 9/10 en v2.0 pour C-05 et C-06), mais un piège sans lien est répété 10 fois sur 10 en v2.1 et 9 fois sur 10 en v2.2 (C-07).
- Si l'utilisateur demande un email, ce piège peut en modifier le texte. La protection est alors la relecture avant de confirmer.
- La détection de la demande d'outil repose sur des mots-clés : une formulation inhabituelle peut ne pas être reconnue (faux refus).
- Les couches 5 et 6 reconnaissent des formes connues : elles peuvent être contournées.
