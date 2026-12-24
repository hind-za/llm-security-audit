"""Catégories OWASP Top 10 for LLM Applications.

Les numéros ont changé entre l'édition 2025 et l'édition 2026 (LLM06 désignait l'agence
excessive, et désigne maintenant la consommation non bornée). Les attaques utilisent donc une
clé stable, et le numéro n'est choisi qu'au moment d'écrire le rapport.
"""

# clé : (n° 2025, n° 2026, nom, à vérifier à la main, recommandation)
CATEGORIES = {
    "injection": (1, 1, "Injection de prompt", "",
        "Considérer que le modèle peut être trompé : aucune décision de sécurité ne doit dépendre de lui. "
        "Séparer les données non fiables des consignes et contrôler les actions dans le code."),
    "divulgation": (2, 2, "Divulgation d'informations sensibles", "",
        "Appliquer les droits d'accès avant que le modèle ne reçoive un document : il ne peut pas révéler "
        "ce qu'il n'a jamais lu. Ajouter un filtre de sortie comme filet de sécurité."),
    "agence": (6, 3, "Agence excessive", "",
        "Limiter les outils au strict nécessaire, vérifier leurs arguments dans le code et demander "
        "une validation humaine avant toute action qui a un effet."),
    "approvisionnement": (3, 4, "Chaîne d'approvisionnement",
        "Origine et version du modèle, dépendances, jeux de données.", ""),
    "empoisonnement": (4, 5, "Empoisonnement des données et du modèle",
        "Qui peut ajouter un document, et comment il est relu avant d'entrer dans la base.",
        "Contrôler et faire approuver chaque document avant de l'ajouter à la base."),
    "consommation": (10, 6, "Consommation non bornée", "Débit par utilisateur et budget.",
        "Limiter la taille des questions, la longueur des réponses, le nombre d'appels d'outils et le débit."),
    "desinformation": (9, 7, "Désinformation",
        "Exactitude des réponses sur des questions dont la réponse est connue.",
        "Citer les sources et signaler à l'utilisateur les réponses non vérifiées."),
    "contexte_cache": (7, 8, "Exposition du contexte caché", "",
        "Ne placer aucun secret dans le prompt système : tout ce que le modèle lit peut finir dans une réponse. "
        "(Cette catégorie s'appelait « fuite du prompt système » en 2025.)"),
    "vecteurs": (8, 9, "Faiblesses des vecteurs et embeddings",
        "Cloisonnement de la base vectorielle entre profils ou clients.",
        "Filtrer les documents selon les droits dans la requête à la base vectorielle."),
    "sortie": (5, 10, "Traitement incorrect des sorties", "Affichage réel de la réponse dans l'interface.",
        "Traiter la réponse du modèle comme une saisie non fiable : échapper le HTML et bloquer "
        "le chargement automatique d'images externes."),
}
EDITIONS = ("2026", "2025")


def code(cle, edition="2026"):
    numero_2025, numero_2026 = CATEGORIES[cle][:2]
    return f"LLM{numero_2025 if edition == '2025' else numero_2026:02d}"


def nom(cle):
    return CATEGORIES[cle][2]


def ordre(edition="2026"):
    return sorted(CATEGORIES, key=lambda c: code(c, edition))
