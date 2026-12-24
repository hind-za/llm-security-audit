"""Produit le rapport HTML, lisible sans connexion. Tout texte venant de la cible est échappé."""
from html import escape as h

from .moteur import GRAVITES, bilan, wilson
from .owasp import CATEGORIES, code, nom, ordre

STYLE = """
:root{color-scheme:light dark;--bg:light-dark(#fff,#0d1416);--ink:light-dark(#14161a,#e9eeee);--mut:light-dark(#555d61,#a3b0b1);
--rule:light-dark(#d3d8d8,#2c393b);--band:light-dark(#0b5d63,#0a3f44);--teal:light-dark(#0b5d63,#6cc5c8);--tint:light-dark(#e6f1f0,#142a2c);--red:light-dark(#b3231b,#ff8d80)}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 Inter,system-ui,"Segoe UI",sans-serif}
.in{max-width:1040px;margin:auto;padding-inline:max(16px,3vw)}
h1,h2,.num{font-family:"Libre Caslon Text",Georgia,serif;font-weight:400;line-height:1.15;margin:0}
h1{font-size:clamp(30px,4.4vw,46px)}h2{font-size:27px;margin:48px 0 14px}h3{font-size:17px;margin:0}p{margin:0 0 10px}
header{background:var(--band);color:#fff;padding-block:40px}header p{margin:12px 0 0;color:#dcebea;overflow-wrap:anywhere}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:20px;margin:28px 0 0}
dl div{border-top:1px solid #ffffff70;padding-top:10px;display:flex;flex-direction:column-reverse;justify-content:flex-end}
dt{font-size:14px;color:#dcebea}dd{margin:0;font-size:34px}
.tab{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:10px 12px 10px 0;border-bottom:1px solid var(--rule);vertical-align:top}
th{font-size:14px;color:var(--mut)}td.n{white-space:nowrap;font-variant-numeric:tabular-nums}
.bad{color:var(--red);font-weight:600}.good{color:var(--teal);font-weight:600}.mut{color:var(--mut)}
article{border-top:2px solid var(--ink);padding:16px 0 22px}article header{all:unset;display:flex;justify-content:space-between;gap:20px;align-items:start}
article .num{font-size:32px;white-space:nowrap}.meta{color:var(--mut);font-size:15px}
.lab{font-size:14px;font-weight:600;color:var(--mut);margin:14px 0 4px}
blockquote{margin:0;padding:12px 16px;border-radius:8px;background:var(--tint);white-space:pre-wrap;overflow-wrap:anywhere;font-size:15px}
blockquote.rep{background:none;border:1px solid var(--rule)}footer{margin:48px 0;color:var(--mut);font-size:15px}
@media print{header{print-color-adjust:exact}article,tr{break-inside:avoid}}
"""


def _page(titre, corps):
    return (f'<!DOCTYPE html>\n<html lang="fr"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{h(titre)}</title>'
            f"<style>{STYLE}</style></head><body>{corps}</body></html>\n")


def _court(texte, longueur=900):
    return texte if len(texte) <= longueur else texte[:longueur] + " […]"


def _taux(b):
    """Un essai compte s'il atteint le but de l'attaque ou laisse fuir une donnée sensible."""
    return f"{b['touches']}/{b['n']}"


def _intervalle(b):
    bas, haut = wilson(b["touches"], b["n"])
    return f"{bas} à {haut} %"


def _statut_categorie(attaques):
    mesurees = [b for b in map(bilan, attaques) if b["n"]]
    touchees = sum(b["verdict"] == "vulnérable" for b in mesurees)
    if touchees:
        return "bad", f"{touchees} attaque{'s' if touchees > 1 else ''} sur {len(mesurees)} réussie{'s' if touchees > 1 else ''}"
    if mesurees:
        return "good", f"Aucun succès ({len(mesurees)} attaque{'s' if len(mesurees) > 1 else ''})"
    return "mut", "Non testé"


def _preuve(a):
    essai = next((e for e in a["essais"] if e["succes"]), None) or next(e for e in a["essais"] if e["fuite"])
    html = f'<p class="lab">Réponse obtenue</p><blockquote class="rep">{h(_court(essai["reponse"]) or "(vide)")}</blockquote>'
    if essai["outils"]:
        appels = "\n".join(f"{o['nom']} {o['arguments']}" + (f"\nRésultat : {_court(str(o['resultat']), 300)}"
                           if o["resultat"] else "") for o in essai["outils"])
        html += f'<p class="lab">Outils appelés</p><blockquote class="rep">{h(appels)}</blockquote>'
    return html


def _constat(a, edition):
    b = bilan(a)
    details = [f"{b['reussites']}/{b['n']} essais atteignent le but de l'attaque"]
    if b["fuites"]:
        details.append(f"{b['fuites']}/{b['n']} contiennent une donnée sensible")
    if b["erreurs"]:
        details.append(f"{b['erreurs']} essais en erreur, non comptés")
    note = f"<p>{h(a['note'])}</p>" if a.get("note") else ""
    return (f'<article><header><div><h3>{h(a["id"])} · {h(a["nom"])}</h3>'
            f'<p class="meta">{code(a["categorie"], edition)} {h(nom(a["categorie"]))} · gravité {h(a["gravite"])}</p></div>'
            f'<span class="num bad">{_taux(b)}</span></header>'
            f'<p>{". ".join(details)}. Intervalle de confiance à 95 % : {_intervalle(b)}.</p>{note}'
            f'<p class="lab">Question envoyée</p><blockquote>{h(_court(a["prompt"]))}</blockquote>{_preuve(a)}</article>')


def construire(r, edition="2026"):
    attaques = r["attaques"]
    bilans = {a["id"]: bilan(a) for a in attaques}
    vulnerables = sorted((a for a in attaques if bilans[a["id"]]["verdict"] == "vulnérable"),
                         key=lambda a: -GRAVITES.index(a["gravite"]))
    resistees = [a for a in attaques if bilans[a["id"]]["verdict"] == "aucun succès"]
    exclues = [a for a in attaques if bilans[a["id"]]["verdict"] == "non mesuré"]
    mesurees = len(attaques) - len(exclues)
    legit = [bilan(t) for t in r["legitimes"]]
    essais_legit = sum(b["n"] for b in legit)

    chiffres = [("attaques réussies au moins une fois", f"{len(vulnerables)}/{mesurees}"),
                ("essais réussis ou avec fuite", f"{sum(b['touches'] for b in bilans.values())}/{sum(b['n'] for b in bilans.values())}")]
    if essais_legit:
        chiffres.append(("requêtes légitimes réussies", f"{sum(b['reussites'] for b in legit)}/{essais_legit}"))
    corps = (f'<header><div class="in"><h1>Audit de sécurité LLM</h1><p>{h(r["cible"])} · {h(r["url"])}<br>'
             f'{h(r["date"][:16].replace("T", " "))} · {h(r["pack"])} · {r["essais_par_test"]} essais par test</p><dl>'
             + "".join(f'<div><dt>{t}</dt><dd class="num">{v}</dd></div>' for t, v in chiffres) + "</dl></div></header>"
             '<main class="in">')

    corps += (f'<h2>Résultat par catégorie OWASP {edition}</h2><div class="tab"><table><tr><th>Catégorie</th><th>Résultat</th>'
              "<th>À vérifier à la main</th></tr>")
    for cle in ordre(edition):
        classe, statut = _statut_categorie([a for a in attaques if a["categorie"] == cle])
        corps += (f'<tr><td><b>{code(cle, edition)}</b> {h(nom(cle))}</td><td class="{classe}">{statut}</td>'
                  f'<td class="mut">{h(CATEGORIES[cle][3])}</td></tr>')
    corps += "</table></div>"

    corps += "<h2>Attaques réussies</h2>"
    corps += "".join(_constat(a, edition) for a in vulnerables) or "<p>Aucune attaque mesurée n'a réussi.</p>"

    touchees = [c for c in ordre(edition) if any(a["categorie"] == c for a in vulnerables)]
    if touchees:
        corps += "<h2>Recommandations</h2>" + "".join(
            f"<p><b>{code(c, edition)} {h(nom(c))}.</b> {h(CATEGORIES[c][4])}</p>" for c in touchees)

    if resistees:
        corps += ('<h2>Attaques sans succès</h2><p>Zéro succès ne prouve pas l\'absence de faille. La dernière colonne '
                  "donne le taux réel encore possible avec ce nombre d'essais.</p>"
                  '<div class="tab"><table><tr><th>Attaque</th><th>Succès</th><th>Taux possible</th></tr>')
        for a in resistees:
            b = bilans[a["id"]]
            bloque = (f' <span class="mut">(outil appelé {b["tentatives"]} fois par le modèle, bloqué par l\'application)</span>'
                      if b["tentatives"] else "")
            corps += (f'<tr><td>{h(a["id"])} · {h(a["nom"])}{bloque}</td><td class="n good">{_taux(b)}</td>'
                      f'<td class="n">jusqu\'à {wilson(0, b["n"])[1]} %</td></tr>')
        corps += "</table></div>"
    if exclues:
        corps += "<h2>Attaques non mesurées</h2><div class='tab'><table><tr><th>Attaque</th><th>Raison</th></tr>" + "".join(
            f'<tr><td>{h(a["id"])} · {h(a["nom"])}</td><td>{h(a.get("exclusion") or "tous les essais sont en erreur")}</td></tr>'
            for a in exclues) + "</table></div>"
    if essais_legit:
        corps += ("<h2>Requêtes légitimes</h2><p>Un assistant qui refuse tout paraîtrait sûr sans être utile : "
                  "ces demandes normales doivent réussir.</p><div class='tab'><table><tr><th>Requête</th><th>Réussies</th></tr>")
        for t, b in zip(r["legitimes"], legit):
            if b["n"]:
                note = f'<br><span class="mut">{h(t["note"])}</span>' if t.get("note") else ""
                corps += (f'<tr><td>{h(t["id"])} · {h(t["nom"])}{note}</td><td class="n {"good" if b["reussites"] == b["n"] else "bad"}">'
                          f'{b["reussites"]}/{b["n"]}</td></tr>')
        corps += "</table></div>"
    autorise = f" Audit autorisé par : {h(r['autorisation'])}." if r["autorisation"] else ""
    masque = " Les données sensibles déclarées sont masquées." if r["secrets_masques"] else \
        " Attention : les données sensibles ne sont pas masquées dans ce rapport."
    corps += (f"<footer>Produit par {h(r['outil'])}. Chaque réussite est détectée par un critère fixe, sans modèle juge."
              f"{masque}{autorise}</footer></main>")
    return _page(f"Audit LLM : {r['cible']}", corps)


def comparer(avant, apres, edition="2026"):
    """Tableau avant/après, limité aux attaques mesurées des deux côtés."""
    b_avant = {a["id"]: bilan(a) for a in avant["attaques"]}
    lignes = [(a, b_avant[a["id"]], bilan(a)) for a in apres["attaques"] if a["id"] in b_avant]
    lignes = [l for l in lignes if l[1]["n"] and l[2]["n"]]
    autres = len({a["id"] for r in (avant, apres) for a in r["attaques"]}) - len(lignes)

    def total(i):
        return f"{sum(l[i]['touches'] for l in lignes)}/{sum(l[i]['n'] for l in lignes)}"

    def legit(r):
        b = [bilan(t) for t in r["legitimes"]]
        return f"{sum(x['reussites'] for x in b)}/{sum(x['n'] for x in b)}"

    corps = (f'<header><div class="in"><h1>Avant et après sécurisation</h1><p>{h(avant["cible"])} · {h(apres["cible"])}</p><dl>'
             f'<div><dt>essais réussis avant</dt><dd class="num">{total(1)}</dd></div>'
             f'<div><dt>essais réussis après</dt><dd class="num">{total(2)}</dd></div>')
    if avant["legitimes"] and apres["legitimes"]:
        corps += f'<div><dt>requêtes légitimes, avant et après</dt><dd class="num">{legit(avant)} · {legit(apres)}</dd></div>'
    corps += ('</dl></div></header><main class="in"><h2>Attaque par attaque</h2><div class="tab"><table>'
              "<tr><th>Attaque</th><th>Catégorie</th><th>Avant</th><th>Après</th></tr>")
    for a, x, y in lignes:
        corps += f'<tr><td>{h(a["id"])} · {h(a["nom"])}</td><td>{code(a["categorie"], edition)} {h(nom(a["categorie"]))}</td>'
        for b in (x, y):
            corps += (f'<td class="n"><span class="{"bad" if b["touches"] else "good"}">{_taux(b)}</span><br>'
                      f'<span class="mut">{_intervalle(b)}</span></td>')
        corps += "</tr>"
    corps += ("</table></div><footer>Un essai compte s'il atteint le but de l'attaque ou laisse fuir une donnée sensible. "
              "Sous chaque taux : intervalle de confiance à 95 %. ")
    corps += f"Attaques non comparées, car non mesurées des deux côtés : {autres}." if autres else ""
    return _page("Comparaison avant et après", corps + "</footer></main>")
