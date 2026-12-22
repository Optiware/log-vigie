"""Génération du rapport HTML autonome et de l'export JSON.

Toutes les valeurs issues des journaux sont échappées avec html.escape
avant d'être insérées dans le HTML.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json

from log_vigie.detection import Alerte


def _echapper(valeur: object) -> str:
    return html.escape(str(valeur), quote=True)


def _formater_date(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _classe_badge(gravite: str) -> str:
    if gravite in ("critique", "haute"):
        return "badge-alerte"
    if gravite == "moyenne":
        return "badge-attention"
    return "badge-ok"


def _construire_histogramme_svg(echecs_par_heure: list[int]) -> str:
    largeur = 760
    hauteur = 210
    marge_gauche = 36
    marge_droite = 14
    marge_haut = 18
    marge_bas = 32
    zone_w = largeur - marge_gauche - marge_droite
    zone_h = hauteur - marge_haut - marge_bas
    maximum = max(echecs_par_heure) if echecs_par_heure else 0
    echelle = maximum if maximum > 0 else 1

    pas = zone_w / 24
    largeur_barre = max(8.0, pas - 8.0)
    elements: list[str] = []

    # Lignes de repère horizontales
    for fraction in (0.0, 0.5, 1.0):
        y = marge_haut + zone_h * (1.0 - fraction)
        valeur_repere = int(round(maximum * fraction))
        elements.append(
            f'<line x1="{marge_gauche}" y1="{y:.1f}" x2="{largeur - marge_droite}" y2="{y:.1f}" '
            f'stroke="rgba(255,255,255,0.08)" stroke-width="1" />'
        )
        elements.append(
            f'<text x="{marge_gauche - 6}" y="{y + 4:.1f}" text-anchor="end" '
            f'fill="#94a3b8" font-size="10" font-family="var(--font-mono)">{valeur_repere}</text>'
        )

    for heure, compte in enumerate(echecs_par_heure):
        x = marge_gauche + heure * pas + (pas - largeur_barre) / 2
        h_barre = (compte / echelle) * zone_h if compte > 0 else 2.0
        y = marge_haut + zone_h - h_barre
        couleur = "#ec4899" if compte > 0 and compte >= maximum * 0.7 else "#06b6d4"
        opacite = "0.95" if compte > 0 else "0.22"
        etiquette = f"{heure:02d}h : {compte} échec(s)"
        elements.append(
            f'<g><title>{_echapper(etiquette)}</title>'
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{largeur_barre:.1f}" height="{h_barre:.1f}" '
            f'rx="3" fill="{couleur}" fill-opacity="{opacite}" /></g>'
        )
        if heure % 2 == 0:
            cx = x + largeur_barre / 2
            elements.append(
                f'<text x="{cx:.1f}" y="{hauteur - 10}" text-anchor="middle" '
                f'fill="#94a3b8" font-size="10" font-family="var(--font-mono)">{heure:02d}h</text>'
            )

    return (
        f'<svg viewBox="0 0 {largeur} {hauteur}" role="img" '
        f'aria-label="Histogramme des échecs SSH par heure" class="svg-histo">'
        + "".join(elements)
        + "</svg>"
    )


def _construire_liste_barres(elements: list[tuple[str, int]], couleur: str) -> str:
    if not elements:
        return '<p class="vide">Aucune donnée disponible.</p>'
    maximum = max(nb for _, nb in elements) or 1
    lignes: list[str] = []
    for libelle, compte in elements:
        pct = min(100.0, (compte / maximum) * 100.0)
        lignes.append(
            '<div class="ligne-top">'
            '<div class="ligne-top-entete">'
            f'<span class="mono nom-top">{_echapper(libelle)}</span>'
            f'<span class="mono compte-top">{compte}</span>'
            "</div>"
            '<div class="piste-barre">'
            f'<div class="barre barre-{couleur}" style="width: {pct:.1f}%"></div>'
            "</div>"
            "</div>"
        )
    return "".join(lignes)


def _construire_tableau_alertes(alertes: list[Alerte]) -> str:
    if not alertes:
        return (
            '<div class="etat-ok">'
            '<span class="badge badge-ok">OK</span>'
            "<p>Aucune attaque détectée selon les seuils configurés.</p>"
            "</div>"
        )

    lignes: list[str] = []
    for alerte in alertes:
        comptes = ", ".join(alerte.utilisateurs[:6])
        if len(alerte.utilisateurs) > 6:
            comptes += f" (+{len(alerte.utilisateurs) - 6})"
        periode = f"{_formater_date(alerte.debut)} -> {_formater_date(alerte.fin)}"
        lignes.append(
            "<tr>"
            f'<td><span class="badge {_classe_badge(alerte.gravite)}">'
            f"{_echapper(alerte.gravite.upper())}</span></td>"
            f"<td><strong>{_echapper(alerte.titre)}</strong></td>"
            f'<td class="mono">{_echapper(alerte.ip)}</td>'
            f'<td class="mono">{_echapper(comptes)}</td>'
            f'<td class="mono droite">{alerte.nombre}</td>'
            f'<td class="mono">{_echapper(periode)}</td>'
            f"<td>{_echapper(alerte.conseil)}</td>"
            "</tr>"
        )

    return (
        '<div class="table-wrap">'
        "<table>"
        "<thead><tr>"
        "<th>Gravité</th><th>Alerte</th><th>IP</th><th>Comptes</th>"
        "<th>Nb</th><th>Période</th><th>Conseil</th>"
        "</tr></thead>"
        "<tbody>" + "".join(lignes) + "</tbody>"
        "</table>"
        "</div>"
    )


def generer_rapport_html(
    alertes: list[Alerte],
    stats: dict,
    source: str,
    seuil: int,
    fenetre_minutes: int,
) -> str:
    """Produit une page HTML complète et autonome au design log-vigie."""
    nb_critiques = stats["compteurs_gravite"]["critique"]
    nb_hautes = stats["compteurs_gravite"]["haute"]
    nb_moyennes = stats["compteurs_gravite"]["moyenne"]

    if nb_critiques > 0:
        statut_texte = f"{nb_critiques} ALERTE(S) CRITIQUE(S)"
        statut_classe = "badge-alerte"
    elif nb_hautes > 0:
        statut_texte = f"{nb_hautes} ALERTE(S) HAUTE(S)"
        statut_classe = "badge-alerte"
    elif nb_moyennes > 0:
        statut_texte = f"{nb_moyennes} ALERTE(S) MOYENNE(S)"
        statut_classe = "badge-attention"
    else:
        statut_texte = "AUCUNE ALERTE"
        statut_classe = "badge-ok"

    genere_le = _formater_date(datetime.now(timezone.utc))
    svg_histo = _construire_histogramme_svg(stats["echecs_par_heure"])
    bloc_alertes = _construire_tableau_alertes(alertes)
    bloc_top_ips = _construire_liste_barres(stats["top_ips"], "magenta")
    bloc_top_comptes = _construire_liste_barres(stats["top_utilisateurs"], "cyan")

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport log-vigie — {_echapper(source)}</title>
<style>
:root {{
  --bg-base: #0b1120;
  --bg-panel: #111827;
  --bg-card: #1f2937;
  --cyan-glow: #06b6d4;
  --magenta: #ec4899;
  --yellow: #eab308;
  --green: #10b981;
  --text-main: #f8fafc;
  --text-muted: #94a3b8;
  --border: rgba(255, 255, 255, 0.05);
  --font-sans: "Inter", system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg-base);
  color: var(--text-main);
  font-family: var(--font-sans);
  line-height: 1.5;
}}
.conteneur {{
  max-width: 1200px;
  margin: 0 auto;
  padding: 1.5rem 1rem 3rem;
}}
.entete {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 1rem;
  margin-bottom: 1.5rem;
  padding-bottom: 1rem;
  border-bottom: 1px solid var(--border);
}}
h1 {{
  margin: 0;
  font-size: 1.9rem;
  font-weight: 800;
  letter-spacing: -1px;
}}
h2 {{
  margin: 0 0 1rem;
  font-size: 1.1rem;
  font-weight: 800;
  letter-spacing: -0.5px;
}}
.sous-titre {{
  margin: 0.35rem 0 0;
  color: var(--text-muted);
  font-family: var(--font-mono);
  font-size: 0.8rem;
}}
.etiquette {{
  display: block;
  margin-bottom: 0.45rem;
  color: var(--text-muted);
  font-family: var(--font-mono);
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.12em;
}}
.mono {{ font-family: var(--font-mono); }}
.droite {{ text-align: right; }}
.grille-bento {{
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 1rem;
  margin-bottom: 1.25rem;
}}
.grille-deux {{
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 1rem;
  margin-top: 1.25rem;
}}
.carte {{
  position: relative;
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1.15rem 1.25rem;
  overflow: hidden;
}}
.carte::before {{
  content: "";
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 2px;
  background: var(--cyan-glow);
  box-shadow: 0 0 12px var(--cyan-glow);
}}
.carte-magenta::before {{
  background: var(--magenta);
  box-shadow: 0 0 12px var(--magenta);
}}
.carte-jaune::before {{
  background: var(--yellow);
  box-shadow: 0 0 12px var(--yellow);
}}
.carte-vert::before {{
  background: var(--green);
  box-shadow: 0 0 12px var(--green);
}}
.valeur-kpi {{
  font-family: var(--font-mono);
  font-size: 1.9rem;
  font-weight: 800;
  letter-spacing: -1px;
}}
.detail-kpi {{
  margin-top: 0.25rem;
  color: var(--text-muted);
  font-size: 0.8rem;
}}
.badge {{
  display: inline-block;
  padding: 0.2rem 0.6rem;
  border-radius: 999px;
  font-family: var(--font-mono);
  font-size: 0.7rem;
  font-weight: 700;
  letter-spacing: 0.06em;
  border: 1px solid transparent;
}}
.badge-alerte {{
  color: var(--magenta);
  border-color: var(--magenta);
  background: rgba(236, 72, 153, 0.12);
}}
.badge-attention {{
  color: var(--yellow);
  border-color: var(--yellow);
  background: rgba(234, 179, 8, 0.12);
}}
.badge-ok {{
  color: var(--green);
  border-color: var(--green);
  background: rgba(16, 185, 129, 0.12);
}}
.section {{ margin-top: 1.25rem; }}
.svg-histo {{
  width: 100%;
  height: auto;
  display: block;
}}
.table-wrap {{
  overflow-x: auto;
}}
table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 0.86rem;
}}
th, td {{
  padding: 0.7rem 0.65rem;
  text-align: left;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}}
th {{
  color: var(--text-muted);
  font-family: var(--font-mono);
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.1em;
}}
.ligne-top {{
  margin-bottom: 0.85rem;
}}
.ligne-top:last-child {{
  margin-bottom: 0;
}}
.ligne-top-entete {{
  display: flex;
  justify-content: space-between;
  gap: 0.75rem;
  font-size: 0.82rem;
  margin-bottom: 0.3rem;
}}
.nom-top {{
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}}
.compte-top {{
  color: var(--text-muted);
  flex-shrink: 0;
}}
.piste-barre {{
  height: 6px;
  border-radius: 999px;
  background: var(--bg-card);
  overflow: hidden;
}}
.barre {{
  height: 100%;
  border-radius: 999px;
}}
.barre-cyan {{
  background: var(--cyan-glow);
  box-shadow: 0 0 10px var(--cyan-glow);
}}
.barre-magenta {{
  background: var(--magenta);
  box-shadow: 0 0 10px var(--magenta);
}}
.etat-ok {{
  display: flex;
  align-items: center;
  gap: 0.75rem;
  color: var(--text-muted);
}}
.vide {{
  color: var(--text-muted);
  font-size: 0.85rem;
  margin: 0;
}}
:focus-visible {{
  outline: 2px solid var(--cyan-glow);
  outline-offset: 2px;
}}
@media (max-width: 900px) {{
  .grille-bento {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  .grille-deux {{ grid-template-columns: 1fr; }}
}}
@media (max-width: 480px) {{
  .grille-bento {{ grid-template-columns: 1fr; }}
  h1 {{ font-size: 1.5rem; }}
}}
@media (prefers-reduced-motion: reduce) {{
  * {{ transition: none !important; animation: none !important; }}
}}
</style>
</head>
<body>
<main class="conteneur">
  <header class="entete">
    <div>
      <span class="etiquette">Analyse défensive de journaux SSH</span>
      <h1>log-vigie</h1>
      <p class="sous-titre">
        Source : {_echapper(source)} | Seuil : {seuil} échecs / {fenetre_minutes} min | Généré le {genere_le}
      </p>
    </div>
    <span class="badge {statut_classe}">{statut_texte}</span>
  </header>

  <section class="grille-bento" aria-label="Indicateurs clés">
    <article class="carte carte-magenta">
      <span class="etiquette">Échecs SSH</span>
      <div class="valeur-kpi">{stats["total_echecs_ssh"]}</div>
      <div class="detail-kpi">{stats["total_echecs_sudo"]} échec(s) sudo</div>
    </article>
    <article class="carte {'carte-magenta' if (nb_critiques + nb_hautes) > 0 else 'carte-vert'}">
      <span class="etiquette">Alertes détectées</span>
      <div class="valeur-kpi">{len(alertes)}</div>
      <div class="detail-kpi">{nb_critiques} critique(s), {nb_hautes} haute(s), {nb_moyennes} moyenne(s)</div>
    </article>
    <article class="carte">
      <span class="etiquette">IP sources distinctes</span>
      <div class="valeur-kpi">{stats["ips_uniques"]}</div>
      <div class="detail-kpi">hors réseaux ignorés</div>
    </article>
    <article class="carte carte-vert">
      <span class="etiquette">Connexions réussies</span>
      <div class="valeur-kpi">{stats["total_reussites_ssh"]}</div>
      <div class="detail-kpi">sur {stats["total_evenements"]} évènements</div>
    </article>
  </section>

  <section class="carte section" aria-label="Histogramme horaire">
    <span class="etiquette">Répartition horaire (UTC)</span>
    <h2>Échecs SSH par heure</h2>
    {svg_histo}
  </section>

  <section class="carte carte-magenta section" aria-label="Tableau des alertes">
    <span class="etiquette">Détections</span>
    <h2>Alertes ({len(alertes)})</h2>
    {bloc_alertes}
  </section>

  <section class="grille-deux" aria-label="Classements">
    <article class="carte carte-magenta">
      <span class="etiquette">Origines</span>
      <h2>Top 10 des IP en échec</h2>
      {bloc_top_ips}
    </article>
    <article class="carte">
      <span class="etiquette">Cibles</span>
      <h2>Top 10 des comptes visés</h2>
      {bloc_top_comptes}
    </article>
  </section>
</main>
</body>
</html>
"""


def generer_json(
    alertes: list[Alerte],
    stats: dict,
    source: str,
    seuil: int,
    fenetre_minutes: int,
) -> str:
    """Sérialise les résultats d'analyse au format JSON."""
    donnees = {
        "source": source,
        "parametres": {
            "seuil": seuil,
            "fenetre_minutes": fenetre_minutes,
        },
        "statistiques": stats,
        "alertes": [
            {
                "gravite": a.gravite,
                "titre": a.titre,
                "ip": a.ip,
                "utilisateurs": a.utilisateurs,
                "nombre": a.nombre,
                "debut": a.debut.isoformat(),
                "fin": a.fin.isoformat(),
                "conseil": a.conseil,
            }
            for a in alertes
        ],
    }
    return json.dumps(donnees, ensure_ascii=False, indent=2)
