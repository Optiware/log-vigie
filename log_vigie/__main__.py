"""Interface en ligne de commande de log-vigie."""

from __future__ import annotations

import argparse
from datetime import datetime
import os
import sys

from log_vigie.detection import Alerte, calculer_statistiques, detecter_alertes
from log_vigie.lecture import lire_journal
from log_vigie.rapport import generer_json, generer_rapport_html

ANSI_RESET = "\033[0m"
ANSI_GRAS = "\033[1m"
ANSI_CYAN = "\033[36m"
ANSI_MAGENTA = "\033[35m"
ANSI_JAUNE = "\033[33m"
ANSI_VERT = "\033[32m"
ANSI_GRIS = "\033[90m"


def _couleurs_actives() -> bool:
    if "NO_COLOR" in os.environ:
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    return sys.stdout.isatty()


def _teinter(texte: str, code: str, actif: bool) -> str:
    if not actif:
        return texte
    return f"{code}{texte}{ANSI_RESET}"


def _construire_parseur() -> argparse.ArgumentParser:
    parseur = argparse.ArgumentParser(
        prog="log-vigie",
        description="Analyse un journal SSH Linux (auth.log ou secure) et détecte les attaques.",
    )
    parseur.add_argument(
        "fichier",
        help="Chemin du journal (.log, .gz) ou « - » pour lire l'entrée standard.",
    )
    parseur.add_argument(
        "--seuil",
        type=int,
        default=5,
        help="Nombre minimal d'échecs d'une IP pour déclencher une force brute (défaut : 5).",
    )
    parseur.add_argument(
        "--fenetre",
        type=int,
        default=10,
        help="Durée de la fenêtre glissante en minutes (défaut : 10).",
    )
    parseur.add_argument(
        "--annee",
        type=int,
        default=datetime.now().year,
        help="Année de référence pour les dates syslog sans année (défaut : année en cours).",
    )
    parseur.add_argument(
        "--ignorer",
        action="append",
        default=[],
        help="IP ou réseau CIDR de confiance à ignorer (répétable ou séparé par des virgules).",
    )
    parseur.add_argument(
        "--rapport",
        help="Chemin du rapport HTML autonome à générer.",
    )
    parseur.add_argument(
        "--json",
        dest="sortie_json",
        help="Chemin du fichier JSON de sortie.",
    )
    return parseur


def _aplatir_ignores(brut: list[str]) -> list[str]:
    resultat: list[str] = []
    for item in brut:
        for morceau in item.split(","):
            morceau = morceau.strip()
            if morceau:
                resultat.append(morceau)
    return resultat


def _afficher_resume(
    source: str,
    alertes: list[Alerte],
    stats: dict,
    seuil: int,
    fenetre: int,
) -> None:
    couleur = _couleurs_actives()
    print(_teinter("log-vigie — Analyse de journal SSH", ANSI_GRAS + ANSI_CYAN, couleur))
    print(
        _teinter(
            f"Source : {source} | Seuil : {seuil} / {fenetre} min | "
            f"Évènements : {stats['total_evenements']} "
            f"({stats['total_echecs_ssh']} échecs SSH, {stats['total_reussites_ssh']} réussites, "
            f"{stats['total_echecs_sudo']} échecs sudo)",
            ANSI_GRIS,
            couleur,
        )
    )
    print()

    if not alertes:
        print(_teinter("[OK] Aucune alerte détectée.", ANSI_VERT, couleur))
        return

    for alerte in alertes:
        if alerte.gravite in ("critique", "haute"):
            code_grav = ANSI_GRAS + ANSI_MAGENTA
        else:
            code_grav = ANSI_JAUNE
        badge = _teinter(f"[{alerte.gravite.upper()}]", code_grav, couleur)
        comptes = ", ".join(alerte.utilisateurs[:5])
        if len(alerte.utilisateurs) > 5:
            comptes += f" (+{len(alerte.utilisateurs) - 5})"
        periode = (
            f"{alerte.debut.strftime('%Y-%m-%d %H:%M:%S')} -> "
            f"{alerte.fin.strftime('%Y-%m-%d %H:%M:%S')} UTC"
        )
        print(f"{badge} {alerte.titre} — IP {alerte.ip} ({alerte.nombre} fois)")
        print(f"  Comptes : {comptes}")
        print(f"  Période : {periode}")
        print(f"  Conseil : {alerte.conseil}")


def principal(argv: list[str] | None = None) -> int:
    parseur = _construire_parseur()
    try:
        args = parseur.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.seuil < 1:
        print("Erreur : --seuil doit être supérieur ou égal à 1.", file=sys.stderr)
        return 2
    if args.fenetre < 1:
        print("Erreur : --fenetre doit être supérieur ou égal à 1.", file=sys.stderr)
        return 2

    ignores = _aplatir_ignores(args.ignorer)
    source = "entrée standard" if args.fichier == "-" else args.fichier

    try:
        evenements = lire_journal(args.fichier, annee=args.annee)
        alertes = detecter_alertes(
            evenements,
            seuil=args.seuil,
            fenetre_minutes=args.fenetre,
            ignorer=ignores,
        )
        stats = calculer_statistiques(evenements, alertes, ignorer=ignores)
    except (OSError, ValueError) as err:
        print(f"Erreur : {err}", file=sys.stderr)
        return 2

    _afficher_resume(source, alertes, stats, args.seuil, args.fenetre)

    try:
        if args.rapport:
            contenu_html = generer_rapport_html(alertes, stats, source, args.seuil, args.fenetre)
            with open(args.rapport, "w", encoding="utf-8") as flux:
                flux.write(contenu_html)
        if args.sortie_json:
            contenu_json = generer_json(alertes, stats, source, args.seuil, args.fenetre)
            with open(args.sortie_json, "w", encoding="utf-8") as flux:
                flux.write(contenu_json)
    except OSError as err:
        print(f"Erreur lors de l'écriture du rapport : {err}", file=sys.stderr)
        return 2

    if any(a.gravite in ("critique", "haute") for a in alertes):
        return 1
    return 0


def point_entree() -> None:
    sys.exit(principal())


if __name__ == "__main__":
    point_entree()
