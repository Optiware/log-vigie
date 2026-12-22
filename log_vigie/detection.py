"""Détection d'attaques SSH/sudo sur fenêtre glissante et calcul de statistiques."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import ipaddress

from log_vigie.lecture import Evenement

ReseauIP = ipaddress.IPv4Network | ipaddress.IPv6Network

ORDRE_GRAVITE = {"critique": 0, "haute": 1, "moyenne": 2}
SEUIL_PULVERISATION = 5
SEUIL_SUDO = 3


@dataclass(frozen=True)
class Alerte:
    gravite: str
    titre: str
    ip: str
    utilisateurs: list[str]
    nombre: int
    debut: datetime
    fin: datetime
    conseil: str


def compiler_ignores(entrees: list[str] | None) -> list[ReseauIP]:
    """Convertit une liste d'IP ou de réseaux CIDR en objets ipaddress."""
    reseaux: list[ReseauIP] = []
    if not entrees:
        return reseaux
    for element in entrees:
        texte = element.strip()
        if not texte:
            continue
        try:
            reseaux.append(ipaddress.ip_network(texte, strict=False))
        except ValueError as err:
            raise ValueError(f"Adresse ou réseau invalide pour --ignorer : {texte}") from err
    return reseaux


def est_ignoree(ip: str, reseaux: list[ReseauIP]) -> bool:
    """Indique si une adresse IP appartient à un réseau de confiance."""
    if not reseaux or not ip or ip == "local":
        return False
    try:
        adresse = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(adresse in reseau for reseau in reseaux)


def _fusionner_fenetres(
    evenements: list[Evenement],
    fenetres: list[tuple[int, int]],
    duree: timedelta,
) -> list[tuple[int, int]]:
    """Regroupe les fenêtres qui se chevauchent en épisodes distincts."""
    if not fenetres:
        return []
    episodes: list[tuple[int, int]] = [fenetres[0]]
    for debut_i, fin_i in fenetres[1:]:
        prec_debut, prec_fin = episodes[-1]
        ecart = evenements[debut_i].horodatage - evenements[prec_fin].horodatage
        if debut_i <= prec_fin + 1 or ecart <= duree:
            episodes[-1] = (prec_debut, max(prec_fin, fin_i))
        else:
            episodes.append((debut_i, fin_i))
    return episodes


def _detecter_force_brute_par_ip(
    ip: str,
    echecs: list[Evenement],
    seuil: int,
    duree: timedelta,
) -> tuple[list[Alerte], datetime | None]:
    fenetres: list[tuple[int, int]] = []
    premier_declenchement: datetime | None = None
    j = 0
    for i in range(len(echecs)):
        while j < len(echecs) and echecs[j].horodatage - echecs[i].horodatage <= duree:
            j += 1
        if j - i >= seuil:
            fenetres.append((i, j - 1))
            date_seuil = echecs[i + seuil - 1].horodatage
            if premier_declenchement is None or date_seuil < premier_declenchement:
                premier_declenchement = date_seuil

    alertes: list[Alerte] = []
    for debut_i, fin_i in _fusionner_fenetres(echecs, fenetres, duree):
        tranche = echecs[debut_i : fin_i + 1]
        utilisateurs = sorted({e.utilisateur for e in tranche})
        alertes.append(
            Alerte(
                gravite="haute",
                titre="Force brute SSH",
                ip=ip,
                utilisateurs=utilisateurs,
                nombre=len(tranche),
                debut=tranche[0].horodatage,
                fin=tranche[-1].horodatage,
                conseil=(
                    f"Bloquer {ip} dans le pare-feu ou fail2ban et privilégier "
                    "l'authentification par clé SSH."
                ),
            )
        )
    return alertes, premier_declenchement


def _detecter_pulverisation_par_ip(
    ip: str,
    echecs: list[Evenement],
    seuil_comptes: int,
    duree: timedelta,
) -> list[Alerte]:
    fenetres: list[tuple[int, int]] = []
    # Comptes présents dans la fenêtre, mis à jour à chaque pas : on ne relit pas toute la fenêtre.
    comptes: Counter[str] = Counter()
    j = 0
    for i, premier in enumerate(echecs):
        while j < len(echecs) and echecs[j].horodatage - premier.horodatage <= duree:
            comptes[echecs[j].utilisateur] += 1
            j += 1
        if len(comptes) >= seuil_comptes:
            fenetres.append((i, j - 1))
        comptes[premier.utilisateur] -= 1
        if comptes[premier.utilisateur] == 0:
            del comptes[premier.utilisateur]

    alertes: list[Alerte] = []
    for debut_i, fin_i in _fusionner_fenetres(echecs, fenetres, duree):
        tranche = echecs[debut_i : fin_i + 1]
        utilisateurs = sorted({e.utilisateur for e in tranche})
        alertes.append(
            Alerte(
                gravite="haute",
                titre="Pulvérisation de mots de passe SSH",
                ip=ip,
                utilisateurs=utilisateurs,
                nombre=len(tranche),
                debut=tranche[0].horodatage,
                fin=tranche[-1].horodatage,
                conseil=(
                    f"Restreindre les comptes autorisés (AllowUsers) et bloquer {ip} "
                    "qui teste plusieurs identifiants."
                ),
            )
        )
    return alertes


def _detecter_sudo_repete(
    echecs_sudo: list[Evenement],
    seuil_sudo: int,
    duree: timedelta,
) -> list[Alerte]:
    par_utilisateur: dict[str, list[Evenement]] = defaultdict(list)
    for ev in echecs_sudo:
        par_utilisateur[ev.utilisateur].append(ev)

    alertes: list[Alerte] = []
    for utilisateur, liste in par_utilisateur.items():
        liste.sort(key=lambda e: e.horodatage)
        fenetres: list[tuple[int, int]] = []
        j = 0
        for i in range(len(liste)):
            while j < len(liste) and liste[j].horodatage - liste[i].horodatage <= duree:
                j += 1
            if j - i >= seuil_sudo:
                fenetres.append((i, j - 1))

        for debut_i, fin_i in _fusionner_fenetres(liste, fenetres, duree):
            tranche = liste[debut_i : fin_i + 1]
            alertes.append(
                Alerte(
                    gravite="moyenne",
                    titre="Échecs sudo répétés",
                    ip=tranche[0].ip,
                    utilisateurs=[utilisateur],
                    nombre=len(tranche),
                    debut=tranche[0].horodatage,
                    fin=tranche[-1].horodatage,
                    conseil=(
                        f"Vérifier l'activité du compte {utilisateur} et les droits "
                        "accordés dans /etc/sudoers."
                    ),
                )
            )
    return alertes


def detecter_alertes(
    evenements: list[Evenement],
    seuil: int = 5,
    fenetre_minutes: int = 10,
    ignorer: list[str] | None = None,
    seuil_pulverisation: int = SEUIL_PULVERISATION,
    seuil_sudo: int = SEUIL_SUDO,
) -> list[Alerte]:
    """Analyse les évènements et renvoie la liste triée des alertes détectées."""
    reseaux_ignores = compiler_ignores(ignorer)
    duree = timedelta(minutes=fenetre_minutes)

    echecs_par_ip: dict[str, list[Evenement]] = defaultdict(list)
    reussites_par_ip: dict[str, list[Evenement]] = defaultdict(list)
    echecs_sudo: list[Evenement] = []

    for ev in evenements:
        if est_ignoree(ev.ip, reseaux_ignores):
            continue
        if ev.type == "echec_ssh":
            echecs_par_ip[ev.ip].append(ev)
        elif ev.type == "reussite_ssh":
            reussites_par_ip[ev.ip].append(ev)
        elif ev.type == "echec_sudo":
            echecs_sudo.append(ev)

    alertes: list[Alerte] = []

    for ip, echecs in echecs_par_ip.items():
        echecs.sort(key=lambda e: e.horodatage)
        alertes_fb, declenchement_fb = _detecter_force_brute_par_ip(ip, echecs, seuil, duree)
        alertes.extend(alertes_fb)
        alertes.extend(_detecter_pulverisation_par_ip(ip, echecs, seuil_pulverisation, duree))

        if declenchement_fb is not None and ip in reussites_par_ip:
            reussites_apres = sorted(
                (r for r in reussites_par_ip[ip] if r.horodatage >= declenchement_fb),
                key=lambda e: e.horodatage,
            )
            if reussites_apres:
                comptes = sorted({r.utilisateur for r in reussites_apres})
                alertes.append(
                    Alerte(
                        gravite="critique",
                        titre="Connexion réussie après force brute",
                        ip=ip,
                        utilisateurs=comptes,
                        nombre=len(reussites_apres),
                        debut=reussites_apres[0].horodatage,
                        fin=reussites_apres[-1].horodatage,
                        conseil=(
                            f"Fermer immédiatement les sessions ouvertes depuis {ip}, "
                            "changer le mot de passe du compte compromis et auditer les accès."
                        ),
                    )
                )

    alertes.extend(_detecter_sudo_repete(echecs_sudo, seuil_sudo, duree))
    alertes.sort(key=lambda a: (ORDRE_GRAVITE.get(a.gravite, 9), a.debut, a.ip))
    return alertes


def calculer_statistiques(
    evenements: list[Evenement],
    alertes: list[Alerte],
    ignorer: list[str] | None = None,
) -> dict:
    """Calcule les indicateurs globaux, l'histogramme horaire et les top 10."""
    reseaux_ignores = compiler_ignores(ignorer)
    echecs_par_heure = [0] * 24
    compteur_ips: Counter[str] = Counter()
    compteur_utilisateurs: Counter[str] = Counter()
    ips_vues: set[str] = set()

    total_echecs_ssh = 0
    total_reussites_ssh = 0
    total_echecs_sudo = 0

    for ev in evenements:
        if est_ignoree(ev.ip, reseaux_ignores):
            continue
        if ev.type == "echec_ssh":
            total_echecs_ssh += 1
            echecs_par_heure[ev.horodatage.hour] += 1
            compteur_ips[ev.ip] += 1
            compteur_utilisateurs[ev.utilisateur] += 1
            ips_vues.add(ev.ip)
        elif ev.type == "reussite_ssh":
            total_reussites_ssh += 1
            ips_vues.add(ev.ip)
        elif ev.type == "echec_sudo":
            total_echecs_sudo += 1

    compteurs_gravite = {"critique": 0, "haute": 0, "moyenne": 0}
    for alerte in alertes:
        if alerte.gravite in compteurs_gravite:
            compteurs_gravite[alerte.gravite] += 1

    return {
        "total_evenements": total_echecs_ssh + total_reussites_ssh + total_echecs_sudo,
        "total_echecs_ssh": total_echecs_ssh,
        "total_reussites_ssh": total_reussites_ssh,
        "total_echecs_sudo": total_echecs_sudo,
        "ips_uniques": len(ips_vues),
        "echecs_par_heure": echecs_par_heure,
        "top_ips": compteur_ips.most_common(10),
        "top_utilisateurs": compteur_utilisateurs.most_common(10),
        "compteurs_gravite": compteurs_gravite,
    }
