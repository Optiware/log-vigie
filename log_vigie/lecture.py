"""Lecture et normalisation des journaux SSH et sudo (syslog et ISO 8601).

Toutes les dates sont converties en UTC (timezone-aware) afin de rester
comparables même si un fichier mélange des formats avec et sans fuseau.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
import ipaddress
import re
import sys
from typing import Iterable, Iterator


MOIS_SYSLOG = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# En-tête de ligne : date syslog ou ISO 8601, hôte, service et message
RE_LIGNE_SYSLOG = re.compile(
    r"^(?P<mois>[A-Z][a-z]{2})\s+(?P<jour>\d{1,2})\s+"
    r"(?P<heure>\d{2}):(?P<minute>\d{2}):(?P<seconde>\d{2})\s+"
    r"\S+\s+(?P<service>[^\s:\[]+)(?:\[\d+\])?:\s+(?P<message>.+)$"
)

RE_LIGNE_ISO = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"\S+\s+(?P<service>[^\s:\[]+)(?:\[\d+\])?:\s+(?P<message>.+)$"
)

REPETITIONS_MAX = 10_000

RE_REPETITION = re.compile(
    r"^message repeated (?P<nombre>\d+) times: \[\s*(?P<contenu>.+?)\s*\]$"
)

# Regex ancrées avec capture gloutonne du nom d'utilisateur : empêche un nom
# forgé comme « root from 1.2.3.4 port 22 ssh2 » de falsifier l'adresse IP.
RE_ECHEC_MDP = re.compile(
    r"^Failed password for (?P<invalide>invalid user )?(?P<utilisateur>.*) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+(?: ssh\d)?$"
)

RE_REUSSITE = re.compile(
    r"^Accepted (?P<methode>password|publickey) for (?P<utilisateur>.*) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+(?: ssh\d)?(?:: [A-Z0-9-]+ \S+(?: .*)?)?$"
)

RE_UTILISATEUR_INVALIDE = re.compile(
    r"^Invalid user (?P<utilisateur>.*) "
    r"from (?P<ip>[0-9a-fA-F:.]+)(?: port \d+)?$"
)

RE_SUDO_ECHEC = re.compile(r"authentication failure")
RE_SUDO_RUSER = re.compile(r"\bruser=([^\s;]+)")
RE_SUDO_USER = re.compile(r"\buser=([^\s;]+)")
RE_SUDO_RHOST = re.compile(r"\brhost=([^\s;]+)")


@dataclass(frozen=True)
class Evenement:
    horodatage: datetime
    type: str
    ip: str
    utilisateur: str
    methode: str = ""


def _valider_ip(texte: str) -> str | None:
    try:
        return str(ipaddress.ip_address(texte))
    except ValueError:
        return None


def _parser_date_iso(texte: str) -> datetime | None:
    normalise = texte.strip()
    if normalise.endswith("Z"):
        normalise = normalise[:-1] + "+00:00"
    # Compatibilité Python 3.10 : les décalages +0100 sans deux-points et les
    # fractions de seconde non standard sont normalisés avant fromisoformat.
    normalise = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", normalise)
    match_frac = re.search(r"\.(\d+)", normalise)
    if match_frac:
        chiffres = match_frac.group(1)
        normalise = (
            normalise[: match_frac.start(1)]
            + chiffres[:6].ljust(6, "0")
            + normalise[match_frac.end(1) :]
        )
    try:
        dt = datetime.fromisoformat(normalise)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parser_message_sshd(message: str, horodatage: datetime) -> Evenement | None:
    m = RE_ECHEC_MDP.match(message)
    if m:
        ip = _valider_ip(m.group("ip"))
        if not ip:
            return None
        utilisateur = m.group("utilisateur") or "(vide)"
        methode = "password_invalide" if m.group("invalide") else "password"
        return Evenement(horodatage, "echec_ssh", ip, utilisateur, methode)

    m = RE_REUSSITE.match(message)
    if m:
        ip = _valider_ip(m.group("ip"))
        if not ip:
            return None
        utilisateur = m.group("utilisateur") or "(vide)"
        return Evenement(horodatage, "reussite_ssh", ip, utilisateur, m.group("methode"))

    m = RE_UTILISATEUR_INVALIDE.match(message)
    if m:
        ip = _valider_ip(m.group("ip"))
        if not ip:
            return None
        utilisateur = m.group("utilisateur") or "(vide)"
        return Evenement(horodatage, "echec_ssh", ip, utilisateur, "invalid_user")

    return None


def _parser_message_sudo(message: str, horodatage: datetime) -> Evenement | None:
    if not RE_SUDO_ECHEC.search(message):
        return None
    m_ruser = RE_SUDO_RUSER.search(message)
    m_user = RE_SUDO_USER.search(message)
    utilisateur = (
        (m_ruser.group(1) if m_ruser else None)
        or (m_user.group(1) if m_user else None)
        or "inconnu"
    )
    m_rhost = RE_SUDO_RHOST.search(message)
    ip = _valider_ip(m_rhost.group(1)) if m_rhost else None
    return Evenement(horodatage, "echec_sudo", ip or "local", utilisateur, "sudo")


def _parser_message(service: str, message: str, horodatage: datetime) -> list[Evenement]:
    m_rep = RE_REPETITION.match(message)
    if m_rep:
        nombre = int(m_rep.group("nombre"))
        if nombre <= 0:
            return []
        # Une ligne abîmée ne doit pas remplir la mémoire.
        nombre = min(nombre, REPETITIONS_MAX)
        sous_evenements = _parser_message(service, m_rep.group("contenu"), horodatage)
        return sous_evenements * nombre

    if service.startswith("sshd"):
        ev = _parser_message_sshd(message, horodatage)
        return [ev] if ev else []

    if service.startswith("sudo"):
        ev = _parser_message_sudo(message, horodatage)
        return [ev] if ev else []

    return []


def analyser_lignes(
    lignes: Iterable[str],
    annee: int | None = None,
) -> list[Evenement]:
    """Extrait les évènements SSH et sudo d'un flux de lignes de journal."""
    annee_courante = annee if annee is not None else datetime.now().year
    mois_precedent: int | None = None
    evenements: list[Evenement] = []
    # Mémorise le dernier « Invalid user » par (ip, utilisateur) pour éviter
    # de compter deux fois la tentative quand « Failed password for invalid user » suit.
    invalides_recents: dict[tuple[str, str], tuple[datetime, int]] = {}

    for brute in lignes:
        ligne = brute.rstrip("\r\n")
        if not ligne:
            continue

        horodatage: datetime | None = None
        service = ""
        message = ""

        m_iso = RE_LIGNE_ISO.match(ligne)
        if m_iso:
            horodatage = _parser_date_iso(m_iso.group("date"))
            if horodatage is None:
                continue
            service = m_iso.group("service")
            message = m_iso.group("message")
            annee_courante = horodatage.year
            mois_precedent = horodatage.month
        else:
            m_sys = RE_LIGNE_SYSLOG.match(ligne)
            if not m_sys:
                continue
            mois = MOIS_SYSLOG.get(m_sys.group("mois"))
            if mois is None:
                continue
            if mois_precedent == 12 and mois == 1:
                annee_courante += 1
            mois_precedent = mois
            try:
                horodatage = datetime(
                    annee_courante,
                    mois,
                    int(m_sys.group("jour")),
                    int(m_sys.group("heure")),
                    int(m_sys.group("minute")),
                    int(m_sys.group("seconde")),
                    tzinfo=timezone.utc,
                )
            except ValueError:
                continue
            service = m_sys.group("service")
            message = m_sys.group("message")

        extraits = _parser_message(service, message, horodatage)
        for ev in extraits:
            cle = (ev.ip, ev.utilisateur)
            if ev.type == "echec_ssh" and ev.methode == "invalid_user":
                invalides_recents[cle] = (ev.horodatage, len(evenements))
                evenements.append(ev)
            elif ev.type == "echec_ssh" and ev.methode == "password_invalide":
                precedent = invalides_recents.get(cle)
                if precedent is not None:
                    date_prec, idx_prec = precedent
                    ecart = (ev.horodatage - date_prec).total_seconds()
                    if 0 <= ecart <= 5:
                        evenements[idx_prec] = ev
                        del invalides_recents[cle]
                        continue
                evenements.append(ev)
            else:
                evenements.append(ev)

    return evenements


def ouvrir_lignes(chemin: str) -> Iterator[str]:
    """Ouvre un fichier texte, un fichier .gz ou l'entrée standard (« - »)."""
    if chemin == "-":
        if hasattr(sys.stdin, "reconfigure"):
            try:
                sys.stdin.reconfigure(errors="replace")
            except (OSError, ValueError):
                pass
        for ligne in sys.stdin:
            yield ligne
        return

    if chemin.endswith(".gz"):
        with gzip.open(chemin, "rt", encoding="utf-8", errors="replace") as flux:
            for ligne in flux:
                yield ligne
        return

    with open(chemin, "r", encoding="utf-8", errors="replace") as flux:
        for ligne in flux:
            yield ligne


def lire_journal(chemin: str, annee: int | None = None) -> list[Evenement]:
    """Lit un journal complet depuis un chemin ou l'entrée standard."""
    return analyser_lignes(ouvrir_lignes(chemin), annee=annee)
