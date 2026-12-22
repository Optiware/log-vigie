"""Génère un journal exemples/auth.log reproductible (~400 lignes) pour tester log-vigie.

Toutes les adresses IP appartiennent aux plages de documentation RFC 5737 / RFC 3849.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import random


def _formater_syslog(dt: datetime) -> str:
    mois = dt.strftime("%b")
    jour = f"{dt.day:2d}"
    return f"{mois} {jour} {dt.strftime('%H:%M:%S')}"


def generer_lignes(graine: int = 42) -> list[str]:
    rng = random.Random(graine)
    hote = "srv-web-01"
    depart = datetime(2026, 12, 3, 0, 5, 0)
    evenements: list[tuple[datetime, str]] = []

    comptes_legitimes = ["alice", "bob", "claire", "david", "deploy"]
    ips_legitimes = ["192.0.2.10", "192.0.2.11", "192.0.2.25", "2001:db8::10"]

    # 1. Trafic normal réparti sur la journée (~110 lignes)
    for _ in range(110):
        dt = depart + timedelta(seconds=rng.randint(0, 23 * 3600))
        pid = rng.randint(1000, 9999)
        user = rng.choice(comptes_legitimes)
        ip = rng.choice(ips_legitimes)
        port = rng.randint(35000, 62000)
        if rng.random() < 0.85:
            msg = (
                f"Accepted publickey for {user} from {ip} port {port} ssh2: "
                "ED25519 SHA256:exempleCleFictive0123456789"
            )
        else:
            msg = f"Failed password for {user} from {ip} port {port} ssh2"
        evenements.append((dt, f"{_formater_syslog(dt)} {hote} sshd[{pid}]: {msg}"))

    # 2. Force brute IPv4 sur root et admin avec message repeated (~85 lignes)
    t_fb1 = datetime(2026, 12, 3, 3, 14, 0)
    ip_fb1 = "198.51.100.42"
    pid_fb1 = 4120
    for i in range(60):
        dt = t_fb1 + timedelta(seconds=i * 4)
        user = "root" if i % 3 else "admin"
        port = 40000 + i
        if user == "admin":
            evenements.append(
                (dt, f"{_formater_syslog(dt)} {hote} sshd[{pid_fb1}]: Invalid user {user} from {ip_fb1} port {port}")
            )
            evenements.append(
                (
                    dt + timedelta(seconds=1),
                    f"{_formater_syslog(dt + timedelta(seconds=1))} {hote} sshd[{pid_fb1}]: "
                    f"Failed password for invalid user {user} from {ip_fb1} port {port} ssh2",
                )
            )
        else:
            evenements.append(
                (
                    dt,
                    f"{_formater_syslog(dt)} {hote} sshd[{pid_fb1}]: "
                    f"Failed password for {user} from {ip_fb1} port {port} ssh2",
                )
            )
    dt_rep = t_fb1 + timedelta(minutes=5)
    evenements.append(
        (
            dt_rep,
            f"{_formater_syslog(dt_rep)} {hote} sshd[{pid_fb1}]: "
            f"message repeated 4 times: [ Failed password for root from {ip_fb1} port 40999 ssh2 ]",
        )
    )

    # 3. Force brute IPv6 (~45 lignes)
    t_fb6 = datetime(2026, 12, 3, 7, 40, 0)
    ip_fb6 = "2001:db8:cafe::77"
    pid_fb6 = 5210
    for i in range(45):
        dt = t_fb6 + timedelta(seconds=i * 6)
        port = 51000 + i
        evenements.append(
            (
                dt,
                f"{_formater_syslog(dt)} {hote} sshd[{pid_fb6}]: "
                f"Failed password for root from {ip_fb6} port {port} ssh2",
            )
        )

    # 4. Pulvérisation de mots de passe (12 comptes distincts en quelques minutes, ~50 lignes)
    t_spray = datetime(2026, 12, 3, 11, 20, 0)
    ip_spray = "203.0.113.88"
    pid_spray = 6300
    comptes_spray = [
        "alice", "bob", "claire", "david", "deploy", "backup",
        "postgres", "support", "test", "guest", "dev", "monitoring",
    ]
    for tour in range(2):
        for idx, user in enumerate(comptes_spray):
            dt = t_spray + timedelta(seconds=(tour * len(comptes_spray) + idx) * 9)
            port = 45000 + tour * 50 + idx
            if user in comptes_legitimes:
                evenements.append(
                    (
                        dt,
                        f"{_formater_syslog(dt)} {hote} sshd[{pid_spray}]: "
                        f"Failed password for {user} from {ip_spray} port {port} ssh2",
                    )
                )
            else:
                evenements.append(
                    (dt, f"{_formater_syslog(dt)} {hote} sshd[{pid_spray}]: Invalid user {user} from {ip_spray} port {port}")
                )
                evenements.append(
                    (
                        dt + timedelta(seconds=1),
                        f"{_formater_syslog(dt + timedelta(seconds=1))} {hote} sshd[{pid_spray}]: "
                        f"Failed password for invalid user {user} from {ip_spray} port {port} ssh2",
                    )
                )

    # 5. Force brute suivie d'une connexion réussie (alerte critique, ~25 lignes)
    t_crit = datetime(2026, 12, 3, 18, 5, 0)
    ip_crit = "198.51.100.99"
    pid_crit = 7740
    for i in range(18):
        dt = t_crit + timedelta(seconds=i * 7)
        evenements.append(
            (
                dt,
                f"{_formater_syslog(dt)} {hote} sshd[{pid_crit}]: "
                f"Failed password for deploy from {ip_crit} port {55000 + i} ssh2",
            )
        )
    dt_ok = t_crit + timedelta(seconds=18 * 7 + 5)
    evenements.append(
        (
            dt_ok,
            f"{_formater_syslog(dt_ok)} {hote} sshd[{pid_crit}]: "
            f"Accepted password for deploy from {ip_crit} port 55100 ssh2",
        )
    )

    # 6. Échecs sudo répétés et quelques bruits d'autres IP (~75 lignes)
    t_sudo = datetime(2026, 12, 3, 18, 12, 0)
    for i in range(4):
        dt = t_sudo + timedelta(seconds=i * 20)
        evenements.append(
            (
                dt,
                f"{_formater_syslog(dt)} {hote} sudo: pam_unix(sudo:auth): authentication failure; "
                "logname=deploy uid=1004 euid=0 tty=/dev/pts/1 ruser=deploy rhost=  user=deploy",
            )
        )

    ips_bruit = [f"203.0.113.{n}" for n in range(10, 45)]
    for _ in range(70):
        dt = depart + timedelta(seconds=rng.randint(0, 23 * 3600))
        ip = rng.choice(ips_bruit)
        user = rng.choice(["root", "ubuntu", "oracle", "git", "www-data"])
        port = rng.randint(30000, 60000)
        pid = rng.randint(2000, 9500)
        evenements.append(
            (
                dt,
                f"{_formater_syslog(dt)} {hote} sshd[{pid}]: "
                f"Failed password for {user} from {ip} port {port} ssh2",
            )
        )

    evenements.sort(key=lambda item: item[0])
    return [ligne for _, ligne in evenements]


def principal() -> None:
    destination = Path(__file__).resolve().parent / "auth.log"
    lignes = generer_lignes()
    destination.write_text("\n".join(lignes) + "\n", encoding="utf-8")
    print(f"Journal généré : {destination} ({len(lignes)} lignes)")


if __name__ == "__main__":
    principal()
