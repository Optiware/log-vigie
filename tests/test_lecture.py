"""Tests unitaires du module de lecture des journaux."""

from datetime import datetime, timezone
import gzip
from pathlib import Path
import tempfile
import unittest

from log_vigie.lecture import analyser_lignes, lire_journal


class TestLecture(unittest.TestCase):
    def test_date_syslog_jour_un_et_deux_chiffres(self) -> None:
        lignes = [
            "Dec  3 04:12:09 srv sshd[10]: Failed password for root from 198.51.100.1 port 2222 ssh2",
            "Dec 12 14:05:00 srv sshd[11]: Accepted publickey for alice from 192.0.2.5 port 40000 ssh2: ED25519 SHA256:abc",
        ]
        ev = analyser_lignes(lignes, annee=2026)
        self.assertEqual(len(ev), 2)
        self.assertEqual(ev[0].horodatage, datetime(2026, 12, 3, 4, 12, 9, tzinfo=timezone.utc))
        self.assertEqual(ev[0].type, "echec_ssh")
        self.assertEqual(ev[1].horodatage, datetime(2026, 12, 12, 14, 5, 0, tzinfo=timezone.utc))
        self.assertEqual(ev[1].type, "reussite_ssh")
        self.assertEqual(ev[1].methode, "publickey")

    def test_date_iso8601_et_comparaison_avec_syslog(self) -> None:
        lignes = [
            "2026-12-03T04:12:09.123456+01:00 srv sshd[10]: Failed password for root from 198.51.100.1 port 2222 ssh2",
            "2026-12-03T03:12:10Z srv sshd[10]: Failed password for root from 198.51.100.1 port 2223 ssh2",
            "Dec  3 03:12:11 srv sshd[10]: Failed password for root from 198.51.100.1 port 2224 ssh2",
        ]
        ev = analyser_lignes(lignes, annee=2026)
        self.assertEqual(len(ev), 3)
        self.assertLess(ev[0].horodatage, ev[1].horodatage)
        self.assertLess(ev[1].horodatage, ev[2].horodatage)
        self.assertEqual(ev[0].horodatage.hour, 3)

    def test_passage_decembre_vers_janvier(self) -> None:
        lignes = [
            "Dec 31 23:59:50 srv sshd[10]: Failed password for root from 198.51.100.1 port 2000 ssh2",
            "Jan  1 00:00:10 srv sshd[10]: Failed password for root from 198.51.100.1 port 2001 ssh2",
        ]
        ev = analyser_lignes(lignes, annee=2026)
        self.assertEqual(len(ev), 2)
        self.assertEqual(ev[0].horodatage.year, 2026)
        self.assertEqual(ev[1].horodatage.year, 2027)
        self.assertEqual((ev[1].horodatage - ev[0].horodatage).total_seconds(), 20)

    def test_ipv6_et_normalisation(self) -> None:
        lignes = [
            "Dec  3 04:12:09 srv sshd[10]: Failed password for alice from 2001:0db8::0001 port 50000 ssh2",
            "Dec  3 04:12:12 srv sshd[10]: Accepted password for alice from 2001:db8::1 port 50001 ssh2",
        ]
        ev = analyser_lignes(lignes, annee=2026)
        self.assertEqual(len(ev), 2)
        self.assertEqual(ev[0].ip, "2001:db8::1")
        self.assertEqual(ev[1].ip, "2001:db8::1")

    def test_message_repeated(self) -> None:
        lignes = [
            "Dec  3 04:12:15 srv sshd[10]: message repeated 3 times: [ Failed password for root from 198.51.100.7 port 54321 ssh2 ]",
        ]
        ev = analyser_lignes(lignes, annee=2026)
        self.assertEqual(len(ev), 3)
        self.assertTrue(all(e.ip == "198.51.100.7" and e.utilisateur == "root" for e in ev))

    def test_deduplication_invalid_user_et_failed_password(self) -> None:
        lignes = [
            "Dec  3 04:12:09 srv sshd[10]: Invalid user admin from 198.51.100.9 port 44444",
            "Dec  3 04:12:10 srv sshd[10]: Failed password for invalid user admin from 198.51.100.9 port 44444 ssh2",
        ]
        ev = analyser_lignes(lignes, annee=2026)
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].utilisateur, "admin")
        self.assertEqual(ev[0].methode, "password_invalide")

    def test_invalid_user_seul_est_compte(self) -> None:
        lignes = [
            "Dec  3 04:12:09 srv sshd[10]: Invalid user fantome from 198.51.100.9 port 44444",
        ]
        ev = analyser_lignes(lignes, annee=2026)
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].type, "echec_ssh")
        self.assertEqual(ev[0].utilisateur, "fantome")

    def test_faux_nom_utilisateur_ne_falsifie_pas_ip(self) -> None:
        lignes = [
            "Dec  3 04:12:09 srv sshd[10]: Failed password for invalid user root from 1.2.3.4 port 22 ssh2 from 198.51.100.77 port 54321 ssh2",
            "Dec  3 04:12:15 srv sshd[10]: Invalid user bob from 1.2.3.4 port 22 from 203.0.113.55 port 54322",
        ]
        ev = analyser_lignes(lignes, annee=2026)
        self.assertEqual(len(ev), 2)
        self.assertEqual(ev[0].ip, "198.51.100.77")
        self.assertEqual(ev[0].utilisateur, "root from 1.2.3.4 port 22 ssh2")
        self.assertEqual(ev[1].ip, "203.0.113.55")
        self.assertEqual(ev[1].utilisateur, "bob from 1.2.3.4 port 22")

    def test_sudo_authentication_failure(self) -> None:
        lignes = [
            "Dec  3 05:00:01 srv sudo: pam_unix(sudo:auth): authentication failure; logname=alice uid=1000 euid=0 tty=/dev/pts/0 ruser=alice rhost=  user=alice",
        ]
        ev = analyser_lignes(lignes, annee=2026)
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].type, "echec_sudo")
        self.assertEqual(ev[0].utilisateur, "alice")
        self.assertEqual(ev[0].ip, "local")

    def test_lecture_gz_et_octets_invalides(self) -> None:
        contenu = (
            b"Dec  3 04:12:09 srv sshd[10]: Failed password for al\xffce "
            b"from 198.51.100.3 port 40000 ssh2\n"
        )
        with tempfile.TemporaryDirectory() as dossier:
            chemin_gz = Path(dossier) / "auth.log.gz"
            with gzip.open(chemin_gz, "wb") as flux:
                flux.write(contenu)
            ev = lire_journal(str(chemin_gz), annee=2026)
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].ip, "198.51.100.3")
        self.assertIn("\ufffd", ev[0].utilisateur)


if __name__ == "__main__":
    unittest.main()
