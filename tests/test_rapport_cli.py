"""Tests unitaires du rapport HTML, de l'export JSON et des codes de sortie CLI."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from log_vigie.__main__ import principal
from log_vigie.detection import Alerte, calculer_statistiques
from log_vigie.lecture import Evenement
from log_vigie.rapport import generer_rapport_html


class TestRapportEtCli(unittest.TestCase):
    def test_echappement_html_contre_xss(self) -> None:
        payload = '<script>alert("xss")</script>'
        dt = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
        ev = [Evenement(dt, "echec_ssh", "198.51.100.5", payload)]
        alerte = Alerte(
            gravite="haute",
            titre="Force brute SSH",
            ip="198.51.100.5",
            utilisateurs=[payload],
            nombre=5,
            debut=dt,
            fin=dt,
            conseil="Bloquer l'IP.",
        )
        stats = calculer_statistiques(ev, [alerte])
        page = generer_rapport_html([alerte], stats, f"log_{payload}.log", 5, 10)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", page)
        self.assertIn("<svg ", page)

    def test_cli_code_sortie_0_et_1_et_fichiers(self) -> None:
        lignes_ok = (
            "Dec  3 08:00:00 srv sshd[10]: Accepted publickey for alice "
            "from 192.0.2.10 port 40000 ssh2\n"
        )
        lignes_attaque = "\n".join(
            f"Dec  3 08:00:0{i} srv sshd[10]: Failed password for root "
            f"from 198.51.100.20 port {40000 + i} ssh2"
            for i in range(6)
        ) + "\n"

        with tempfile.TemporaryDirectory() as dossier:
            f_ok = Path(dossier) / "ok.log"
            f_att = Path(dossier) / "att.log"
            f_html = Path(dossier) / "rapport.html"
            f_json = Path(dossier) / "resultat.json"
            f_ok.write_text(lignes_ok, encoding="utf-8")
            f_att.write_text(lignes_attaque, encoding="utf-8")

            tampon = io.StringIO()
            with redirect_stdout(tampon):
                code_ok = principal([str(f_ok), "--annee", "2026"])
            self.assertEqual(code_ok, 0)

            tampon2 = io.StringIO()
            with redirect_stdout(tampon2):
                code_att = principal(
                    [
                        str(f_att),
                        "--seuil",
                        "5",
                        "--fenetre",
                        "10",
                        "--annee",
                        "2026",
                        "--rapport",
                        str(f_html),
                        "--json",
                        str(f_json),
                    ]
                )
            self.assertEqual(code_att, 1)
            self.assertTrue(f_html.exists())
            donnees = json.loads(f_json.read_text(encoding="utf-8"))
            self.assertEqual(len(donnees["alertes"]), 1)

    def test_cli_code_sortie_2_erreur_fichier_et_usage(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code_absent = principal(["fichier_qui_nexiste_pas.log"])
        self.assertEqual(code_absent, 2)

        err2 = io.StringIO()
        with redirect_stderr(err2):
            code_seuil = principal(["-", "--seuil", "0"])
        self.assertEqual(code_seuil, 2)

    def test_cli_entree_standard_et_no_color(self) -> None:
        contenu = (
            "Dec  3 08:00:00 srv sshd[10]: Accepted publickey for alice "
            "from 192.0.2.10 port 40000 ssh2\n"
        )
        sortie = io.StringIO()
        with patch.dict(os.environ, {"NO_COLOR": "1"}):
            with patch("sys.stdin", io.StringIO(contenu)):
                with redirect_stdout(sortie):
                    code = principal(["-", "--annee", "2026"])
        self.assertEqual(code, 0)
        self.assertNotIn("\033[", sortie.getvalue())


if __name__ == "__main__":
    unittest.main()
