"""Tests unitaires du moteur de détection et de filtrage."""

from datetime import datetime, timedelta, timezone
import time
import unittest

from log_vigie.detection import calculer_statistiques, detecter_alertes
from log_vigie.lecture import Evenement


def _dt(minutes: int = 0, secondes: int = 0) -> datetime:
    return datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc) + timedelta(
        minutes=minutes, seconds=secondes
    )


class TestDetection(unittest.TestCase):
    def test_force_brute_dans_la_fenetre(self) -> None:
        ev = [Evenement(_dt(minutes=i), "echec_ssh", "198.51.100.10", "root") for i in range(5)]
        alertes = detecter_alertes(ev, seuil=5, fenetre_minutes=10)
        self.assertEqual(len(alertes), 1)
        self.assertEqual(alertes[0].gravite, "haute")
        self.assertEqual(alertes[0].titre, "Force brute SSH")
        self.assertEqual(alertes[0].nombre, 5)

    def test_fenetre_glissante_aux_limites(self) -> None:
        # 5 échecs entre t=0 et t=10m00s : exactement dans une fenêtre de 10 min
        ev_dedans = [
            Evenement(_dt(0, 0), "echec_ssh", "198.51.100.10", "root"),
            Evenement(_dt(2, 0), "echec_ssh", "198.51.100.10", "root"),
            Evenement(_dt(5, 0), "echec_ssh", "198.51.100.10", "root"),
            Evenement(_dt(8, 0), "echec_ssh", "198.51.100.10", "root"),
            Evenement(_dt(10, 0), "echec_ssh", "198.51.100.10", "root"),
        ]
        self.assertEqual(len(detecter_alertes(ev_dedans, seuil=5, fenetre_minutes=10)), 1)

        # Dernier échec à 10m01s : aucune fenêtre de 10 min ne contient 5 échecs
        ev_dehors = ev_dedans[:-1] + [Evenement(_dt(10, 1), "echec_ssh", "198.51.100.10", "root")]
        self.assertEqual(len(detecter_alertes(ev_dehors, seuil=5, fenetre_minutes=10)), 0)

    def test_pulverisation_cinq_comptes(self) -> None:
        comptes = ["alice", "bob", "claire", "david", "emma"]
        ev = [Evenement(_dt(minutes=i), "echec_ssh", "203.0.113.20", u) for i, u in enumerate(comptes)]
        alertes = detecter_alertes(ev, seuil=10, fenetre_minutes=10)
        self.assertEqual(len(alertes), 1)
        self.assertEqual(alertes[0].titre, "Pulvérisation de mots de passe SSH")
        self.assertEqual(len(alertes[0].utilisateurs), 5)

        # 4 comptes seulement : pas d'alerte
        alertes_4 = detecter_alertes(ev[:4], seuil=10, fenetre_minutes=10)
        self.assertEqual(len(alertes_4), 0)

    def test_connexion_reussie_apres_force_brute_critique(self) -> None:
        ev = [Evenement(_dt(0, i * 10), "echec_ssh", "198.51.100.50", "deploy") for i in range(5)]
        ev.append(Evenement(_dt(1, 0), "reussite_ssh", "198.51.100.50", "deploy", "password"))
        alertes = detecter_alertes(ev, seuil=5, fenetre_minutes=10)
        gravites = [a.gravite for a in alertes]
        self.assertIn("critique", gravites)
        self.assertEqual(alertes[0].gravite, "critique")
        self.assertEqual(alertes[0].titre, "Connexion réussie après force brute")

    def test_pulverisation_rapide_sur_un_gros_journal(self) -> None:
        # 40 000 échecs dans la même fenêtre : une relecture complète à chaque pas prendrait des minutes.
        ev = [Evenement(_dt(), "echec_ssh", "203.0.113.5", f"compte{i % 50}") for i in range(40_000)]
        debut = time.perf_counter()
        alertes = detecter_alertes(ev, seuil=5, fenetre_minutes=10)
        self.assertLess(time.perf_counter() - debut, 10)
        self.assertIn("Pulvérisation de mots de passe SSH", [a.titre for a in alertes])

    def test_sudo_repete_moyenne(self) -> None:
        ev = [Evenement(_dt(minutes=i), "echec_sudo", "local", "bob", "sudo") for i in range(3)]
        alertes = detecter_alertes(ev, seuil=5, fenetre_minutes=10)
        self.assertEqual(len(alertes), 1)
        self.assertEqual(alertes[0].gravite, "moyenne")
        self.assertEqual(alertes[0].utilisateurs, ["bob"])

    def test_ignorer_ip_et_cidr(self) -> None:
        ev = [Evenement(_dt(0, i * 5), "echec_ssh", "192.0.2.42", "root") for i in range(6)]
        ev += [Evenement(_dt(0, i * 5), "echec_ssh", "2001:db8::5", "root") for i in range(6)]
        alertes = detecter_alertes(
            ev,
            seuil=5,
            fenetre_minutes=10,
            ignorer=["192.0.2.0/24", "2001:db8::5"],
        )
        self.assertEqual(alertes, [])

        with self.assertRaises(ValueError):
            detecter_alertes(ev, ignorer=["pas-une-ip"])

    def test_statistiques_top_et_heures(self) -> None:
        ev = [
            Evenement(_dt(0, 1), "echec_ssh", "198.51.100.1", "root"),
            Evenement(_dt(0, 2), "echec_ssh", "198.51.100.1", "admin"),
            Evenement(_dt(0, 3), "reussite_ssh", "192.0.2.1", "alice"),
        ]
        stats = calculer_statistiques(ev, [])
        self.assertEqual(stats["total_echecs_ssh"], 2)
        self.assertEqual(stats["total_reussites_ssh"], 1)
        self.assertEqual(stats["echecs_par_heure"][10], 2)
        self.assertEqual(stats["top_ips"][0], ("198.51.100.1", 2))


if __name__ == "__main__":
    unittest.main()
