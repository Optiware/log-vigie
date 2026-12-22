# log-vigie

Outil en ligne de commande en Python qui analyse un journal SSH Linux (`auth.log` ou `secure`) pour détecter les tentatives d'intrusion et produire un rapport HTML autonome.<br>
Command-line tool in Python that parses a Linux SSH log (`auth.log` or `secure`) to detect intrusion attempts and generate a standalone HTML report.

![Aperçu de log-vigie](docs/captures/apercu.png)

<details>
<summary><b>🇫🇷 Français</b> (cliquer pour ouvrir)</summary>

<br>

### But
`log-vigie` aide à inspecter rapidement un journal d'authentification Linux sans installer de dépendance externe. Il repère les comportements suspects sur SSH et `sudo`, affiche un résumé lisible dans le terminal et exporte un rapport HTML ou JSON.

### Fonctionnalités
- Lecture des journaux texte, compressés (`.gz`) ou depuis l'entrée standard (`-`), ligne par ligne.
- Prise en charge des dates syslog (`Dec  3 04:12:09`, avec gestion du passage décembre vers janvier) et ISO 8601.
- Prise en charge IPv4 et IPv6, des lignes `message repeated N times` et de `sudo authentication failure`.
- Déduplication entre `Invalid user` et `Failed password for invalid user` pour ne pas compter deux fois une même tentative.
- Protection contre les noms d'utilisateur malveillants grâce à des expressions régulières ancrées.
- Les dates syslog n'ont pas de fuseau : elles sont lues telles quelles, comme de l'UTC.
- Filtrage des adresses IP ou réseaux CIDR de confiance via `--ignorer`.
- Génération d'un rapport HTML autonome (CSS intégré, histogramme SVG par heure, top 10 des IP et comptes) et d'un export JSON.
- Codes de sortie adaptés à l'automatisation : `0` (rien à signaler), `1` (alerte haute ou critique), `2` (erreur d'usage ou de lecture).

### Comment le calcul marche
1. **Lecture (`lecture.py`)** : chaque ligne est découpée pour extraire l'horodatage (normalisé en UTC pour comparer syslog et ISO 8601), le type d'évènement, l'adresse IP validée et le compte visé.
2. **Détection (`detection.py`)** : une fenêtre glissante en minutes parcourt les échecs triés par date :
   - **Force brute (haute)** : au moins `N` échecs d'une même IP dans la fenêtre.
   - **Pulvérisation (haute)** : au moins 5 comptes différents essayés par une même IP dans la fenêtre.
   - **Connexion réussie après force brute (critique)** : une authentification réussie de la même IP après une rafale de force brute.
   - **Échecs sudo répétés (moyenne)** : au moins 3 échecs `sudo` d'un même utilisateur dans la fenêtre.
3. **Rapport (`rapport.py`)** : calcule les statistiques horaires et classements, échappe toutes les chaînes avec `html.escape` et assemble une page HTML sans ressource externe.

### Technologies
- Python 3.10+ (bibliothèque standard uniquement : `argparse`, `datetime`, `gzip`, `html`, `ipaddress`, `json`, `re`, `unittest`).

### Lancer
```bash
python exemples/generer.py
python -m log_vigie exemples/auth.log --seuil 5 --fenetre 10 --annee 2026 --rapport rapport.html --json resultat.json
```

Lecture depuis l'entrée standard ou un fichier compressé :
```bash
cat exemples/auth.log | python -m log_vigie - --ignorer 192.0.2.0/24
python -m log_vigie auth.log.gz --rapport rapport.html
```

### Tests
```bash
python -m unittest discover -s tests -v
```

### Structure
```text
log-vigie/
├── log_vigie/
│   ├── __init__.py
│   ├── __main__.py      # interface CLI et codes de sortie
│   ├── lecture.py       # lecture et parsing des journaux
│   ├── detection.py     # règles de détection et statistiques
│   └── rapport.py       # génération HTML autonome et JSON
├── exemples/
│   └── generer.py       # génère exemples/auth.log (reproductible)
├── tests/
│   ├── test_lecture.py
│   ├── test_detection.py
│   └── test_rapport_cli.py
├── pyproject.toml
└── README.md
```

</details>

<details>
<summary><b>🇬🇧 English</b> (click to open)</summary>

<br>

### Purpose
`log-vigie` inspects Linux authentication logs without external dependencies. It flags suspicious SSH and `sudo` activity, prints a readable terminal summary, and exports a standalone HTML or JSON report.

### Features
- Line-by-line reading of plain text logs, `.gz` archives, and standard input (`-`).
- Supports both syslog timestamps (`Dec  3 04:12:09`, with December-to-January year rollover) and ISO 8601 timestamps.
- Supports IPv4 and IPv6, `message repeated N times` lines, and `sudo authentication failure`.
- Deduplicates `Invalid user` followed by `Failed password for invalid user` for the same attempt.
- Anchored regular expressions prevent attacker-controlled usernames from spoofing the source IP.
- Syslog dates carry no time zone: they are read as is, as UTC.
- Trusted IPs and CIDR networks can be excluded with `--ignorer`.
- Standalone HTML report (inline CSS, hourly SVG histogram, top 10 IPs and accounts) and JSON export.
- Exit codes: `0` (clean), `1` (high or critical alert), `2` (usage or read error).

### How detection works
1. **Parsing (`lecture.py`)**: extracts each event's timestamp (normalized to UTC so syslog and ISO 8601 dates stay comparable), event type, validated IP, and target username.
2. **Detection (`detection.py`)**: runs a sliding time window in minutes over sorted failures:
   - **Brute force (high)**: at least `N` failures from the same IP within the window.
   - **Password spraying (high)**: at least 5 distinct accounts tried by the same IP within the window.
   - **Successful login after brute force (critical)**: a successful SSH login from the same IP after a brute force burst.
   - **Repeated sudo failures (medium)**: at least 3 `sudo` failures by the same user within the window.
3. **Report (`rapport.py`)**: computes hourly counts and top-10 lists, escapes all text with `html.escape`, and writes a self-contained HTML page.

### Technologies
- Python 3.10+ (standard library only: `argparse`, `datetime`, `gzip`, `html`, `ipaddress`, `json`, `re`, `unittest`).

### Usage
```bash
python exemples/generer.py
python -m log_vigie exemples/auth.log --seuil 5 --fenetre 10 --annee 2026 --rapport rapport.html --json resultat.json
```

Reading from standard input or a gzip file:
```bash
cat exemples/auth.log | python -m log_vigie - --ignorer 192.0.2.0/24
python -m log_vigie auth.log.gz --rapport rapport.html
```

### Tests
```bash
python -m unittest discover -s tests -v
```

### Structure
```text
log-vigie/
├── log_vigie/
│   ├── __init__.py
│   ├── __main__.py      # CLI entry point and exit codes
│   ├── lecture.py       # log parsing and normalization
│   ├── detection.py     # detection rules and statistics
│   └── rapport.py       # standalone HTML and JSON reports
├── exemples/
│   └── generer.py       # generates reproducible exemples/auth.log
├── tests/
│   ├── test_lecture.py
│   ├── test_detection.py
│   └── test_rapport_cli.py
├── pyproject.toml
└── README.md
```

</details>

Alexis Renazé – [github.com/Optiware](https://github.com/Optiware)
