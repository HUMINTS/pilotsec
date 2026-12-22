# PilotSec — mini IDS/IPS

PilotSec surveille une machine Linux, détecte les attaques (rôle d'IDS) et, à partir de la semaine 2,
bloque les attaquants (rôle d'IPS).

## Semaine 1 : ce qui est fait

| Détection | Source | Règle par défaut | Gravité |
|---|---|---|---|
| Scan de ports (SYN, FIN, NULL, XMAS, UDP) | trafic réseau (Scapy) | 20 ports différents en 10 s | moyenne |
| Force brute SSH | `/var/log/auth.log` | 5 échecs en 60 s | haute |
| Connexion réussie après force brute | `/var/log/auth.log` | succès moins de 10 min après l'attaque | critique |

Autres fonctions :
- **Anti-spam** : une même attaque venant de la même IP ne produit qu'une alerte par minute.
- **Liste blanche** : `127.0.0.1` et `::1` par défaut, et d'autres avec `--whitelist`.
- **Alertes** affichées en couleur dans la console et enregistrées dans `alerts.jsonl` (une alerte JSON par ligne).
- **Mémoire bornée** : un attaquant ne peut pas saturer la mémoire.
- **Lecture du journal** comme `tail -F` : gère la rotation et la troncature, et les formats de date
  syslog et ISO (Ubuntu 24.04).

## Semaine 2 : ce qui est fait

### Blocage (IPS)
- **Deux modes** : `--mode ids` (détection seule, par défaut) et `--mode ips` (détection + blocage).
- Les règles vont dans une **chaîne iptables dédiée `PILOTSEC`** : les règles existantes du système
  ne sont jamais touchées, et l'arrêt retire tout proprement. IPv4 (iptables) et IPv6 (ip6tables).
- Blocage **temporaire** ou **définitif** selon le score de risque (voir semaine 3) ; le déblocage
  à l'échéance est automatique.
- **Protections** : jamais de blocage pour la liste blanche (IP ou réseaux CIDR), les adresses
  de la machine elle-même, localhost, multicast et adresses spéciales. Les IP sont validées avant
  tout appel à iptables.
- Au redémarrage, les blocages encore valides sont **réappliqués** depuis la base.

### Base de données SQLite (`pilotsec.db`)
- Table `alerts` : historique complet des alertes.
- Table `blocks` : historique des blocages (qui, pourquoi, quand, débloqué par qui).

### Tableau de bord web — http://127.0.0.1:8080
- Compteurs, dernières alertes, IP bloquées, top attaquants ; rafraîchi toutes les 3 s.
- Bloquer une IP (10 min, 1 h, 24 h, définitif) ou la débloquer en un clic.
- **Sécurité** : mot de passe obligatoire (verrouillage après 5 échecs), jeton CSRF,
  en-têtes CSP, écoute sur 127.0.0.1 par défaut. Les textes venant de l'attaquant
  (noms d'utilisateur…) ne sont jamais interprétés comme du HTML.

## Semaine 3 : ce qui est fait

### 10 types d'attaque détectés

| Attaque | Source | Règle | Points de risque |
|---|---|---|---|
| Scan de ports | réseau | 20 ports en 10 s | 20 |
| Ping flood | réseau | 100 pings/s depuis une IP | 25 |
| XSS | requêtes HTTP | `<script>`, `onerror=`, `javascript:`… | 30 |
| Force brute SSH | auth.log | 5 échecs en 60 s | 40 |
| Injection SQL | requêtes HTTP | `' OR '1'='1`, `UNION SELECT`, `SLEEP()`… | 40 |
| SYN flood | réseau | 200 SYN/s vers un même port | 50 |
| IP malveillante (entrante) | liste noire | IP ou réseau listé | 60 |
| Connexion réussie après force brute | auth.log | succès < 10 min après l'attaque | 100 |
| Machine qui contacte une IP malveillante | liste noire | signe d'infection | 100 |
| Usurpation ARP | réseau local | une autre MAC réclame une IP connue | jamais bloquée* |

\* L'IP de l'alerte ARP est celle de la **victime usurpée** (souvent la passerelle) : la bloquer couperait
le réseau. L'alerte donne la MAC de l'attaquant et ses autres IP connues.

Détails utiles :
- Requêtes HTTP décodées deux fois (`%2527` → `'`) pour contrer l'encodage ; testé contre des
  requêtes normales en français (« l'ordre du jour ») pour éviter les fausses alertes.
  **Limite** : le HTTPS est chiffré, donc invisible pour PilotSec.
- Un scan rapide n'est pas pris pour un SYN flood : le flood est compté par (IP, port).
- Liste noire : **Spamhaus DROP** (~1 750 réseaux détournés) + **abuse.ch Feodo Tracker**
  (serveurs de botnets), recherche par dichotomie (~70 000 paquets/s avec tous les détecteurs).

### Score de risque et réponse progressive
Chaque alerte ajoute des points à l'IP (tableau ci-dessus). Les points **perdent la moitié de leur
valeur chaque heure** : une IP qui se calme redescend. En mode IPS :

| Score | Réponse |
|---|---|
| < 30 | surveillance (alerte seulement) |
| ≥ 30 | blocage 10 min |
| ≥ 60 | blocage 1 h |
| ≥ 100 | blocage définitif |

Exemple : un scan (20) → surveillance ; un 2ᵉ scan (≈40) → 10 min ; puis une injection SQL (≈79) → 1 h.
Le score est calculé depuis la base : il survit aux redémarrages.

### Tableau de bord
- Graphique **attaques par heure** sur 24 h, empilé par famille (couleurs validées pour le daltonisme).
- Graphique **alertes par type**.
- Tableau **score de risque** : score, réponse prévue, bouton « Bloquer ».

## Installation

```bash
python3 -m venv .venv                 # si ensurepip manque : python3 -m venv --without-pip .venv
.venv/bin/pip install -r requirements.txt   #   puis : pip3 --python .venv/bin/python install -r requirements.txt
```

## Utilisation

```bash
export PILOTSEC_PASSWORD='un-mot-de-passe-solide'   # sinon un mot de passe est généré et affiché

# Détection seule (IDS)
sudo -E .venv/bin/python -m pilotsec --iface eth0

# Détection + blocage (IPS) ; pensez à mettre votre propre IP en liste blanche !
sudo -E .venv/bin/python -m pilotsec --iface eth0 --mode ips --whitelist 192.168.56.1

# Sans root : analyser des fichiers, puis consulter le résultat dans le tableau de bord
.venv/bin/python -m pilotsec --pcap capture.pcap --replay-auth-log auth.log
.venv/bin/python -m pilotsec --dashboard-only

# Liste noire : télécharger (à refaire chaque jour, ex. avec cron), puis l'utiliser
.venv/bin/python -m pilotsec --update-blacklist blacklist.txt
sudo -E .venv/bin/python -m pilotsec --iface eth0 --mode ips --blacklist blacklist.txt

# Toutes les options
.venv/bin/python -m pilotsec --help
```

Vérifier les règles posées : `sudo iptables -L PILOTSEC -n`

## Démonstration avec deux VM

Sur la VM victime (192.168.56.20) :
```bash
sudo -E .venv/bin/python -m pilotsec --iface enp0s8 --mode ips --whitelist 192.168.56.1
```
Ouvrir le tableau de bord, puis depuis la VM Kali (192.168.56.10) :
```bash
nmap -sS 192.168.56.20            # scan (20 pts) → surveillance
nmap -sS 192.168.56.20            # 2ᵉ scan (≈40 pts) → blocage 10 min
# débloquer l'IP dans le tableau de bord, puis :
hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://192.168.56.20   # force brute
sudo hping3 -S -p 80 --flood 192.168.56.20                              # SYN flood
sudo ping -f 192.168.56.20                                              # ping flood
curl "http://192.168.56.20/?id=1%20UNION%20SELECT%20password%20FROM%20users"   # injection SQL
curl "http://192.168.56.20/?q=%3Cscript%3Ealert(1)%3C/script%3E"               # XSS
sudo arpspoof -i eth0 -t 192.168.56.20 192.168.56.1                     # usurpation ARP
```
Pour les attaques web, il faut un serveur HTTP sur la victime (ex. `python3 -m http.server 80`).
Le tableau de bord passe par un tunnel SSH si besoin : `ssh -L 8080:127.0.0.1:8080 victime`.

## Tests

```bash
.venv/bin/python -m pytest -v
```
177 tests : détecteurs (dont fausses alertes à éviter), journal, moteur, base (et migration), blocage
(commandes iptables simulées), score de risque, tableau de bord (connexion, CSRF, XSS, entrées invalides)
et tests de bout en bout (un pcap contenant les 7 attaques réseau, CLI).

## Structure

```
pilotsec/
  models.py            PacketInfo, AuthEvent, Alert
  capture.py           Scapy → PacketInfo (direct ou pcap)
  authlog.py           lecture et analyse de auth.log
  detectors/
    port_scan.py       scan de ports
    brute_force.py     force brute et compromission
    web_attack.py      injection SQL et XSS
    flood.py           SYN flood et ping flood
    arp_spoof.py       usurpation ARP
    blacklist.py       liste noire (Spamhaus DROP, abuse.ch Feodo)
  risk.py              score de risque et réponse progressive
  engine.py            distribue les événements, anti-spam, liste blanche
  whitelist.py         liste blanche (IP et réseaux CIDR)
  storage.py           base SQLite
  blocker.py           blocage iptables (IPS)
  dashboard/           tableau de bord Flask (templates, JS, CSS)
  outputs.py           console et fichier JSONL
  __main__.py          ligne de commande
tests/
```

## Suite (semaine 4)
IA (détection d'anomalies, explications par Mistral), notifications e-mail/Telegram, rapport PDF, Docker.
