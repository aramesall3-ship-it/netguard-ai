
## Validation en direct (Kali vers Ubuntu)
| Test | Résultat |
|---|---|
| nmap -sS, 1000 ports | 246 flux capturés, 232 alertes PortScan (94 %) |
| 300 requêtes HTTP (curl) sans règle par IP | 99 faux positifs pour 100 flux |
| 300 requêtes HTTP (curl) avec règle par IP | 0 faux positif |

Règle ajoutée : une alerte PortScan n'est confirmée que si la même IP source touche au moins 15 ports distincts en 10 s.

Limites : la capture Scapy en VM ne voit qu'environ 25 % des paquets d'un scan de 0,7 s. Seul le PortScan est validé en direct. Le trafic normal testé est simple (HTTP).

Scan limité (nmap -sS --max-rate 100, ports 1-1000) : 1000 flux analysés, 979 alertes PortScan (97,9 %). Limite : avec un scan rapide, une partie des paquets n'est pas capturée.

## Captures

![Alertes](docs/alertes.png)
![Avant / après](docs/avant_apres.png)
![Dashboard](docs/dashboard.png)
