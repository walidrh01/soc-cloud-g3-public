# SOC Cloud G3

**Supervision et détection des menaces dans un cloud privé**

Projet Cloud · Walid Rhazouani · Groupe G3

Ce laboratoire centralise dans Wazuh les événements de Proxmox VE et les accès au stockage objet Garage S3. Une application Python importe les alertes sélectionnées dans SQLite. L’analyste peut alors documenter sa décision, vérifier le retour à l’état initial et exporter le dossier d’incident en PDF.

**Résultats du 18 décembre 2026** — Les neuf règles ont satisfait les critères de validation sur 38 événements synthétiques. Lors d’une campagne distincte sur les machines du laboratoire, Wazuh a détecté les neuf opérations attendues. Les trois lectures du leurre S3 ont chacune produit un ticket en **7,0 s en moyenne**.

[Architecture](#architecture) · [Règles Wazuh](#règles-wazuh) · [Performances](#performances) · [Réponse aux incidents](#réponse-aux-incidents) · [Déploiement](#déploiement) · [Validation](#validation)

[Rapport de performance (PDF)](docs/performances/Performances-SOC-Cloud-G3.pdf) · [Soutenance (PowerPoint)](docs/performances/Soutenance-SOC-Cloud-G3.pptx) · [Matrice de validation](docs/05-matrice-validation.md)

## Architecture

```mermaid
flowchart LR
  P["Proxmox VE<br/>VM 101"] -->|Journaux agent| W["Wazuh Manager<br/>9 règles"]
  P -->|Tâches via API| C["Collecteur Python"] --> W
  D["Garage S3<br/>Nginx"] -->|Accès et volumes| W
  W --> I["Indexer et Dashboard"]
  W -->|Alertes sélectionnées| T["Tickets Python<br/>SQLite"]
  T --> A["Décision de l'analyste"]
  A --> B["PB01 · Compte Proxmox"]
  A --> S["PB02 · Lecture S3"]
```

Le poste Windows héberge trois machines sous VMware Workstation, reliées par le réseau privé VMnet1. Ubuntu sous WSL sert de poste de contrôle Ansible. La VM témoin 101 reste arrêtée pendant les essais d’instantanés.

| Machine | Rôle | Données traitées |
|---|---|---|
| `pve-lab` | Proxmox VE et agent Wazuh | Authentifications de `pvedaemon` dans journald et opérations Web dans `/var/log/pveproxy/access.log` |
| `data` | Garage S3, Nginx et agent Wazuh | Requêtes S3 dans `/var/log/nginx/pfa-s3.jsonl` et volumes agrégés dans `/var/log/pfa-s3-volume.jsonl` |
| `soc` | Wazuh Manager, Indexer, Dashboard, Filebeat et application de tickets | Tâches Proxmox dans `/var/log/pfa-proxmox.jsonl`, alertes Wazuh et historique SQLite |

**Où chercher une alerte ?** Les deux agents transmettent leurs journaux au gestionnaire. Pour les instantanés, le [collecteur Proxmox](collecte/proxmox-snapshots.py) interroge directement l’API depuis `soc` et déduplique les tâches par identifiant UPID. Dans Threat Hunting, ces alertes portent donc le nom d’agent `soc`.

```text
rule.id:"100004" AND agent.name:"pve-lab"
rule.id:"100005" AND agent.name:"soc"
rule.id:"100008" AND agent.name:"data"
```

## Règles Wazuh

Chaque identifiant ouvre la règle XML correspondante. La colonne **Ticket** indique si l’application importe cette alerte automatiquement.

| Règle | Événement surveillé | Niveau | MITRE ATT&CK | Ticket |
|---|---|---:|---|:---:|
| [100001](detections/100001-proxmox-echecs-repetes.xml) | Cinq refus Proxmox en 60 s pour le même utilisateur et la même IP | 7 | T1110.001 | Oui |
| [100002](detections/100002-proxmox-succes-apres-refus.xml) | Connexion réussie du même utilisateur dans les 300 s après 100001 | 9 | T1078 | Non |
| [100003](detections/100003-proxmox-creation-compte.xml) | Création de compte acceptée par l’interface Web Proxmox | 5 | T1136 | Non |
| [100004](detections/100004-proxmox-acl.xml) | Modification des permissions Proxmox par requête PUT avec réponse HTTP 200 | 7 | T1098 | Non |
| [100005](detections/100005-proxmox-suppression-snapshot.xml) | Suppression réussie d’un instantané de la VM 101 | 8 | T1490 | Non |
| [100006](detections/100006-snapshot.xml) | Création réussie d’un instantané | 7 | T1578.001 | Non |
| [100007](detections/100007-garage-listage-refuse.xml) | Requête ListObjectsV2 refusée sur le bucket `pfa-lab` (HTTP 403) | 6 | T1619 | Non |
| [100008](detections/100008-garage-lecture-leurre.xml) | Lecture de `/pfa-lab/document-leurre.txt` (HTTP 200) | 8 | T1530 | Oui |
| [100009](detections/100009-garage-volume-lecture.xml) | Volume de lecture S3 atteignant 512 octets par IP et par minute UTC | 7 | T1530 | Oui |

Les neuf règles correspondent à huit identifiants ATT&CK distincts. Les deux dernières décrivent des lectures de données cloud sous l’identifiant T1530. Une opération administrative légitime peut aussi déclencher une règle. L’analyste vérifie le contexte avant de décider d’une intervention.

[Voir la matrice ATT&CK](docs/matrice-mitre.png) · [Télécharger la couche Navigator](docs/soc-cloud-navigator.json) · [Comparer les niveaux de gravité](docs/performances/graphiques/04-niveaux.png)

<details>
<summary>Limites des données disponibles</summary>

- Pour 100002, le journal de connexion réussie ne fournit pas l’IP source. La corrélation repose sur l’utilisateur et l’agent.
- Pour 100004, le journal HTTP ne distingue pas l’ajout d’un droit de son retrait.
- Pour 100006, le collecteur limite les tâches à la VM 101. La règle XML ne filtre pas elle-même la VM.
- Pour 100009, le [collecteur de volume](infra/garage/s3-volume.py) applique le seuil du laboratoire. La règle traite le résumé reçu.

</details>

## Performances

![Délai moyen entre chaque opération et son alerte Wazuh](docs/performances/graphiques/01-detection.png)

Le délai de détection correspond au temps écoulé entre l’horodatage de l’opération et la première alerte associée. Pour Proxmox, la mesure commence à la fin de la tâche. Le collecteur consulte l’API environ toutes les 30 s, ce qui influence les délais observés.

| Scénario | Détections | Moyenne | Minimum | Maximum |
|---|---:|---:|---:|---:|
| Lecture du leurre S3 | 3/3 | 1,1 s | 0,43 s | 1,43 s |
| Suppression d’un instantané | 3/3 | 14,0 s | 13,04 s | 15,06 s |
| Création d’un instantané | 3/3 | 28,7 s | 28,00 s | 29,05 s |

**Du journal au ticket.** Sur les trois lectures du leurre, l’import dans SQLite a pris en moyenne 5,9 s après l’alerte. Les tickets INC-0004 à INC-0006 sont apparus respectivement 6, 2 et 13 secondes après la lecture. Aucune des trois lectures du document témoin n’a déclenché la règle 100008.

**Résolution.** L’analyste a clôturé INC-0002 en 28 min 07 s le 17 décembre. Ce ticket est distinct de la série de mesures. Un seul cas ne permet pas d’estimer un délai habituel de résolution.

Les horodatages source et SQLite ont une précision d’une seconde. Les délais restent approximatifs et les résultats concernent uniquement les essais décrits.

[Mesures par essai (CSV)](docs/performances/donnees/mesures.csv) · [Délais de création des tickets](docs/performances/graphiques/02-tickets.png) · [Bilan des indicateurs](docs/performances/graphiques/05-indicateurs.png) · [Scripts de mesure](mesures/)

## Réponse aux incidents

L’[application de tickets](ticketing/tickets.py) lit `/var/ossec/logs/alerts/alerts.json` à intervalles réguliers, avec une minuterie de 15 s. Elle conserve les tickets dans `/var/lib/pfa-tickets/tickets.db`. L’interface propose une connexion analyste, un tableau de bord, un historique des décisions et un [rapport PDF par incident](ticketing/soc_pdf.py).

**L’analyste garde la main sur le confinement.** L’enregistrement d’une décision dans le ticket ne lance aucune commande distante. Les exercices suivants utilisent des ressources témoins et contrôlent la restauration.

| Exercice | Origine du ticket | Action et résultat |
|---|---|---|
| [PB01 sur Proxmox](infra/proxmox/pb01.py) | INC-0003, [ticket de démonstration](infra/proxmox/pb01-ticket.py) après rejeu synthétique de 100001 | Le compte témoin passe de l’état actif à désactivé, puis revient à l’état actif sur `pve-lab`. |
| [PB02 sur Garage S3](infra/garage/pb02.py) | INC-0002, import automatique d’une alerte 100008 du laboratoire | Sur `data`, le retrait temporaire du droit de lecture de `pfa-reader` bloque l’accès au document témoin. Les contrôles HTTP donnent 200, puis 403, puis 200 après restauration. |

## Déploiement

> Les adresses 198.51.100.0/24 sont fictives. Avant toute installation, adapter les adresses dans les scripts, le proxy, les certificats et les mesures. Copier ansible/inventory.example.yml vers ansible/inventory.yml et configurer les hôtes locaux. Conserver les secrets hors du dépôt.


Les playbooks Ansible configurent la collecte et les règles sur des machines déjà installées. Ils supposent que Wazuh fonctionne, que les agents sont enregistrés et que les hôtes disposent de Python 3 et de systemd.

### 1. Préparer le laboratoire

1. Suivre le [guide du premier jalon](docs/01-premier-jalon.md) pour comprendre la topologie, la VM 101 et le premier test Wazuh.
2. Préparer l’[accès d’audit à Proxmox](docs/02-collecte-proxmox.md) et la synchronisation des horloges. Sur `soc`, la collecte attend `/etc/pfa-proxmox/api-token` et `/etc/pfa-proxmox/pve-root-ca.pem`.
3. Configurer [Garage, le proxy Nginx et la journalisation S3](docs/03-garage.md), puis vérifier [l’agent Proxmox et les journaux d’authentification](docs/04-authentification-proxmox.md).
4. Sur le poste de contrôle Linux ou WSL, installer Ansible et le client SSH. Pour les commandes avec `-k`, prévoir `sshpass` si le client Ansible le demande. Adapter l’[inventaire](ansible/inventory.example.yml) et vérifier les adresses, noms et chemins propres au laboratoire dans les scripts.

Les guides retracent aussi les essais manuels initiaux. Vérifier les fichiers déjà installés avant de déployer les règles afin d’éviter les identifiants en double. Garder les mots de passe et les jetons hors du dépôt.

### 2. Configurer la collecte et les détections

Depuis la racine du dépôt sous Linux ou WSL, contrôler l’inventaire et la syntaxe.

```bash
ansible-inventory -i ansible/inventory.yml --graph
ansible-playbook -i ansible/inventory.yml ansible/collecte.yml --syntax-check
ansible-playbook -i ansible/inventory.yml ansible/deployer-regles.yml --syntax-check
```

Prévisualiser les changements machine par machine. L’option `-k` demande le mot de passe SSH et `-K` celui de l’élévation de privilèges. L’inventaire fourni utilise déjà `root` sur Proxmox.

```bash
ansible-playbook -i ansible/inventory.yml ansible/collecte.yml --limit pve-lab -k --check
ansible-playbook -i ansible/inventory.yml ansible/collecte.yml --limit data -k -K --check
ansible-playbook -i ansible/inventory.yml ansible/collecte.yml --limit soc -k -K --check
ansible-playbook -i ansible/inventory.yml ansible/deployer-regles.yml -k -K --check
```

Après vérification, reprendre les quatre commandes sans `--check` pour appliquer les changements. Le [déploiement des règles](ansible/deployer-regles.yml) sauvegarde les fichiers remplacés, vérifie la configuration et redémarre le gestionnaire si les règles ont changé.

### 3. Installer l’application sur le serveur SOC

Sur `soc`, depuis la racine d’une copie du projet, utiliser un terminal interactif. L’installateur requiert Python 3.10 ou supérieur et installe ReportLab et les polices DejaVu avec APT si nécessaire.

```bash
sudo bash ticketing/install.sh
sudo -u pfa-tickets /usr/local/bin/pfa-tickets passwd
sudo -u pfa-tickets /usr/local/bin/pfa-tickets list
```

La commande `passwd` initialise ou remplace le mot de passe du compte `analyste` et ferme les sessions existantes. Pour accéder à l’interface locale depuis Windows, ouvrir le tunnel suivant dans PowerShell et garder cette fenêtre ouverte.

```powershell
ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 adminsoc@198.51.100.129
```

Ouvrir ensuite `http://127.0.0.1:8787/connexion` dans le navigateur. Adapter l’adresse SSH si l’inventaire a changé.

### 4. Contrôler les services

Sur le poste de contrôle, vérifier les trois hôtes après installation. Le contrôle couvre aussi les minuteries de collecte et l’application de tickets.

```bash
ansible-playbook -i ansible/inventory.yml ansible/verifier-services.yml --limit soc -k
ansible-playbook -i ansible/inventory.yml ansible/verifier-services.yml --limit pve-lab -k
ansible-playbook -i ansible/inventory.yml ansible/verifier-services.yml --limit data -k
```

## Validation

Sur `soc`, depuis la racine du projet contenant [les jeux d’essai](tests/fixtures/), exécuter les commandes dans Bash. Le premier contrôle vérifie la configuration du gestionnaire. Le second ouvre une session `wazuh-logtest` par règle.

```bash
sudo -v
sudo /var/ossec/bin/wazuh-analysisd -t && (
  set -o pipefail
  python3 tests/valider_regles.py | tee "$HOME/validation-$(date -u +%Y%m%d-%H%M%S).md"
)
```

**Résultat de référence** — 9 règles conformes sur 9, avec 10 déclenchements attendus et 28 événements de contrôle ou de préparation. Un contrôle peut déclencher une autre règle. Le rejeu vérifie les séquences, les niveaux et les identifiants ATT&CK. Il faut des essais sur les machines pour mesurer le transport des journaux et la création des tickets.

[Résultat détaillé](docs/resultat-validation.md) · [Données de validation (CSV)](docs/performances/donnees/validation.csv) · [Graphique des 38 événements](docs/performances/graphiques/03-validation.png)

## Organisation du dépôt

| Dossier | Contenu |
|---|---|
| [ansible/](ansible/) | Inventaire, playbooks, module de configuration des sources et tests |
| [collecte/](collecte/) | Collecteur de tâches Proxmox et unités systemd |
| [detections/](detections/) | Neuf règles XML pour Wazuh |
| [infra/](infra/) | Installation des composants Proxmox et Garage, exercices PB01 et PB02 |
| [ticketing/](ticketing/) | Application Python, interface, export PDF et tests |
| [mesures/](mesures/) | Calcul des délais Proxmox et S3 |
| [tests/](tests/) | Rejeu synthétique et journaux fictifs |
| [docs/](docs/) | Guides, preuves de validation, matrice ATT&CK et livrables de performance |

Le [plan du PFA G3](PLAN-PFA-G3.md) retrace les choix initiaux et les jalons du projet.
