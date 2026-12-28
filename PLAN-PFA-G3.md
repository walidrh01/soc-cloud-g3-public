# PFA G3 — Supervision et détection des menaces dans un cloud privé

**Projet de fin d’année de 5e année CIR · Groupe G3 · Pr. Hatim Jaadouni · 2026–2027**
**État du laboratoire d’après les preuves collectées au 17 décembre 2026**

## 1. Objectif et résultat attendu

Le projet répond à la question suivante : comment superviser un cloud privé, détecter des opérations suspectes à partir de ses journaux et faciliter la réponse aux incidents ? Le laboratoire reproduit deux surfaces à surveiller : l’administration des machines virtuelles sur Proxmox et l’accès aux objets sur un stockage compatible S3.

Le résultat attendu est un parcours reproductible. Un événement du laboratoire est journalisé et transmis à Wazuh. Une règle l’évalue et l’alerte est consultable dans le tableau de bord. Pour deux scénarios, l’alerte doit aussi ouvrir un ticket et permettre de démontrer une action de réponse réversible. Les tests mesurent le délai de détection et distinguent les cas attendus des activités normales.

| Périmètre | Exigences |
|---|---|
| Sujet écrit | Cahier des charges, état de l’art, architecture justifiée, infrastructure versionnée par code, supervision, au moins 15 règles mappées à MITRE ATT&CK Cloud, rapport de tests, au moins 3 playbooks, rapport final, présentation et démonstration. |
| Périmètre retenu par le groupe | Réalisation d’environ 50 à 70 % du sujet, avec **9 règles de détection** dans la plage de 8 à 10 et **2 playbooks de réponse**. La priorité est de boucler la chaîne sur Proxmox et Garage, puis de rendre le déploiement et les essais reproductibles. |
| Extensions de l’architecture cible | VM `apps` avec K3s et son audit, PostgreSQL sur `data`. Ces composants restent à déployer selon le périmètre de la soutenance et les ressources du poste. Le ticketing local est déployé sur `soc`. |

Le déploiement utilise le PC et le réseau virtuel du laboratoire. Il ne dépend d’aucune consommation facturée sur un cloud public ni d’un abonnement Wazuh ou Proxmox pour les fonctions retenues.

## 2. Architecture et dimensionnement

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

### Hébergement des machines

| Machine | Hébergement et système | Ressources | Adresse et rôle |
|---|---|---|---|
| Poste Windows | Hôte physique, VMware Workstation et PowerShell | PC du groupe | Administration via navigateur et SSH. VMnet1 relie les machines VMware sur le réseau privé du laboratoire. |
| `pve-lab` | VM VMware Workstation, Proxmox VE 9.3.1 sur Debian 13 | 2 vCPU, 4 Gio de RAM, disque virtuel dynamique de 110 Go | `198.51.100.10`, interface Proxmox sur HTTPS `8006`. Héberge la VM témoin et fournit les traces d’administration. |
| `101 (temoin)` | VM créée dans Proxmox | 1 vCPU, 1 Gio de RAM, disque de 8 Gio sur `local-lvm` | Maintenue à l’arrêt pour les essais d’instantanés. La virtualisation imbriquée n’a pas pu être activée sur le poste utilisé. |
| `soc` | VM VMware Workstation, Ubuntu Server 24.04 | 4 vCPU, 8 Gio de RAM, 60 Go prévus | `198.51.100.129`, tableau de bord Wazuh sur HTTPS `443`. Collecteur Proxmox, Wazuh 4.14.11 et Chrony. |
| `data` | VM VMware Workstation, Ubuntu Server 24.04 | 2 vCPU, 3 Gio de RAM, 35 Gio de disque | `198.51.100.130`, S3 via Nginx sur HTTPS `8443`. Garage 2.6.0, agrégation du volume de lecture et agent Wazuh. |
| `apps` | VM Linux de l’architecture cible | 2 vCPU, 4 Gio de RAM, 35 Go proposés | K3s à un nœud, application de démonstration et journaux d’audit Kubernetes. |

Le réseau de laboratoire est `198.51.100.0/24` sur VMnet1. Les VM `soc` et `data` disposent aussi d’une carte NAT pour les téléchargements. Le placement de `soc` et `data` directement dans VMware rend la démonstration possible sur le poste actuel.

### Les cinq couches de supervision

| Couche | Composants et flux |
|---|---|
| Infrastructure supervisée | L’API et les journaux de Proxmox couvrent la gestion des VM et des identités. Garage représente le stockage objet. |
| Collecte et normalisation | Sur `soc`, un collecteur Python interroge l’API Proxmox. Sur `data`, Nginx écrit un journal JSONL et un script agrège les octets lus. L’agent Wazuh de `data` remonte ces deux journaux. La remontée de `pvedaemon` depuis `pve-lab` reste à valider. |
| Indexation | Filebeat transmet les alertes du Manager à Wazuh Indexer. L’index conserve les champs consultés depuis le tableau de bord. |
| Analyse et détection | Wazuh Manager décode les journaux et applique les règles. Les alertes locales sont disponibles dans `/var/ossec/logs/alerts/alerts.json`. |
| Visualisation et réponse | Wazuh Dashboard permet le triage. Les deux workflows de réponse prévus créeront un ticket, traceront la décision et permettront de vérifier le retour à l’état initial. |

### Flux réseau et fichiers à connaître

| Flux | Détail |
|---|---|
| `soc` → `pve-lab` | API en HTTPS `8006`. Le jeton possède le droit `Sys.Audit` sur le nœud. Le collecteur vérifie le certificat avec l’autorité Proxmox. Il lit les tâches de la VM `101` toutes les 30 s et déduplique les instantanés par UPID dans `/var/log/pfa-proxmox.jsonl`. |
| Client S3 → `data` | HTTPS `8443` vers Nginx, puis HTTP local vers Garage sur `127.0.0.1:3900`. Le journal `/var/log/nginx/pfa-s3.jsonl` contient notamment l’IP source, la méthode, le chemin, le statut, les octets et l’identifiant de requête. |
| `data` → `soc` | L’agent Wazuh transmet le journal Nginx et les résumés de `/var/log/pfa-s3-volume.jsonl`. L’agent `data` est actif avec l’ID `001`. |
| `pve-lab` → `soc` | Chrony synchronise l’horloge Proxmox sur `soc`. Le flux de journaux d’authentification `pvedaemon` vers le Manager sera disponible après enrôlement de l’agent. |
| Windows → labo | Le navigateur donne accès aux interfaces d’administration. SSH ouvre les consoles et SCP transfère les scripts ou paquets entre le poste et les machines. |

## 3. Rôle et justification des outils

| Outil | Pourquoi il est utilisé |
|---|---|
| **VMware Workstation** | Exécute les VM sur le PC Windows et fournit le réseau virtuel privé. |
| **Proxmox VE** | Sert de plateforme de cloud privé et de source d’événements. Les permissions, les comptes, les instantanés et l’API donnent des opérations d’administration à observer. Un instantané sur la VM `101` suffit pour démontrer la collecte et la détection. |
| **Debian et Ubuntu Server** | Debian est la base de l’hôte Proxmox. Ubuntu Server héberge les services du SOC et du stockage sur `soc` et `data`. |
| **Wazuh Agent et journald** | L’agent transfère les journaux d’une machine au Manager. Journald conserve les événements système, dont les refus d’authentification produits par `pvedaemon`. |
| **Wazuh Manager, Filebeat, Indexer et Dashboard** | Le Manager normalise et analyse les événements. Filebeat transporte les alertes vers l’Indexer, qui les rend interrogeables. Le Dashboard sert à filtrer les résultats, vérifier la gravité et examiner les détails. |
| **Garage, S3 et Nginx** | Garage héberge les objets du bucket `pfa-lab` via une API compatible S3. Nginx termine HTTPS et produit les traces de requête qui servent aux règles. Le stockage de démonstration utilise un seul nœud, en zone `lab`, avec un facteur de réplication de 1 et environ 4,7 Gio utilisables. |
| **Python, Bash et systemd** | Python normalise les événements Proxmox et agrège les lectures S3. Bash sert aux scripts d’installation. Les services et minuteurs systemd périodisent les tâches et exposent leurs journaux d’exécution. |
| **Chrony** | Réduit l’écart d’horloge entre les nœuds. La synchronisation rend comparables les heures de l’événement et de l’alerte. |
| **MITRE ATT&CK** | Fournit un vocabulaire commun pour documenter ce que chaque règle peut signaler. Une correspondance ATT&CK décrit le comportement observé et aide le triage. |
| **Ansible, Cloud-Init et Git** | Cloud-Init initialise une VM issue d’un modèle. Ansible déploie et configure les services de façon reproductible. Git conserve les scripts, les règles et l’historique des changements. L’automatisation et le premier commit restent à réaliser. |
| **K3s et audit Kubernetes** | Permettraient d’exécuter la charge applicative sur un petit cluster et de tracer les actions sur son API. |
| **PostgreSQL** | Hébergerait les tables et données fictives de l’application de démonstration sur `data`. |
| **Application locale de tickets et SQLite** | Le collecteur importe les alertes 100001, 100008 et 100009. La fiche conserve leur identifiant, les données utiles et l’historique. La création automatique est confirmée pour 100008. |

## 4. Avancement et plan de réalisation

Les neuf règles sont développées. Sept ont produit une alerte réelle visible dans Wazuh (`100003` à `100009`). Les corrélations `100001` et `100002` ont été validées sur journaux synthétiques. PB02 est démontré sur le ticket S3 INC-0002. PB01 a été exécuté sur le compte témoin après import du résultat synthétique de wazuh-logtest (INC-0003).

| Jalon | Travail | Critère de fin | État |
|---|---|---|---|
| 0. Cadrage et état de l’art | Fixer le périmètre, justifier le labo local et rédiger le cahier des charges. Préparer un court état de l’art sur les menaces cloud, la responsabilité partagée, le moindre privilège, SIEM, XDR, CSPM, CWPP et SOAR. | Cahier des charges, architecture et état de l’art prêts pour l’encadrant. | Cadrage documenté. État de l’art à rédiger. |
| 1. Déployer le socle | Installer Proxmox, Wazuh et Garage. Créer le bucket et la VM témoin. Synchroniser les horloges. | Les interfaces répondent. L’agent `data` est actif et la collecte de snapshots fonctionne. | Démontré. |
| 2. Collecter et détecter les refus Proxmox | Enrôler l’agent Wazuh, vérifier la remontée des journaux `pvedaemon` et tester la corrélation. | `pve-lab` apparaît `Active` sur `soc`. Le refus isolé correspond à `87201` et la séquence synthétique déclenche `100001`. | Validé. Agent actif avec l’ID `002`. |
| 3. Compléter les neuf règles | Confirmer les sources, documenter le mapping MITRE et tester un cas attendu et un cas témoin par règle. | Neuf règles fonctionnelles et une matrice de tests avec alertes, temps mesurés et contrôles. | 9 testées dont 7 sur événements réels. Matrice à compléter. |
| 4. Versionner et automatiser | Faire le premier commit des fichiers du projet après contrôle des secrets. Créer un inventaire Ansible et automatiser les configurations existantes de collecte et de détection. Tester les relances, puis le modèle Cloud-Init si le poste permet le scénario. | Le dépôt contient le déploiement reproductible. Une seconde exécution Ansible ne duplique ni les blocs de configuration, ni les services. | Scripts et guides présents. Aucun commit constaté et déploiement Ansible à réaliser. |
| 5. Livrer les deux playbooks | Relier les règles choisies aux workflows de réponse, journaliser la décision et tester le confinement et la restauration sur des ressources de démonstration. | Deux chaînes `alerte → ticket → décision → action → restauration` testées avec leurs preuves. | PB02 démontré, ticket INC-0002 résolu. PB01 démontré sur le compte témoin, ticket INC-0003 résolu et PDF vérifié. |
| 6. Finaliser | Consolider la matrice de tests, les figures et les mesures. Rédiger le rapport, préparer les diapositives, répéter la démo et préparer une vidéo de secours. | Rapport, support, dépôt et démonstration exploitables par le jury. | Schéma et premières preuves disponibles. |

Le jalon Git peut démarrer dès maintenant. La finalisation des règles dépend des journaux effectivement disponibles. Les playbooks dépendent des règles qui leur servent de déclencheurs. Le sujet demande un point d’avancement hebdomadaire avec l’encadrant.

## 5. Catalogue des neuf règles

Les captures des tests réels des règles `100003` à `100005` figurent dans la note Obsidian `cloud`. Le rattachement MITRE de `100004` et `100005` reste à justifier.

| ID | Scénario | État, niveau et mapping connus | Contrôle à documenter |
|---|---|---|---|
| `100001` | Cinq refus de connexion Proxmox sur 60 s avec le même nom d’utilisateur décodé et la même IP. | Test synthétique validé, niveau 7, `T1110.001`. Elle s’appuie sur la règle native `87201`. Le champ utilisateur natif est extrait sans le suffixe du royaume pour PAM et PVE. | Un refus isolé et une séquence de cinq refus. |
| `100002` | Succès natif `87203` dans les 300 s suivant `100001`, pour le même nom d’utilisateur décodé sur le même agent. Le succès observé ne comporte aucune IP et `dstuser` omet le royaume. | Test synthétique validé le 17 décembre 2026, niveau 9, `T1078`. Manager redémarré et confirmé actif après contrôle de la configuration. | Le succès isolé et celui d’`autre-test` correspondent à `87203`. Seul le dernier succès de `serie-test` déclenche `100002`. |
| `100003` | Création de compte via `POST /api2/extjs/access/users` (HTTP 200). | Alerte réelle de niveau 5 le 17 décembre à 21:09:28 UTC, T1136. Le nom du compte figure dans la vue Utilisateurs. | GET 200 → 31108 et POST 403 → 31101. |
| `100004` | Modification des ACL via `PUT /api2/extjs/access/acl` (HTTP 200). | Alerte réelle de niveau 7 à 21:23:58 UTC. La vue Permissions confirme PVEAuditor sur la VM 101. | Contrôles à conserver dans la matrice de tests (GET et PUT refusé). |
| `100005` | Suppression de `pfa-test-100005` sur la VM 101 par `root@pam`. | Tâche `qmdelsnapshot` OK à 21:41:26 UTC le 17 décembre 2026. Même UPID dans l’alerte de niveau 8 sur `soc` à 21:41:41,502 UTC, soit environ 15,5 s sur cet essai. | Les trois instantanés initiaux sont conservés. Comparer avec la création (100006). |
| `100006` | Création réussie d’un instantané sur la VM `101`. | Démontrée, niveau 7, `T1578.001`. | Snapshot échoué et démarrage de VM vérifiés hors critères de cette règle avec `wazuh-logtest`. |
| `100007` | Listage S3 du bucket `pfa-lab` refusé avec HTTP 403. | Démontrée, niveau 6, `T1619`. | Formaliser un listage autorisé ou un refus sur un chemin hors critères. |
| `100008` | Lecture réussie du fichier leurre `document-leurre.txt`. | Démontrée, niveau 8, `T1530`. | La lecture réussie du document témoin ne déclenche pas `100008`. |
| `100009` | Lectures réussies du bucket totalisant au moins 512 octets par source dans une minute UTC fixe. | Démontrée, niveau 7, `T1530`. Le seuil est calibré pour de petits objets de test. | Dépassement démontré à 900 octets. Une lecture isolée à 300 octets sert de contrôle. |

Un instantané ou une lecture volumineuse peut être légitime. Le rapport doit préciser les limites de chaque règle, notamment les opérations de maintenance et le découpage en minutes fixes de la règle de volume.

### Test réel du ticketing le 17 décembre 2026

La règle `100008` a déclenché l’alerte `1797546525.1148446` à 22:28:45,351 UTC. Le collecteur a créé `INC-0002` à 22:28:53 UTC, soit environ 8 secondes après l’alerte sur cet essai. Le même identifiant figure dans Wazuh et sur la fiche du ticket. Les cinq captures sont dans la note Obsidian `cloud`.

## 6. Deux playbooks de réponse à réaliser

Chaque playbook crée ou met à jour un ticket à partir de l’identifiant unique de l’alerte. Le ticket conserve les preuves, les horaires, la décision, l’action et le retour à l’état initial. Les actions de confinement portent sur des comptes, clés et données fictifs dédiés au labo, après validation de l’opérateur.

| Playbook | Déclencheur et triage | Réponse et restauration | Preuves attendues |
|---|---|---|---|
| **Compte Proxmox suspect** | Alerte `100001`. Identifier le compte visé, la source et l’intervalle. Vérifier si l’activité correspond à un test prévu. | Créer le ticket, notifier dans l’interface locale et soumettre une désactivation temporaire du compte témoin. Rétablir le compte et vérifier son état. | Alerte, ticket horodaté, décision, état du compte avant et après restauration. |
| **Lecture S3 suspecte** | Alerte `100008` ou `100009`. Examiner la source, le bucket, l’objet, le statut et l’identifiant de requête disponible. | Créer le ticket. Lorsque l’investigation relie la requête à une clé de démonstration, soumettre le retrait temporaire de son droit de lecture sur le bucket. Rétablir le droit et vérifier la lecture témoin. | Alerte, ticket, lecture refusée après confinement, lecture autorisée après restauration. |

Un même événement rejoué ne doit pas créer plusieurs tickets. Une action échouée reste visible dans le ticket avec son résultat. Les playbooks de réponse pilotent les incidents. Les playbooks Ansible configurent les machines.

## 7. Validation, captures et mesures

### Résultats déjà observés

| Alerte | Preuve et résultat |
|---|---|
| `100006` | Snapshot `test-snapshot-03` terminé le 6 décembre à 13:18:17 UTC. Alerte Manager à 13:18:28.347 UTC. **11,3 s** entre la fin de la tâche et l’écriture de l’alerte sur cet essai. |
| `100007` | Requête de listage refusée à 14:16:39 UTC. Alerte sur l’agent `data` à 14:16:41.255 UTC. Délai estimé à **2,3 s** sur cet essai, avec un horodatage source à la seconde. |
| `100008` | Lecture du leurre à 14:25:01 UTC. Alerte à 14:25:03.354 UTC. Délai estimé à **2,4 s** sur cet essai. La lecture du document témoin a aussi reçu HTTP 200 et une seule alerte `100008` a été observée. |
| `100009` | Trois lectures de 300 octets dans la minute UTC de 14:37, soit **900 octets**. Alerte à 14:38:15.747 UTC. L’agrégation attend la fin de la fenêtre avant d’émettre le résumé. |

### Matrice de tests à compléter

Pour chaque scénario, relever la date UTC, la source, le type d’événement, l’UPID ou l’identifiant de requête lorsqu’il existe, la règle, le niveau, le résultat attendu, le résultat observé et la référence de la capture. Indiquer si le test utilise un événement réel du labo ou un journal synthétique. Comparer les dates de l’événement et de l’écriture de l’alerte sur le Manager. Pour le volume S3, consigner aussi la fin de fenêtre et l’heure du résumé.

- **Taux de détection** = cas positifs ayant déclenché la règle ÷ cas positifs exécutés × 100.
- **Taux de faux positifs sur les contrôles** = cas témoins ayant déclenché la règle ÷ cas témoins exécutés × 100.
- Répéter les essais en séparant les cas positifs des cas témoins. Pour le volume S3, attendre une nouvelle fenêtre minute. Présenter le nombre d’essais avec les taux et les délais.

### Captures à garder pour le rapport

| Capture | Où la prendre | Éléments utiles à afficher |
|---|---|---|
| Infrastructure Proxmox | Interface Proxmox, nœud `pve-lab` puis VM `101`. | Arborescence, stockage et résultat `TASK OK` de l’instantané. |
| Configuration du stockage | Terminal de `data`, sorties `sudo garage layout show` et `sudo garage bucket list`. | Zone `lab`, capacité, version du plan et bucket `pfa-lab`. |
| Collecte et enrôlement | Terminal de `soc`, `sudo /var/ossec/bin/agent_control -lc` et journal du collecteur. | Agent `data`, agent `pve-lab` après validation et exécution du minuteur. |
| Règles validées | Wazuh **Threat Hunting → Events**. Filtrer par `rule.id:"100006"` et adapter l’identifiant. | Horodatage, niveau, description, agent. Ouvrir le détail pour les champs de corrélation. |
| Réponse à incident | Interface locale de tickets et trace du contrôle sur la ressource de test. | Identifiant du ticket, lien vers l’alerte, décision et résultat de la restauration. |

Masquer les jetons Proxmox, clés S3, mots de passe, clés privées et en-têtes d’autorisation dans les captures. Garder les secrets hors de Git et les paquets locaux dans `local/`.

## 8. Rapport, soutenance et reprise du travail

### Plan du rapport final

1. **Introduction et cahier des charges** — contexte cloud, problématique, objectifs et périmètre réduit.
2. **État de l’art et menaces** — responsabilité partagée, identités et droits, stockage objet, SIEM, SOAR et MITRE ATT&CK.
3. **Architecture et choix techniques** — schéma, emplacement des VM, dimensionnement, réseau, flux et choix d’une solution locale.
4. **Déploiement et reproductibilité** — configurations, inventaire Ansible, modèle Cloud-Init selon réalisation, versionnement Git et gestion des secrets.
5. **Collecte et détection** — sources, formats, règles et tableau de couverture ATT&CK.
6. **Validation et mesures** — scénarios, cas témoins, alertes, délais, taux, limites et captures.
7. **Réponse et conclusion** — deux playbooks, preuves de restauration, bilan et extensions possibles.

Pour la soutenance, montrer le schéma, déclencher un instantané de la VM témoin, retrouver l’alerte Proxmox, puis montrer un événement S3 jusqu’au ticket. Préparer des captures et une vidéo de secours. Conserver les résultats horodatés pour les démonstrations qui dépendent de la fenêtre d’agrégation.

### Prochaine action

1. Vérifier le retrait de la permission temporaire PVEAuditor du compte `pfa-regle-100003-b@pve` sur la VM 101.
2. Préparer le versionnement Git et l’inventaire Ansible. Le PDF de clôture du ticket de démonstration INC-0003 est archivé dans Obsidian. Les six étapes couvrent 8 min 01 s (23:11:00 à 23:19:01 UTC). Le 17 décembre 2026, PB01 a confirmé sur pve-lab les états de pfa-pb01@pve à 23:15:50 UTC (actif), 23:15:51 (désactivé) et 23:15:53 (réactivé). La capture est archivée dans Obsidian. Le ticket S3 INC-0002 est passé en analyse le 17 décembre 2026 à 22:33:27 UTC. Le rapport PDF exporté à 22:33:29 UTC a été vérifié et archivé dans Obsidian.
3. Compléter la matrice des contrôles et des délais. Pour PB02, la capture de DATA confirme la séquence HTTP 200 → 403 → 200. Le ticket INC-0002 a été clôturé le 17 décembre à 22:57 UTC, après 28 min 07 s. Son export archivé dans Obsidian contient cinq entrées, la restauration étant décrite dans la clôture.

## Sources du dossier

- **Sujet du professeur** — Hatim Jaadouni, *Conception d’une plateforme de supervision et de détection des menaces dans le Cloud*, PFA CIR 2026–2027, document *PFA 5ème année – G3.pdf*. Les sections 3 et 4 décrivent l’architecture et les livrables. La section 6 détaille les phases de réalisation.
- **Cadrage et lab** — [README](README.md), [premier jalon et preuves du snapshot](docs/01-premier-jalon.md), [collecte API et chronométrage Proxmox](docs/02-collecte-proxmox.md), [Garage et preuves S3](docs/03-garage.md), [authentification Proxmox](docs/04-authentification-proxmox.md).
- **Fichiers techniques** — [scripts et services de collecte Proxmox](collecte/), [règles et décodeur Wazuh](detections/), [installation Proxmox](infra/proxmox/), [installation Garage et tests locaux](infra/garage/), [journaux synthétiques](tests/fixtures/).
