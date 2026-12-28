# Collecte automatique des instantanés Proxmox

Le collecteur s'exécute sur `soc`. Toutes les 30 secondes, il consulte les tâches récentes de la VM `101` via l'API HTTPS de `pve-lab`. Il ajoute les instantanés réussis au fichier JSONL déjà surveillé par Wazuh. L'UPID permet d'ignorer les tâches déjà présentes dans le fichier, y compris le premier événement importé à la main.

## 1. Créer un accès d'audit Proxmox

Dans **pve-lab → Shell**, crée un utilisateur de service et un rôle limité à la lecture des informations du nœud. Le jeton à privilèges séparés reçoit ce même rôle sur le seul nœud `pve-lab`.

```bash
pveum user add pfa-collector@pve
pveum role add PFACollectTasks --privs 'Sys.Audit'
pveum acl modify /nodes/pve-lab --users pfa-collector@pve --roles PFACollectTasks --propagate 0
pveum user token add pfa-collector@pve wazuh --privsep 1
pveum acl modify /nodes/pve-lab --tokens 'pfa-collector@pve!wazuh' --roles PFACollectTasks --propagate 0
```

Copie localement la valeur `value` du jeton affichée à la création. Elle est nécessaire à l'étape 2. Le compte de service peut rester sans mot de passe. [API des tâches et autorisation `Sys.Audit`](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Tasks.pm)

Toujours dans le Shell Proxmox, affiche le **certificat public de l'autorité** et copie le bloc PEM complet.

```bash
cat /etc/pve/pve-root-ca.pem
```

Le collecteur vérifie la connexion HTTPS avec ce certificat. Le certificat présenté par `pve-lab` comprend l'adresse `198.51.100.10`. [Certificats de l'API Proxmox](https://pve.proxmox.com/pve-docs/pve-admin-guide.pdf#page=100)

## 2. Installer les fichiers sur soc

Depuis **PowerShell Windows**, dans le dossier du projet :

```powershell
scp './collecte/proxmox-snapshots.py' './collecte/pfa-proxmox.service' './collecte/pfa-proxmox.timer' 'adminsoc@198.51.100.129:/home/adminsoc/'
```

Dans la **session SSH adminsoc@soc**, installe les fichiers et crée le répertoire protégé.

```bash
sudo install -d -m 0700 /etc/pfa-proxmox
sudo install -m 0755 ~/proxmox-snapshots.py /usr/local/bin/pfa-proxmox-snapshots
sudo install -m 0644 ~/pfa-proxmox.service ~/pfa-proxmox.timer /etc/systemd/system/
sudo nano /etc/pfa-proxmox/pve-root-ca.pem
```

Colle le certificat public dans Nano et enregistre. Pour le jeton, exécute les commandes suivantes **ligne par ligne**. À l'invite `Valeur du jeton Proxmox`, saisis seulement le secret et appuie sur Entrée. Garde-le hors des captures et du dépôt.

```bash
sudo -v
sudo touch /etc/pfa-proxmox/api-token
sudo chmod 0600 /etc/pfa-proxmox/api-token
read -rsp 'Valeur du jeton Proxmox : ' pfa_token
printf '\n'
printf 'pfa-collector@pve!wazuh=%s\n' "$pfa_token" | sudo tee /etc/pfa-proxmox/api-token >/dev/null
unset pfa_token
```

## 3. Valider la collecte puis activer le minuteur

Lance d'abord le service seul. Si le premier instantané est déjà dans le fichier JSONL, le collecteur doit signaler zéro nouvelle tâche.

```bash
sudo systemctl daemon-reload
sudo systemctl start pfa-proxmox.service
sudo journalctl -u pfa-proxmox.service -n 12 --no-pager
```

Si le service réussit, démarre le minuteur.

```bash
sudo systemctl enable --now pfa-proxmox.timer
systemctl list-timers pfa-proxmox.timer
```

Crée ensuite `test-snapshot-02` sur la VM arrêtée `101` depuis Proxmox. Dans Wazuh, ouvre **Threat Hunting → Events**, actualise et utilise le filtre `rule.id:"100006" and data.pfa_transport:"proxmox_api"`. L'événement doit porter un nouvel UPID. Actualise après un autre passage du minuteur pour vérifier que cet UPID reste unique.

Si le service affiche une erreur de certificat, vérifie le bloc PEM et l'adresse du serveur. Si le service répond HTTP 401, vérifie le jeton. En cas de HTTP 403 ou de liste vide malgré la présence de tâches terminées, vérifie que l'utilisateur **et** le jeton disposent de `Sys.Audit` sur `/nodes/pve-lab`.

Le pilote consulte jusqu'à 100 tâches réussies par passage et utilise le fichier JSONL courant pour dédupliquer. La collecte d'autres types d'événements et leur rétention seront définies lors de l'extension du pipeline.

## Résultat du premier test automatique

Le 6 décembre 2026, Wazuh a affiché l'alerte `100006` de niveau 7 à 12:52:06.140 UTC. Le fichier d'entrée contient une seule ligne portant `pfa_transport: proxmox_api` pour la VM `101`, avec l'UPID `UPID:pve-lab:00005B41:000AB501:6B142BAF:qmsnapshot:101:root@pam:`. Les passages suivants ont signalé zéro nouvelle tâche.

La tâche est horodatée du 5 décembre à 15:20:15 UTC selon Proxmox. Lors d'un contrôle depuis Windows, Proxmox annonçait encore le 5 décembre à 15:25:29 UTC, alors que `soc` et Windows indiquaient le 6 décembre vers 12:56:56 UTC. Il faut aligner les horloges et créer un nouvel instantané pour mesurer le délai de collecte.

## Mesure après remise à l'heure

Le 6 décembre 2026, l'horloge de `pve-lab` a été mise à l'heure à partir de `soc`. Un contrôle HTTPS ultérieur a montré environ une seconde d'écart entre les deux machines.

| Mesure | Résultat |
|---|---|
| Scénario | Création de `test-snapshot-03` sur la VM `101` |
| UPID | `UPID:pve-lab:00006EDB:000D242E:6B156099:qmsnapshot:101:root@pam:` |
| Fin de la tâche Proxmox | 13:18:17 UTC |
| Alerte `100006` écrite par le Manager | 13:18:28.347 UTC |
| Délai observé sur cet essai | 11,3 s |

Le scénario a utilisé le collecteur automatique avec un passage toutes les 30 secondes. La mesure porte sur l'écriture de l'alerte dans `alerts.json`.

## Synchronisation NTP du laboratoire

Chrony sur `soc` se synchronise avec une source Canonical et autorise `198.51.100.10/32` à le consulter. Proxmox utilise `server 198.51.100.129 iburst` dans `/etc/chrony/chrony.conf`. Le 6 décembre 2026, `chronyc -n sources` sur Proxmox a affiché `^* 198.51.100.129` et `chronyc tracking` a indiqué `C6336481 (198.51.100.129)` comme référence. La configuration dépend de l'adresse privée de `soc`. [NTP sur Ubuntu](https://ubuntu.com/server/docs/how-to/networking/serve-ntp-with-chrony/) · [Synchronisation Proxmox](https://pve.proxmox.com/pve-docs-9-beta/pve-admin-guide.pdf#page=73)
