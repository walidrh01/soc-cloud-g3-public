# Premier jalon · du snapshot à l'alerte

Le jalon est validé lorsqu'un snapshot réussi sur une VM témoin produit une alerte Wazuh qui montre l'identifiant de la VM, l'acteur et l'heure. Le test synthétique et la validation sur un événement réel sont à consigner séparément.

## 1. Installer Proxmox dans la VM préparée

La VM `pve-lab` se trouve dans `%LOCALAPPDATA%\PFA-G3\pve-lab`. Elle dispose de 2 vCPU, 4 Gio de RAM, d'un disque virtuel dynamique de 110 Go et d'une carte **Host-only** sur VMnet1. L'ISO Proxmox VE 9.3-1 a été vérifiée par SHA-256, montée et démarrée jusqu'au menu d'installation. Le test avec VT-x/EPT imbriqué a échoué sur ce poste. Le pilote utilise donc une VM témoin arrêtée dans Proxmox et exécute le serveur Wazuh dans une autre VM VMware. [Diagnostic Broadcom](https://knowledge.broadcom.com/external/article/389469/virtualized-intelvtxept-is-not-supporte.html)

1. Ouvre `pve-lab.vmx` dans VMware Workstation. Le lecteur CD/DVD doit utiliser l'image officielle Proxmox VE x86-64. [Téléchargement et empreinte officielle](https://download.proxmox.com/iso/)
2. Sur la console VMware, choisis **Install Proxmox VE (Graphical)**. Sélectionne le **disque virtuel de 110 Go** et le système de fichiers ext4 par défaut, puis renseigne **Morocco** et **Africa/Casablanca** si l'installateur demande le pays et le fuseau horaire.
3. Saisis le mot de passe administrateur directement dans l'installateur. Pour le réseau, utilise `pve-lab.test` et, si elle est libre, l'adresse `198.51.100.10/24`. Cette adresse est en dehors de la plage DHCP de VMnet1 observée sur ce poste. Si l'installateur exige une passerelle, `198.51.100.1` est l'adresse de l'adaptateur Windows sur ce réseau privé. L'accès Internet, si nécessaire pour les paquets, sera ajouté par une carte NAT séparée.
4. Après l'installation, déconnecte l'ISO et redémarre la VM sur le disque virtuel. Depuis Windows, ouvre `https://198.51.100.10:8006` ou l'adresse affichée par la console Proxmox si tu as choisi une autre IP.

## 2. Déployer les deux VM du pilote

| VM | Taille de départ | Utilisation |
|---|---|---|
| `soc` | 4 vCPU, 8 Gio, 60 Go | VM VMware sur VMnet1, avec une deuxième carte NAT pour installer Ubuntu Server 24.04 et Wazuh |
| `temoin` | 1 vCPU, 1 Gio, 8 Go | VM Proxmox jetable, laissée à l'arrêt, avec un disque sur le stockage `local-lvm` compatible avec les snapshots |

**Preuve Proxmox du 5 décembre 2026.** La tâche **VM 101 - Instantané** affiche `TASK OK` et confirme la création du volume `snap_vm-101-disk-0_test-snapshot-01` depuis le disque `local-lvm:vm-101-disk-0`. La validation de l'alerte Wazuh reste à effectuer.

L'image Ubuntu Server 24.04 amd64 est déjà présente dans les téléchargements du poste. Installe Wazuh sur `soc` en suivant le [guide officiel](https://documentation.wazuh.com/current/quickstart.html), puis vérifie l'accès à son tableau de bord. Configure la collecte du fichier JSON à l'étape suivante sur le serveur `soc`. Le labo aura besoin d'un accès sortant pour les paquets d'installation.

**Preuve Wazuh du 5 décembre 2026.** Le premier essai de Wazuh 4.14.11 a échoué au dépaquetage de `wazuh-dashboard` avec `No space left on device`. Le lancement suivant a affiché `Installation finished` à 14:42:54. Le tableau de bord a répondu en HTTPS sur l'adresse privée de `soc`, `198.51.100.129`. L'ouverture de la vue d'ensemble après authentification a été confirmée. L'arrivée de la première alerte reste à vérifier.

## 3. Tester la règle Wazuh

Copie `detections/100006-snapshot.xml` dans `/var/ossec/etc/rules/` sur `soc`. Lance `sudo /var/ossec/bin/wazuh-logtest` sur ce serveur et colle les trois lignes de `tests/fixtures/snapshot.jsonl`, une par une.

| Événement synthétique | Attendu pour la règle 100006 |
|---|---|
| Snapshot réussi | Alerte de niveau 7 |
| Snapshot échoué | Aucun déclenchement |
| Démarrage de VM réussi | Aucun déclenchement |

**Résultat observé.** Avec `wazuh-logtest`, le snapshot réussi a déclenché `100006` au niveau 7, avec `T1578.001`. Le snapshot échoué a correspondu à la règle générique Wazuh `1002` au niveau 2. Le démarrage de VM n'a pas déclenché `100006`.

Cette version pilote porte sur la VM témoin. Le filtrage par VM est effectué à la lecture des tâches Proxmox. La prise en compte d'une fenêtre de maintenance fait partie de la règle finale. [Documentation Wazuh sur les règles personnalisées](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)

## 4. Rejouer un événement réel dans le pipeline du pilote

1. Sur `soc`, prépare le fichier avec `sudo touch /var/log/pfa-proxmox.jsonl`. Ajoute le bloc suivant dans une section `<ossec_config>` de `/var/ossec/etc/ossec.conf`. Vérifie avec `sudo /var/ossec/bin/wazuh-logcollector -t`, puis lance `sudo systemctl restart wazuh-manager` si le test réussit. [Configuration de la collecte Wazuh](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)

   ```xml
   <localfile>
     <location>/var/log/pfa-proxmox.jsonl</location>
     <log_format>json</log_format>
   </localfile>
   ```
2. Sur le shell du nœud Proxmox, exporte la tâche réussie de la VM témoin. Adapte le nom du nœud et l'ID de la VM si nécessaire. La commande utilise Python 3 pour produire une seule ligne JSON.

   ```bash
   pvesh get /nodes/pve-lab/tasks --vmid 101 --typefilter qmsnapshot --source all --limit 20 --output-format json |
     python3 -c '
   import json
   import sys
   from datetime import datetime, timezone

   tasks = [t for t in json.load(sys.stdin) if t.get("status") == "OK" and t.get("endtime")]
   if not tasks:
       sys.exit("Aucun snapshot réussi trouvé pour cette VM.")
   task = max(tasks, key=lambda t: int(t["endtime"]))
   actor = task["user"]
   if task.get("tokenid"):
       actor += "!" + task["tokenid"]
   print(json.dumps({
       "pfa_source": "proxmox_task",
       "pfa_action": task["type"],
       "pfa_result": task["status"],
       "pfa_vm_id": str(task["id"]),
       "pfa_actor": actor,
       "pfa_ended_at": datetime.fromtimestamp(int(task["endtime"]), timezone.utc).isoformat(),
       "pfa_task_id": task["upid"],
       "pfa_origin": "lab",
   }))
   '
   ```

3. Sur `soc`, ajoute la ligne JSON obtenue à `/var/log/pfa-proxmox.jsonl`, par exemple via `sudo tee -a /var/log/pfa-proxmox.jsonl` puis en collant la ligne suivie de Ctrl+D. Le tableau de bord doit afficher une alerte filtrable sur `rule.id:100006`. Compare l'identifiant de tâche, la VM et l'acteur à l'historique Proxmox.
4. Conserve la trace originale, une capture du dashboard et les heures de fin de tâche, d'injection et d'alerte. Ce parcours utilise un transfert manuel. Il permet de vérifier l'ingestion et la règle. Le délai de collecte automatique sera mesuré une fois le collecteur déployé.

**Alerte réelle confirmée de bout en bout.** Le 5 décembre 2026 à 15:15:39 UTC, `alerts.json` contient l'alerte `100006` de niveau 7 pour la VM `101`, l'acteur `root@pam` et l'origine `lab`. La tâche `UPID:pve-lab:000010D4:00018969:6B141435:qmsnapshot:101:root@pam:` s'est terminée à 13:40:05 UTC. L'intervalle entre ces horodatages inclut le transfert manuel. Le 6 décembre, la vue **Threat Hunting → Events** a affiché cette même alerte.

Références techniques pour l'export : [API des tâches Proxmox](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Tasks.pm) et [tâche qmsnapshot](https://github.com/proxmox/qemu-server/blob/master/src/PVE/API2/Qemu.pm).
