# Stockage objet Garage

La VM `data` est une VM Ubuntu Server 24.04 sur VMware Workstation avec 2 vCPU, 3 Gio de RAM et un disque de 35 Gio. Son adresse privée observée est `198.51.100.130`. Son autre carte réseau donne accès aux téléchargements via NAT.

## Installer et démarrer le service

Depuis PowerShell Windows, dans le dossier du projet :

```powershell
scp './infra/garage/install-garage.sh' 'admindata@198.51.100.130:/home/admindata/'
```

Dans la session SSH `admindata@data` :

```bash
sudo bash ~/install-garage.sh
sudo /usr/local/bin/garage status
```

Le script télécharge Garage v2.6.0 amd64, compare son SHA-256 à l'empreinte relevée sur le binaire officiel, puis crée le service et sa configuration. Les données sont persistantes dans `/var/lib/garage`. Le secret RPC est généré sur la VM au premier lancement et sa configuration est protégée avec les droits `0640`. L'API S3 et le RPC écoutent uniquement sur la boucle locale. L'API S3 sera ensuite accessible sur VMnet1 via un proxy qui journalise les requêtes. [Versions Garage](https://garagehq.deuxfleurs.fr/_releases.html) · [Configuration Garage](https://garagehq.deuxfleurs.fr/documentation/reference-manual/configuration/) · [Garage et systemd](https://garagehq.deuxfleurs.fr/documentation/cookbook/systemd/)

Le premier état attendu est un nœud joignable dont la colonne de capacité contient `NO ROLE ASSIGNED`. Pour diagnostiquer un arrêt au démarrage :

```bash
sudo journalctl -u garage.service -n 20 --no-pager
```

Le démarrage sur `data` a été confirmé le 6 décembre 2026. La sortie indique Garage `v2.6.0`, le nœud `f27dcb4231c4460a` et l'adresse RPC locale `127.0.0.1:3901`.

## Initialiser le stockage

Dans la session SSH `admindata@data`, attribue un rôle de stockage au nœud, applique le premier plan et crée le bucket de démonstration. Pour une réinstallation, relève l'identifiant du nouveau nœud avec `garage status`.

```bash
sudo garage layout assign -z lab -c 5G f27dcb4231c4460a
sudo garage layout apply --version 1
sudo garage bucket create pfa-lab
sudo garage bucket list
```

Le résultat attendu est une ligne `pfa-lab`. La capacité de 5 Go est la valeur déclarée pour le plan Garage. Les trois règles S3 utiliseront des objets de démonstration. [Initialisation d'un nœud et création de bucket](https://garagehq.deuxfleurs.fr/documentation/quick-start/)

**Résultat observé le 6 décembre 2026.** Le plan version 1 a été appliqué à la zone `lab`, avec 256 partitions, un facteur de réplication de 1 et 4,7 Gio utilisables. Le bucket `pfa-lab` a été créé à 13:59:47 UTC. Il contenait zéro objet et aucune clé autorisée au moment de la vérification.

Pour le rapport, la sortie de `sudo garage layout show` prouve l'affectation du nœud et celle de `sudo garage bucket list` prouve la création du bucket. Une capture des événements Wazuh prouvera la détection S3 après l'installation du proxy et de la collecte.

## Mettre en service le proxy HTTPS

Depuis PowerShell Windows, dans le dossier du projet :

```powershell
scp './infra/garage/install-proxy.sh' './infra/garage/pfa-s3.conf' 'admindata@198.51.100.130:/home/admindata/'
```

Dans la session SSH `admindata@data` :

```bash
sudo bash ~/install-proxy.sh
curl --cacert /etc/nginx/pfa-s3-tls/garage-s3.crt \
  -i 'https://198.51.100.130:8443/pfa-lab?list-type=2'
sudo tail -n 1 /var/log/nginx/pfa-s3.jsonl
```

Le proxy écoute sur l'adresse privée de `data`. Il conserve l'en-tête `Host` et l'URI pour la signature S3. Le premier test, sans clé, doit recevoir une réponse d'authentification refusée de Garage et produire une ligne JSON avec `pfa_path: /pfa-lab` et `pfa_list_objects_v2: 1`. Le journal d'accès contient la méthode, le chemin sans chaîne de requête, le statut, l'adresse du client, le nombre d'octets envoyés et l'ID de la requête. [Proxy Garage](https://garagehq.deuxfleurs.fr/documentation/cookbook/reverse-proxy/) · [Journal Nginx](https://nginx.org/en/docs/http/ngx_http_log_module.html)

**Résultat observé.** Le 6 décembre 2026 à 14:06:38 UTC, Nginx a journalisé un `GET` de `/pfa-lab` de statut `403`, avec `pfa_list_objects_v2: 1`. Le corps de la réponse de Garage indique `AccessDenied`.

## Collecter les accès sur Wazuh

Depuis PowerShell Windows, dans le dossier du projet :

```powershell
scp './infra/garage/install-wazuh-agent.sh' 'admindata@198.51.100.130:/home/admindata/'
scp './detections/100007-garage-listage-refuse.xml' 'adminsoc@198.51.100.129:/home/adminsoc/'
```

Sur `data`, installe l'agent `4.14.11`, qui correspond à la version du Manager. Le script ajoute le journal Nginx et configure l'enrôlement vers `soc`. [Paquets Wazuh](https://documentation.wazuh.com/current/installation-guide/packages-list.html) · [Variables d'enrôlement](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/deployment-variables/deployment-variables-linux.html)

```bash
sudo bash ~/install-wazuh-agent.sh
```

Sur `soc`, vérifie que l'agent `data` est connecté. Installe ensuite la règle, valide la syntaxe, puis redémarre le Manager.

```bash
sudo /var/ossec/bin/agent_control -lc
sudo install -o root -g wazuh -m 0640 ~/100007-garage-listage-refuse.xml /var/ossec/etc/rules/
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

Une fois l'agent connecté, rejoue la requête HTTPS de listage sans clé sur `data`. Dans Wazuh, filtre les événements sur `rule.id:"100007"`. L'alerte attendue indique un **listage refusé**, associé à un indice de découverte d'objets cloud (`T1619`). Elle ne déclenche pas sur un listage réussi ou sur un appel à un autre bucket.

**Résultat observé.** Le 6 décembre 2026, le proxy a journalisé la requête à 14:16:39 UTC. Le Manager a écrit l'alerte `100007` de niveau 6 à 14:16:41.255 UTC pour l'agent `data`. L'événement, de statut `403` et d'identifiant de requête `41501a20942ff0cccd7172bb1f059be9`, a été confirmé dans Threat Hunting. Le délai constaté est d'environ 2,3 s sur cet essai, avec un horodatage source à la seconde.

## Détecter la lecture du fichier leurre

Dans PowerShell Windows, transfère l'utilitaire vers `data` et la règle vers `soc`.

```powershell
scp './infra/garage/test-objet-leurre.py' 'admindata@198.51.100.130:/home/admindata/'
scp './detections/100008-garage-lecture-leurre.xml' 'adminsoc@198.51.100.129:/home/adminsoc/'
```

Dans `adminsoc@soc`, installe la règle et redémarre le Manager après validation.

```bash
sudo install -o root -g wazuh -m 0640 ~/100008-garage-lecture-leurre.xml /var/ossec/etc/rules/ &&
  sudo /var/ossec/bin/wazuh-analysisd -t &&
  sudo systemctl restart wazuh-manager
```

Dans `admindata@data`, installe Boto3 avec APT, prépare les objets fictifs, puis récupère-les par l'URL HTTPS privée du proxy.

```bash
sudo apt install -y python3-boto3
sudo python3 ~/test-objet-leurre.py prepare
sudo python3 ~/test-objet-leurre.py read
```

L'utilitaire crée une clé d'écriture et une clé de lecture, limitées à `pfa-lab`. Les valeurs restent dans des fichiers protégés sur `data`. La commande `read` doit afficher deux statuts HTTP 200. Dans Wazuh, le filtre `rule.id:"100008"` doit isoler la lecture de `document-leurre.txt`. La lecture de `document-temoin.txt` sert de cas bénin. [Utilisation locale de S3 avec Garage](https://garagehq.deuxfleurs.fr/documentation/quick-start/) · [Configuration du client S3](https://docs.aws.amazon.com/botocore/latest/reference/config.html)

**Résultat observé.** Les deux écritures et les deux lectures ont réussi avec HTTP 200. Wazuh a affiché une seule alerte `100008` de niveau 8, liée à la lecture de `document-leurre.txt`, à 14:25:03.354 UTC le 6 décembre 2026. L'identifiant de requête était `c21d87e8d01b454e107e62a57d129ef9`. Le délai constaté est d'environ 2,4 s, avec un horodatage source à la seconde.

## Détecter un volume de lecture élevé

Sur `data`, un minuteur calcule toutes les 15 secondes le volume d'octets de réponse des lectures réussies d'objets dans `pfa-lab`. Il groupe les requêtes par adresse source et minute UTC fixe. Une minute terminée, il attend au moins 5 secondes avant de l'évaluer et écrit un résumé unique pour toute paire minute/adresse atteignant 512 octets. Ce seuil sert au test avec de petits objets fictifs. Une activité répartie de part et d'autre d'une limite de minute peut rester sous le seuil dans chaque fenêtre.

Depuis PowerShell, dans le dossier du projet :

```powershell
scp './infra/garage/install-volume-s3.sh' './infra/garage/s3-volume.py' './infra/garage/install-wazuh-agent.sh' './infra/garage/test-objet-leurre.py' 'admindata@198.51.100.130:/home/admindata/'
scp './detections/100009-garage-volume-lecture.xml' 'adminsoc@198.51.100.129:/home/adminsoc/'
```

Dans `adminsoc@soc` :

```bash
sudo install -o root -g wazuh -m 0640 ~/100009-garage-volume-lecture.xml /var/ossec/etc/rules/ &&
  sudo /var/ossec/bin/wazuh-analysisd -t &&
  sudo systemctl restart wazuh-manager
```

Dans `admindata@data`, crée le journal de résumés puis branche-le sur l'agent en relançant son script de configuration.

```bash
sudo bash ~/install-volume-s3.sh &&
  sudo bash ~/install-wazuh-agent.sh
```

Le test suppose que les clés de démonstration de la section précédente existent. Commence par `sudo python3 ~/test-objet-leurre.py volume-temoin`. La lecture fait 300 octets. Attends la minute suivante avant d'exécuter `sudo python3 ~/test-objet-leurre.py volume-eleve`. Ce deuxième essai lit le même objet deux fois pour un total de 600 octets. Le filtre Wazuh `rule.id:"100009"` doit afficher une alerte de niveau 7 avec `pfa_volume_bytes: 600`, `pfa_request_count: 2` et l'agent `data`. L'alerte apparaît après la fin de la minute du test. Sur `data`, `sudo tail -n 3 /var/log/pfa-s3-volume.jsonl` permet de vérifier le résumé émis.

**Résultat observé.** Le 6 décembre 2026, les trois premières lectures de 300 octets sont tombées dans la même minute UTC de 14:37. Le résumé indique 900 octets et trois requêtes. Wazuh affiche une alerte `100009` de niveau 7 à 14:38:15.747 UTC. Une lecture témoin de 300 octets a ensuite été exécutée séparément. La capture finale montre une seule ligne pour la règle, celle du dépassement de seuil.
