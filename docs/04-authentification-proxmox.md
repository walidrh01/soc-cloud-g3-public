# Détection des refus de connexion Proxmox

Le 6 décembre 2026 à 15:06:28 UTC, un essai de connexion avec un identifiant fictif a produit une réponse 401. Le processus `pvedaemon` a écrit `authentication failure` dans journald avec `rhost=::ffff:198.51.100.1` et `user=pfa-test,@pam`.

L’agent `pve-lab` apparaît `Active` sur `soc` avec l’ID `002`. Le premier test synthétique a reconnu cinq refus avec le décodeur natif `pvedaemon` et la règle `87201`. Il a aussi signalé un doublon d’ID `100001`. La règle du projet s’appuie désormais sur `87201`, l’adresse source et le nom d’utilisateur décodé. Pour les journaux PAM et PVE, le décodeur natif extrait le nom sans le suffixe du royaume. [Règles Proxmox de Wazuh 4.14.11](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0495-proxmox-ve_rules.xml) · [Décodeur natif](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/decoders/0440-proxmox-ve_decoders.xml)

## Installer l'agent hors ligne sur pve-lab

Depuis PowerShell Windows, dans le dossier du projet, transfère les deux paquets et le script. Si le paquet Wazuh est déjà dans `/root`, tu peux omettre son chemin dans la commande. [Paquet lsb-release pour Debian Trixie](https://packages.debian.org/trixie/all/lsb-release/download)

```powershell
scp './local/wazuh/lsb-release_12.1-1_all.deb' './local/wazuh/wazuh-agent_4.14.11-1_amd64.deb' './infra/proxmox/install-wazuh-agent.sh' 'root@198.51.100.10:/root/'
```

Dans `root@pve-lab` :

```bash
dpkg -i ~/lsb-release_12.1-1_all.deb &&
  bash ~/install-wazuh-agent.sh ~/wazuh-agent_4.14.11-1_amd64.deb
```

Le script vérifie le SHA-512 officiel, installe l'agent avec `dpkg`, l'oriente vers `soc` et sélectionne les journaux qui portent l'identifiant `pvedaemon`. Depuis `soc`, vérifie l'état avec `sudo /var/ossec/bin/agent_control -lc`. [Paquets officiels Wazuh](https://documentation.wazuh.com/current/installation-guide/packages-list.html) · [Collecte de journald](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/journald.html)

## Localiser le doublon sur soc

Dans `adminsoc@soc`, liste les fichiers qui définissent l’ID `100001`.

```bash
sudo grep -RInE --include='*.xml' '<rule[[:space:]][^>]*id[[:space:]]*=[[:space:]]*.100001.' /var/ossec/etc/rules /var/ossec/ruleset/rules
```

La règle du projet porte le nom `100001-proxmox-echecs-repetes.xml`. Si la seconde définition correspond à l’exemple SSH de Wazuh dans `local_rules.xml`, vérifie que l’ID `100090` est libre avant de l’attribuer à cet exemple.

```bash
sudo grep -RInE --include='*.xml' '(^|[^0-9])100090([^0-9]|$)' /var/ossec/etc/rules /var/ossec/ruleset/rules
```

Si la recherche ne renvoie aucune ligne et confirme que les dossiers sont lisibles, sauvegarde `local_rules.xml` et ouvre-le.

```bash
sudo install -m 0600 /var/ossec/etc/rules/local_rules.xml "/root/local_rules.xml.pfa-$(date +%Y%m%d-%H%M%S).bak"
sudoedit /var/ossec/etc/rules/local_rules.xml
```

Dans le bloc SSH d’exemple de niveau 5 pour l’IP `1.1.1.1`, remplace uniquement `id="100001"` par `id="100090"`. Si la deuxième définition correspond à une autre règle, identifie ses usages avant de choisir une migration. Relance la première recherche pour confirmer qu’il reste une seule définition de `100001`. [Documentation Wazuh sur les règles personnalisées](https://documentation.wazuh.com/4.14/user-manual/ruleset/rules/custom.html)

## Tester la règle corrigée sur soc

Depuis PowerShell Windows, dans le dossier du projet, transfère la règle corrigée et le journal de test.

```powershell
scp './detections/100001-proxmox-echecs-repetes.xml' './tests/fixtures/proxmox-auth-synthetique.log' 'adminsoc@198.51.100.129:/home/adminsoc/'
```

Dans `adminsoc@soc`, installe la règle et contrôle la configuration.

```bash
sudo install -o root -g wazuh -m 0640 ~/100001-proxmox-echecs-repetes.xml /var/ossec/etc/rules/ &&
sudo /var/ossec/bin/wazuh-analysisd -t
```

Exécute les deux tests dans des sessions distinctes.

```bash
sudo -v
head -n 1 ~/proxmox-auth-synthetique.log | sudo /var/ossec/bin/wazuh-logtest
tail -n +2 ~/proxmox-auth-synthetique.log | sudo /var/ossec/bin/wazuh-logtest
```

Le refus isolé doit correspondre à la règle native `87201`. La série de cinq refus synthétiques visant `serie-test` depuis `::ffff:192.0.2.20` dans la même fenêtre de 60 secondes doit faire correspondre `100001` au niveau 7. Conserve les deux sorties pour le rapport. Une fois les tests validés, applique la configuration au Manager avec `sudo systemctl restart wazuh-manager`. [Tests Wazuh 4.14](https://documentation.wazuh.com/4.14/user-manual/ruleset/testing.html) · [Syntaxe de corrélation](https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/rules.html)
