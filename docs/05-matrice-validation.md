# Validation des neuf règles Wazuh du laboratoire SOC Cloud G3

Le 18 décembre 2026 à 01:22:21 UTC, **les neuf règles ont satisfait les critères du rejeu synthétique** sur le gestionnaire `soc`. Les 10 déclenchements attendus ont produit la règle, le niveau et la technique ATT&CK prévus. Aucun des 28 événements de contrôle ou de préparation n’a déclenché la règle étudiée. Le [rapport brut de validation](resultat-validation.md) détaille les résultats par événement.

Un contrôle peut déclencher une autre règle. Par exemple, pendant le test de suppression d’un instantané (100005), une création a déclenché 100006, comme prévu. Ces résultats portent sur les 38 événements rejoués. Ils ne permettent pas d’estimer le taux de faux positifs en production.

| Règle | Niveau | ATT&CK | Positifs | Contrôles | Cas positif attendu | Témoins et contexte | Preuve antérieure |
|---|---:|---|---:|---:|---|---|---|
| 100001 | 7 | T1110.001 | 1/1 | 5/5 | Cinquième refus Proxmox du même utilisateur et de la même IP en 60 s | Refus isolé et événements précédant le seuil | Rejeu synthétique PB01, INC-0003 de démonstration |
| 100002 | 9 | T1078 | 1/1 | 7/7 | Succès du même utilisateur après 100001 dans les 300 s | Succès isolé, refus de préparation et succès d’un autre utilisateur | Rejeu synthétique. Le succès ne contient pas d’IP source |
| 100003 | 5 | T1136 | 1/1 | 2/2 | POST sur la création de comptes, HTTP 200 | GET 200 et POST 403 | Alerte réelle du 17 décembre à 21:09:28 UTC |
| 100004 | 7 | T1098 | 2/2 | 3/3 | PUT sur les ACL via extjs ou json, HTTP 200 | GET, PUT 403 et autre chemin | Alerte réelle à 21:23:58 UTC. Nouveau marquage testé avec logtest |
| 100005 | 8 | T1490 | 1/1 | 3/3 | Suppression réussie sur la VM 101 | Échec, VM 102 et création | 3/3 suppressions détectées, délai moyen de 14,0 s |
| 100006 | 7 | T1578.001 | 1/1 | 2/2 | Création réussie d’un instantané | Échec et démarrage de VM | 3/3 créations détectées sur la VM 101, délai moyen de 28,7 s |
| 100007 | 6 | T1619 | 1/1 | 2/2 | ListObjectsV2 sur pfa-lab, HTTP 403 | HTTP 200 et refus sans indicateur de listage | Alerte réelle du 6 décembre à 14:16:41 UTC |
| 100008 | 8 | T1530 | 1/1 | 2/2 | GET du document leurre, HTTP 200 | Document témoin et lecture refusée | 3/3 lectures détectées, 0/3 faux positifs sur témoins, délai moyen de 1,1 s |
| 100009 | 7 | T1530 | 1/1 | 2/2 | Résumé threshold_reached du bucket pfa-lab | Autre bucket et statut synthétique sous le seuil | Alerte réelle sur 900 octets agrégés en 60 s |

## Rejeu sur le gestionnaire

Transférer le dossier tests avec ses fixtures sur soc. Dans ce dossier, lancer les commandes suivantes.

~~~bash
sudo -v
sudo /var/ossec/bin/wazuh-analysisd -t
set -o pipefail
python3 valider_regles.py | tee "validation-$(date -u +%Y%m%d-%H%M%S).md"
~~~

Chaque règle dispose de sa propre session de test. Les 38 événements comprennent 10 déclenchements attendus et 28 événements de contrôle ou de préparation. Le fichier produit indique les résultats par règle et dans l’ordre des événements. Conserver les écarts et distinguer les tests incomplets des échecs de détection.

## Limites

- Le rejeu teste les séquences et les métadonnées. Il ne mesure ni le transport des journaux, ni la durée d’expiration des fenêtres de corrélation, ni la création de tickets.
- La règle 100006 ne filtre pas elle-même la VM. Le collecteur est configuré pour la VM 101. Le journal ACL de 100004 ne donne pas le sens de la modification.
- Pour 100009, le collecteur Python sur DATA applique le seuil de 512 octets par source et par minute UTC. En fonctionnement normal, il ne produit aucun résumé sous le seuil. Le témoin synthétique sous le seuil teste uniquement le filtre de statut.
- Les délais sont ceux des campagnes du 18 décembre 2026. Les dénominateurs des essais réels et synthétiques restent distincts.
