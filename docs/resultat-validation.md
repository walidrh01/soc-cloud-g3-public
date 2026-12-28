# Validation synthétique des règles Wazuh

2026-12-18T01:22:21+00:00

| Règle | Niveau | MITRE | Positifs OK | Témoins OK | Verdict |
|---|---:|---|---:|---:|---|
| 100001 | 7 | T1110.001 | 1/1 | 5/5 | OK |
| 100002 | 9 | T1078 | 1/1 | 7/7 | OK |
| 100003 | 5 | T1136 | 1/1 | 2/2 | OK |
| 100004 | 7 | T1098 | 2/2 | 3/3 | OK |
| 100005 | 8 | T1490 | 1/1 | 3/3 | OK |
| 100006 | 7 | T1578.001 | 1/1 | 2/2 | OK |
| 100007 | 6 | T1619 | 1/1 | 2/2 | OK |
| 100008 | 8 | T1530 | 1/1 | 2/2 | OK |
| 100009 | 7 | T1530 | 1/1 | 2/2 | OK |

**9/9 règles conformes sur les séquences testées.**

- 100001 — règles observées dans l’ordre des événements : 87201, 87201, 87201, 87201, 87201, 100001
- 100002 — règles observées dans l’ordre des événements : 87203, 87201, 87201, 87201, 87201, 100001, 87203, 100002
- 100003 — règles observées dans l’ordre des événements : 31108, 100003, 31101
- 100004 — règles observées dans l’ordre des événements : 31108, 100004, 31101, 100004, 31108
- 100005 — règles observées dans l’ordre des événements : 100005, 1002, aucune, 100006
- 100006 — règles observées dans l’ordre des événements : 100006, 1002, aucune
- 100007 — règles observées dans l’ordre des événements : 100007, aucune, aucune
- 100008 — règles observées dans l’ordre des événements : 100008, aucune, aucune
- 100009 — règles observées dans l’ordre des événements : 100009, aucune, aucune

Un témoin peut déclencher une autre règle. Le test 100009 utilise un résumé déjà calculé.
