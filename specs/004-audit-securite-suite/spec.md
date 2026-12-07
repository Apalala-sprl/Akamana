# 004 — Audit de sécurité, suite : les points de code restants

- **Demande** : 2026-12-07, Emmanuel (« Oui, corrige-les », après le rapport de la spec 003)
- **Statut** : implémentée sur `master` (Test, s10). Non vérifiée par Emmanuel. Valid et Prod non promues.

## Demande

Corriger les points de code laissés ouverts par l'audit de décembre
([003](../003-audit-securite-decembre/spec.md)).

## Corrigé

1. **Installation de la racine sans contrôle.** Les commandes proposées pour
   Linux et Docker téléchargeaient la racine avec `curl -k` : qui se plaçait
   sur le chemin servait sa propre racine. La commande porte maintenant
   l'empreinte SHA-256 du fichier, calculée dans la session de l'opérateur, et
   n'installe le fichier que s'il correspond. Sans empreinte calculable, la
   commande n'utilise pas `-k`. L'adresse publique insérée dans la commande
   est réduite à `https://hôte[:port]`.
2. **Sauvegardes sans preuve d'origine.** En mode enveloppe, la clé publique
   d'un destinataire suffisait à fabriquer une sauvegarde acceptée ; un dump
   en clair n'était protégé par rien. Chaque sauvegarde porte une marque
   HMAC-SHA256 sous une clé dérivée de la KEK. Une restauration sans marque
   valide est refusée, sauf confirmation explicite, tracée (`verified`).
   Restaurer est réservé à un humain.
3. **Texte des erreurs internes renvoyé au client.** Le détail (pile OpenSSL,
   sortie de `mariadb-dump`, chemins) part au journal ; le client ne reçoit
   que le libellé. Les échecs d'une opération distante (SSH, SFTP, certbot,
   restauration) gardent leur message : c'est le diagnostic de l'opérateur
   (`AppError::Remote`). Les erreurs de base sont maintenant journalisées.
4. **Import TLS** : la clé privée fournie doit être celle du certificat ;
   `cert_level` limité à `leaf` / `intermediate` ; réservé à un humain.
5. **Points mineurs**
   - mot de passe du `.pfx` en en-tête `X-Export-Password`, plus dans l'URL ;
   - CRL publique gardée 30 secondes (vidée à chaque révocation) au lieu
     d'être signée à chaque requête anonyme ;
   - 100 SAN au plus par certificat, 253 caractères par nom ;
   - rétention SFTP bornée (0 supprimait la sauvegarde tout juste envoyée) ;
   - délais de notification bornés (une valeur démesurée faisait paniquer la
     tâche de fond).

## Ce qui change pour les utilisateurs

- Restaurer une sauvegarde antérieure à cette version, ou venue d'une
  instance qui a une autre KEK, demande une confirmation supplémentaire.
- Un message d'erreur 500 est plus court ; le détail est dans le journal du
  conteneur (`internal_error:` / `database_error:`).
- La commande d'installation de la racine est plus longue et dépend de la
  racine affichée : la recopier depuis la page, pas depuis une ancienne note.

## Laissé ouvert, avec la raison

- **Conteneur en root.** Faire tourner le backend sous un compte dédié casse
  l'écriture vers une destination montée (`path`) appartenant à root et
  demande de reprendre la propriété de `/data` : décision d'exploitation.
- **Pas de données associées (AAD) dans `encrypt_secret`.** Changer le format
  des secrets chiffrés demande une migration de toutes les clés stockées.
- **Dépôt de clé non atomique en mode direct** (`deploy.rs`) : à reprendre
  avec la liste blanche des commandes de rechargement.
- **Rotation de la KEK** : chantier à part.
