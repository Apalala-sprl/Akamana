# 007 — ACME : copier les commandes, installer sur la machine

- **Demande** : 2026-12-07, Emmanuel
- **Statut** : implémentée sur `master` (Test, s10). Non vérifiée sur Test. Valid et Prod non promues.

## Demande

> il faut ajouter des boutons pour copier les configs ou pour pousser
> automatiquement si les accès sont disponible dans akamana.

Contexte : premier essai réel sur s10 avec certbot, réussi (certificat
`pki.example.com`, expire le 2027-03-07), mais seulement après avoir relancé la
commande avec `sudo`.

## Exigences

1. Chaque bloc de commandes de la clé créée (certbot, acme.sh, autres clients) a un
   bouton « Copy ».
2. La commande certbot proposée commence par `sudo`. Le bloc acme.sh commence par `sudo -i`
   (demande du 07/12) : acme.sh refuse `sudo acme.sh`, il faut un shell root.
3. À la création d'une clé, une case « Install on the machine now » fait lancer
   certbot sur la machine par Akamana, en SSH, avec l'identifiant rattaché à la
   machine (`sudo -n`, sauf connexion en root).
4. Le compte rendu (réussite ou échec, sortie de certbot) s'affiche ; la clé HMAC
   n'y figure pas.
5. Un échec d'installation (pas d'identifiant SSH, certbot absent, sudo refusé, délai
   de 180 s dépassé) ne défait pas la clé : les commandes restent affichées.
6. Chaque valeur de la commande distante est citée pour le shell.
7. L'installation est tracée dans l'audit (`acme.client_installed`).

## Limites connues

- Seul certbot est installé automatiquement, en mode `--standalone` (port 80 libre).
- Pendant l'exécution, la clé HMAC est visible dans la liste des processus de la
  machine cible (argument de certbot).
- Le serveur cible doit déjà faire confiance à l'AC du certificat HTTPS d'Akamana.
- L'installation n'est possible qu'à la création de la clé (elle n'est pas gardée en clair).

## Vérification

Voir `tasks.md`.
