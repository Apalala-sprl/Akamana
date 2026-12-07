# 001 — Dates d'émission et d'expiration des certificats TLS dans l'interface

- **Demande** : 2026-12-07, Emmanuel (relayée par une session Claude Code sur ws0001)
- **Statut** : implémentée sur `master` (Test, s10). Non vérifiée par Emmanuel. Valid et Prod non promues.

## Demande

Après le remplacement des certificats auto-signés de ws0001 par des certificats
Akamana, Emmanuel doit révoquer l'ancien `ai.apalala.be` (id
`943d5b5a-0337-4c3f-b15e-367cda261a7a`, émis le 21 septembre 2026). L'interface
affiche maintenant deux certificats `ai.apalala.be` et rien ne les distingue.

> L'interface web n'affiche pas les dates d'émission ni d'expiration des
> certificats TLS. Quand plusieurs certificats ont le même CN, on ne peut pas
> savoir lequel est lequel. Ajoute ces dates à l'interface.

## Constat

- Les dates sont stockées : `tls_keys.valid_from` (notBefore) et
  `tls_keys.valid_to` (notAfter), `DATETIME NOT NULL` depuis `001_init.sql`.
  Aucune extraction depuis le PEM n'est nécessaire.
- `GET /certificates/tls` (la liste) renvoyait déjà `valid_from`, `valid_to`
  et `serial_hex`. L'interface ne s'en servait que pour la pastille « Nd ».
- `GET /certificates/tree` renvoyait les dates, mais pas `serial_hex`.
- `GET /certificates/tls/{id}` ne renvoyait ni dates ni rien d'autre que
  `id`, `common_name`, `cert_pem`, `private_key_pem`, `serial_hex`,
  `allow_private_key_export`. Le tableau de détail prévoyait pourtant les
  lignes `valid_from` / `valid_to`, restées absentes.
- La spec OpenAPI ne décrivait aucune de ces trois routes.

## Exigences

1. Chaque nœud de l'arbre TLS de l'interface (racine, intermédiaires, feuilles)
   montre sous son nom la date d'émission, la date d'expiration et le début du
   numéro de série (le numéro complet en infobulle).
2. Le tableau de détail d'un certificat TLS montre `valid_from` et `valid_to`.
3. `GET /certificates/tls/{id}` renvoie `valid_from` et `valid_to`.
4. `GET /certificates/tree` renvoie `serial_hex` pour chaque nœud.
5. Les dates s'affichent au format `AAAA-MM-JJ`, en UTC, lues telles quelles
   dans la chaîne ISO de l'API (pas de conversion en heure locale, qui pourrait
   décaler le jour).
6. Les nouveaux libellés (`Issued`, `Serial` ; `Expires` existait déjà) sont
   traduits dans `web/i18n-fr.js`, sans annotation du markup.
7. OpenAPI (`backend/openapi.json`, `docs/openapi.yaml`) et
   `docs/api_reference.md` décrivent les trois routes et leurs champs de date.

## Hors champ

- Révocation de l'ancien certificat : faite par Emmanuel dans l'interface (le
  jeton d'API n'a pas le rôle `tls_admin`).
- Correction de l'analyse des dates sans fuseau ailleurs dans `app.js`
  (`new Date("…T…")` lit une heure locale).

## Critère de fin

Sur https://akamana.test.apalala.be, la liste et l'arbre montrent les dates
d'émission et d'expiration de chaque certificat, et `cargo test` passe en entier.
