# Akamana — journal des demandes du propriétaire

Chaque demande d'Emmanuel (fonctionnalité, bogue, ajustement) est consignée ici
le jour même, avec un renvoi vers son dossier `specs/NNN-nom/`. Le statut dit
la vérité : « non vérifiée » tant qu'Emmanuel n'a pas confirmé, et Valid / Prod
ne sont promus que par lui. Le journal commence le 2026-12-07 ; les demandes
plus anciennes sont dans git et Gitea.

| Date | Demande | Spec | Statut |
|------|---------|------|--------|
| 2026-12-07 | Afficher les dates d'émission et d'expiration (et le numéro de série) des certificats TLS dans la liste et l'arbre : deux certificats `ai.apalala.be` étaient indiscernables au moment de révoquer l'ancien. | [001](../../specs/001-dates-certificats-tls/spec.md) | Poussée sur Test (s10), non vérifiée ; Valid promue le 07/12 à la demande d'Emmanuel ; Prod non promue |
| 2026-12-07 | Un certificat déjà révoqué pouvait l'être de nouveau : 4 entrées de CRL pour l'ancien `ai.apalala.be` en prod. Refuser (409), contrainte d'unicité en base après dédoublonnage, bouton Révoquer désactivé, CRL X.509 sans doublon. | [002](../../specs/002-revocation-unique/spec.md) | Poussée sur Test (s10), non vérifiée ; Valid promue le 07/12 à la demande d'Emmanuel ; Prod non promue |
| 2026-12-07 | Audit de sécurité complet (architecture, code, fonctions) et correction des failles : clés privées lisibles par un lecteur, AC par jeton, exfiltration par cible de déploiement, sessions et jetons survivant au compte, escalade OIDC, rejeu TOTP, X-Forwarded-For falsifiable, injection certbot, restauration exécutant des commandes. | [003](../../specs/003-audit-securite-decembre/spec.md) | Poussée sur Test (s10), non vérifiée ; `TRUSTED_PROXY_IPS` à compléter sur chaque environnement ; Valid promue le 07/12 à la demande d'Emmanuel ; Prod non promue |
| 2026-12-07 | Corriger les points de code laissés ouverts par l'audit : installation de la racine avec `curl -k`, sauvegardes sans preuve d'origine, texte des erreurs internes renvoyé au client, import TLS sans contrôle de la clé, et cinq points mineurs. | [004](../../specs/004-audit-securite-suite/spec.md) | Poussée sur Test (s10), non vérifiée ; Valid promue le 07/12 à la demande d'Emmanuel ; Prod non promue |
| 2026-12-07 | Les cadres de l'export dans la partie déploiement se touchent : ajouter de l'espace entre eux. | [005](../../specs/005-espacement-artefacts-deploiement/spec.md) | Poussée sur Test (s10), non vérifiée ; Valid promue le 07/12 à la demande d'Emmanuel ; Prod non promue |
| 2026-12-07 | Serveur ACME (RFC 8555) : certbot, acme.sh, Caddy ou Traefik obtiennent et renouvellent seuls leur certificat, avec une clé par machine bornée à une liste de noms. Avec : espace pastille / statut et compteurs en borne dans Monitoring. | [006](../../specs/006-serveur-acme/spec.md) | Poussée sur Test (s10) ; Valid promue le 07/12 à la demande d'Emmanuel ; Prod non promue |
| 2026-12-07 | ACME : boutons pour copier les commandes, `sudo` devant certbot (puis `sudo -i` devant acme.sh), et installation directe sur la machine par SSH quand un identifiant y est rattaché. | [007](../../specs/007-acme-copie-et-installation/spec.md) | Poussée sur Test (s10), non vérifiée ; Valid promue le 07/12 à la demande d'Emmanuel ; Prod non promue |
