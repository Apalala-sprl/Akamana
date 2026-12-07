# 003 — Audit de sécurité de décembre : failles trouvées et corrigées

- **Demande** : 2026-12-07, Emmanuel
- **Statut** : implémentée sur `master` (Test, s10). Non vérifiée par Emmanuel. Valid et Prod non promues.

## Demande

> analyse l'architecture, le code, les fonctions d'akamana, trouve les failles
> et fixe les

## Méthode

Lecture complète du backend (`auth.rs`, `main.rs`, `config.rs`,
`routes/api.rs`, `deploy.rs`, `backup*.rs`, `crypto.rs`, `mfa.rs`,
`security_monitor.rs`, `notifier.rs`), du front (`web/app.js`) et de la chaîne
de déploiement, par quatre relectures indépendantes plus une relecture de
l'authentification. Chaque faille retenue a été confirmée dans le code avant
correction. Les failles laissées ouvertes ne figurent pas dans ce dépôt, qui
a un miroir public : leur liste a été remise à Emmanuel.

## Failles corrigées

### Clés privées et autorités

1. **Clé privée lisible par un lecteur.** `GET /keys/tls/{id}`,
   `/keys/ssh/{id}` et `/ssh-certificates/{id}` renvoyaient la clé privée à
   quiconque pouvait lire la fiche (auditeur, jeton `tls:read`). Elle n'est
   plus renvoyée qu'à un humain qui a le rôle de gestion, et chaque sortie est
   tracée (`*.export_private_key`).
2. **Une AC intermédiaire par jeton d'API.** `POST /keys/tls` acceptait
   `cert_level` quelconque : un jeton `tls:issue` fabriquait une AC. Valeurs
   limitées à `leaf` / `intermediate`, l'intermédiaire réservé à un humain ;
   une racine révoquée n'émet plus ; une AC SSH inactive ne signe plus.
3. **Exfiltration par cible de déploiement.** Un `tls_admin` pouvait lier
   n'importe quel certificat (y compris une AC) et n'importe quel identifiant
   SSH à une machine qu'il contrôle, puis « déployer ». Le certificat doit
   être une feuille non révoquée, l'identifiant doit être rattaché à la
   machine, rattacher un identifiant et changer l'adresse d'une machine qui en
   porte sont réservés au `full_admin`. `deploy::resolve_target` refuse une AC.
4. **Destinations distantes (CRL, HTML) modifiables par `tls_admin`** : envoi
   de fichiers et test de connexion vers un hôte choisi. Réservé au
   `full_admin` humain, tests tracés.

### Sessions et comptes

5. **Session qui survit au compte.** Un JWT restait valable après suppression
   du compte, rétrogradation ou changement de mot de passe. Le rôle est relu
   en base à chaque requête, un compte supprimé donne 401, et
   `users.sessions_valid_after` (migration 030) coupe les sessions émises
   avant un changement ou une réinitialisation de mot de passe.
6. **Jetons d'API d'un compte supprimé ou rétrogradé** : supprimés avec le
   compte, et leurs portées sont plafonnées par le rôle actuel du propriétaire.
7. **Escalade par groupe OIDC.** Tout groupe dont le nom contenait « admin »
   (`tls_admin` compris) donnait `full_admin`. Correspondance exacte, le rôle
   le plus élevé gagne. Le mode OIDC exige émetteur, audience et URL JWKS ; le
   rechargement des JWKS est limité à un par minute.
8. **Rejeu d'un code TOTP** dans sa fenêtre : `users.totp_last_step` refuse un
   pas déjà consommé. Un défi WebAuthn ne sert qu'une fois.
9. **Changement de mot de passe** : limité en débit comme la connexion,
   réservé à un humain, rend une nouvelle session. Rôle inconnu refusé, le
   dernier `full_admin` ne peut pas être rétrogradé.
10. **Réinitialisation de mot de passe en rafale** : un lien par compte toutes
    les deux minutes, dix par adresse par quart d'heure.

### Réseau et journal

11. **`X-Forwarded-For` falsifiable.** L'entrée la plus à gauche était crue :
    n'importe qui choisissait son adresse, contournait le verrouillage par IP
    et signait le journal d'une adresse d'emprunt. On retient l'entrée la plus
    à droite qui n'est pas un proxy déclaré. **Action d'exploitation** :
    `TRUSTED_PROXY_IPS` doit lister tous les proxies (voir
    `docs/environments.md`).
12. **Échecs d'authentification non journalisés** : `auth_guard` écrit
    maintenant les 401 dans `access_logs`. Les événements de sécurité sont
    enregistrés même sans webhook ; l'envoi au SIEM a un délai et ne suit pas
    les redirections.

### Exécution de commandes

13. **Injection dans la commande certbot distante** par le greffon DNS et les
    arguments supplémentaires : liste blanche de caractères, chaque argument
    cité, contrôle dès l'enregistrement.
14. **Restauration d'une sauvegarde = exécution de code.** Un dump contenant
    `\!`, `system` ou `source` faisait lancer un shell par le client mariadb,
    avec tout l'environnement du processus (KEK, secret JWT). Ces dumps sont
    refusés et le client tourne avec un environnement vide.
15. **Sauvegarde distante envoyée en clair** quand le mode passphrase n'avait
    pas de passphrase : refus. Paramètres Argon2 d'un fichier importé bornés
    (un `m` énorme faisait tomber le processus).

### Divers

16. Nom de fichier des téléchargements nettoyé (`Content-Disposition`).
17. Démarrage refusé avec le `JWT_SECRET` de `.env.example` ; avertissement
    s'il fait moins de 32 caractères ; erreur journalisée si la KEK est celle
    de l'exemple.
18. `GET /crl` ne renvoie plus le texte d'une erreur interne.

## Ce qui change pour les utilisateurs

- Changer son mot de passe déconnecte les autres sessions ; l'interface garde
  la session courante grâce au jeton rendu.
- Un `tls_admin` ne rattache plus d'identifiant SSH à une machine et ne règle
  plus les destinations distantes : il demande à un `full_admin`.
- La fiche d'une clé ne montre plus la clé privée à un auditeur ni à un jeton
  d'API ; l'émission (`POST /keys/tls`, `/keys/ssh`) la renvoie toujours une
  fois.
- Un jeton d'API ne crée plus d'AC intermédiaire.

## Avant de promouvoir

`TRUSTED_PROXY_IPS` doit contenir `127.0.0.1` **et** l'adresse du proxy
extérieur vue depuis le conteneur. Sans cela tous les clients partagent une
adresse : journal inutilisable et verrouillage de connexion commun.
