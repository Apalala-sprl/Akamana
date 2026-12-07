/* Dictionnaire français. Chargé après i18n.js, avant app.js.
 *
 * La clé est le texte anglais exact tel qu'il apparaît dans le markup. Une
 * chaîne absente d'ici reste en anglais : la couverture grandit par simple
 * ajout, sans toucher au moteur ni au markup.
 *
 * Ne sont volontairement PAS traduits : les noms propres (Nginx, HAProxy),
 * les identifiants de fichiers et de directives (authorized_keys, sshd_config),
 * les en-têtes PEM, et les exemples de valeurs (pki.example.com, alice-login) —
 * ce sont des littéraux que l'utilisateur doit recopier tels quels.
 */
window.i18n.ajouter({
  /* ── Barre supérieure et navigation ─────────────────────────── */
  "by Apalala": "par Apalala",
  "Certificates": "Certificats",
  "Monitoring": "Supervision",
  "Trust": "Confiance",
  "▸ More details": "▸ Plus de détails",
  "▾ Hide details": "▾ Masquer les détails",
  "No matching application: built-in defaults are used.": "Aucune application correspondante : valeurs intégrées.",
  "Your session has expired. Please sign in again.": "Votre session a expiré. Veuillez vous reconnecter.",
  "self-signed": "auto-signé",
  "trusted": "reconnu",
  "managed": "géré",
  "No trust verdict yet (run a scan).": "Pas encore de verdict de confiance (lancez un scan).",
  "Self-signed": "Auto-signé",
  "Trusted": "Reconnu",
  "Managed by Akamana": "Géré par Akamana",
  "Deploy": "Déploiement",
  "More ▾": "Plus ▾",
  "Settings": "Paramètres",
  "Hosts": "Machines",
  "Applications": "Applications",
  "Credentials": "Identifiants",
  "Users and roles": "Utilisateurs et rôles",
  "API tokens": "Jetons d'API",
  "Developer API": "API développeur",
  "Logs": "Journaux",
  "My profile": "Mon profil",
  "Standard": "Standard",
  "Standard mode": "Mode standard",
  "Expert mode": "Mode expert",
  "Sign in": "Se connecter",
  "Sign out": "Se déconnecter",
  "Search": "Rechercher",
  "Certificates, hosts, keys…": "Certificats, machines, clés…",
  "Switch theme": "Changer de thème",
  "More actions": "Autres actions",

  /* ── Actions courantes ──────────────────────────────────────── */
  "Save": "Enregistrer",
  "Cancel": "Annuler",
  "Create": "Créer",
  "Import": "Importer",
  "Refresh": "Actualiser",
  "Copy": "Copier",
  "Close": "Fermer",
  "Apply": "Appliquer",
  "Clear": "Effacer",
  "Reload": "Recharger",
  "Delete host": "Supprimer la machine",
  "Delete org": "Supprimer l'organisation",
  "Delete certificate": "Supprimer le certificat",
  "Cancel edit": "Annuler la modification",
  "Copy command": "Copier la commande",
  "Copy codes": "Copier les codes",
  "Copy PEM": "Copier le PEM",
  "Copy failed": "Échec de la copie",
  "No data.": "Aucune donnée.",
  "Export format": "Format d'export",
  "Primary": "Principal",
  "Default": "Par défaut",
  "Yes": "Oui",
  "No": "Non",
  "Off": "Désactivé",
  "None": "Aucun",
  "Other": "Autre",
  "Unknown": "Inconnu",
  "Name": "Nom",
  "Type": "Type",
  "Status": "État",
  "Size": "Taille",
  "Created": "Créé le",
  "Added": "Ajouté le",
  "Owner": "Propriétaire",
  "Description": "Description",
  "Notes": "Remarques",
  "Comment": "Commentaire",
  "Source": "Source",
  "Kind": "Nature",
  "Mode": "Mode",
  "Environment": "Environnement",
  "Host": "Machine",
  "Port": "Port",
  "Username": "Nom d'utilisateur",
  "Password": "Mot de passe",
  "Email": "Adresse e-mail",
  "Role": "Rôle",
  "Protocol": "Protocole",
  "Destination": "Destination",
  "Prefix": "Préfixe",
  "Fingerprint": "Empreinte",
  "Secret": "Secret",
  "Domains": "Domaines",
  "Staging": "Pré-production",
  "Last run": "Dernière exécution",
  "Last used": "Dernière utilisation",
  "Last check": "Dernier contrôle",
  "Last deploy": "Dernier déploiement",
  "Expires": "Expire le",
  "Valid to": "Valide jusqu'au",
  "Valid for": "Valable",
  "Valid": "Valide",
  "Deployed on": "Déployé sur",
  "Target": "Cible",
  "Scopes": "Portées",
  "What does this mean?": "Qu'est-ce que cela signifie ?",
  "Field information": "Aide sur le champ",

  /* ── Page Certificats ───────────────────────────────────────── */
  "Deploy root certificate": "Déployer le certificat racine",
  "Root CA": "Autorité racine",
  "Platform": "Plateforme",
  "↓ Download certificate": "↓ Télécharger le certificat",
  "First run": "Première utilisation",
  "Root certificate.": "Certificat racine.",
  "Intermediate certificate.": "Certificat intermédiaire.",
  "Service certificates.": "Certificats de service.",
  "Create my Root CA": "Créer mon autorité racine",
  "Import Root CA": "Importer une autorité racine",
  "+ Organization": "+ Organisation",
  "Add organization and root CA": "Ajouter une organisation et une autorité racine",
  "SSL/TLS": "SSL/TLS",
  "SSH keys": "Clés SSH",
  "SSH certificates": "Certificats SSH",
  "Certificate hierarchy": "Hiérarchie des certificats",
  "Certificate": "Certificat",
  "Renew": "Renouveler",
  "Revoke": "Révoquer",
  "Refresh details": "Actualiser le détail",
  "Auto-renew settings": "Réglages de renouvellement automatique",
  "Allow private key export": "Autoriser l'export de la clé privée",
  "Download public cert": "Télécharger le certificat public",
  "Download private key": "Télécharger la clé privée",
  "Export as…": "Exporter en…",
  "Overview": "Vue d'ensemble",
  "Chain": "Chaîne",
  "Export": "Export",
  "Deployment": "Déploiement",
  "Auto-renew": "Renouvellement auto.",
  "Certificate details": "Détail du certificat",
  "Certificate information": "Informations du certificat",
  "Certificate level": "Niveau du certificat",
  "Certificate purpose (mTLS)": "Usage du certificat (mTLS)",
  "Both — server & client": "Les deux — serveur et client",
  "Server": "Serveur",
  "Client": "Client",
  "Both": "les deux",
  "Create certificate": "Créer un certificat",
  "Leaf certificate": "Certificat feuille",
  "Intermediate CA": "Autorité intermédiaire",
  "Organization / Root CA": "Organisation / autorité racine",
  "Parent intermediate (optional)": "Intermédiaire parent (facultatif)",
  "Certificate common name": "Nom commun du certificat",
  "Subject Alternative Names": "Autres noms du sujet (SAN)",
  "TLS cipher": "Algorithme TLS",
  "TLS key length": "Longueur de clé TLS",
  "SSH cipher": "Algorithme SSH",
  "SSH key length": "Longueur de clé SSH",
  "SSH key comment / username": "Commentaire de clé SSH / utilisateur",
  "Certificate PEM": "PEM du certificat",
  "Private key PEM (optional)": "PEM de la clé privée (facultatif)",
  "Publish private key": "Publier la clé privée",
  "Assign to machine": "Affecter à une machine",
  "Assign to a machine (optional)": "Affecter à une machine (facultatif)",
  "Machine name": "Nom de la machine",
  "Certificates on this host": "Certificats de cette machine",
  "Select a host.": "Sélectionnez une machine.",
});

window.i18n.ajouter({
  /* ── SSH ────────────────────────────────────────────────────── */
  "SSH certificate": "Certificat SSH",
  "User CA — proves who a user is": "Autorité utilisateur — atteste l'identité d'un utilisateur",
  "Issue a certificate": "Émettre un certificat",
  "Certificate type": "Type de certificat",
  "Key source": "Origine de la clé",
  "Generate a new keypair": "Générer une nouvelle paire de clés",
  "Sign a pasted public key": "Signer une clé publique collée",
  "New key comment": "Commentaire de la nouvelle clé",
  "Existing SSH key": "Clé SSH existante",
  "Key ID (identity label)": "Identifiant de clé (étiquette d'identité)",
  "Key ID": "Identifiant de clé",
  "Principals": "Principaux",
  "Validity (days)": "Validité (jours)",
  "Validity (days):": "Validité (jours) :",
  "Validity (years):": "Validité (années) :",
  "Public key (OpenSSH)": "Clé publique (OpenSSH)",
  "Sign certificate": "Signer le certificat",
  "Certificate issued.": "Certificat émis.",
  "Private key (shown once)": "Clé privée (affichée une seule fois)",
  "Issued certificates": "Certificats émis",
  "Public key": "Clé publique",
  "Private key": "Clé privée",
  "Private key (optional)": "Clé privée (facultatif)",
  "Private key (PEM)": "Clé privée (PEM)",
  "SSH private key (PEM)": "Clé privée SSH (PEM)",
  "SSH key passphrase": "Phrase secrète de la clé SSH",
  "Key passphrase": "Phrase secrète de la clé",
  "Analyse key": "Analyser la clé",
  "Analyse certificate": "Analyser le certificat",
  "Attach to a host (optional)": "Rattacher à une machine (facultatif)",
  "Key type:": "Type de clé :",
  "is a middle ground.": "est un compromis.",
  "SSH key": "Clé SSH",
  "SSH password": "Mot de passe SSH",
  "API token": "Jeton d'API",
  "is simpler but less secure. An": "est plus simple mais moins sûr. Un",
  ", not the plain public key.": ", pas la clé publique simple.",
  "This is the file ending in": "C'est le fichier qui se termine par",
  "line to": "à",

  /* ── Paramètres ─────────────────────────────────────────────── */
  "Server URLs": "URL du serveur",
  "TLS defaults": "Valeurs TLS par défaut",
  "SSH defaults": "Valeurs SSH par défaut",
  "Owners & environments": "Propriétaires et environnements",
  "Machine monitor": "Supervision des machines",
  "Backup & restore": "Sauvegarde et restauration",
  "CRL distribution": "Diffusion de la CRL",
  "Deployment page": "Page de déploiement",
  "Public base URL": "URL publique de base",
  "CRL base URL": "URL de base de la CRL",
  "Default TLS cipher": "Algorithme TLS par défaut",
  "Default TLS key length": "Longueur de clé TLS par défaut",
  "Default SSH cipher": "Algorithme SSH par défaut",
  "Default SSH key length": "Longueur de clé SSH par défaut",
  "Owners": "Propriétaires",
  "Environments": "Environnements",
  "Save defaults": "Enregistrer les valeurs par défaut",
  "Enable port monitoring": "Activer la supervision des ports",
  "Scan frequency (hours)": "Fréquence de scan (heures)",
  "Default monitored ports (CSV)": "Ports supervisés par défaut (CSV)",
  "Alert webhook URL": "URL du webhook d'alerte",
  "Alert email recipient(s)": "Destinataire(s) des alertes",
  "Alert cooldown (hours)": "Délai entre deux alertes (heures)",
  "Save machine monitor settings": "Enregistrer les réglages de supervision",

  /* ── Sauvegarde ─────────────────────────────────────────────── */
  "Automatic backups": "Sauvegardes automatiques",
  "Frequency (hours)": "Fréquence (heures)",
  "Keep last N backups (1–10)": "Conserver les N dernières sauvegardes (1–10)",
  "Skip if unchanged": "Ignorer si inchangé",
  "Encryption mode": "Mode de chiffrement",
  "Passphrase": "Phrase secrète",
  "Recipients' public keys": "Clés publiques des destinataires",
  "Backup passphrase": "Phrase secrète de sauvegarde",
  "RSA public key (PEM)": "Clé publique RSA (PEM)",
  "Add recipient": "Ajouter un destinataire",
  "Save backup settings": "Enregistrer les réglages de sauvegarde",
  "Off-box destination": "Destination externe",
  "Mounted path": "Chemin monté",
  "Local only": "Local uniquement",
  "Keep last N on remote": "Conserver les N derniers à distance",
  "Target directory": "Répertoire cible",
  "Remote directory": "Répertoire distant",
  "Authentication": "Authentification",
  "Save destination": "Enregistrer la destination",
  "Test connection": "Tester la connexion",
  "Back up now": "Sauvegarder maintenant",
  "Export database": "Exporter la base",
  "Import database…": "Importer une base…",
  "Backup file": "Fichier de sauvegarde",
  "to push over SSH.": "pour envoyer par SSH.",
  "Use": "Utiliser",
  "and": "et",
  "Upload CRL to": "Téléverser la CRL vers",
  "Save CRL destination": "Enregistrer la destination de la CRL",
  "Publish CRL now": "Publier la CRL maintenant",
  "Publish deployment page to": "Publier la page de déploiement vers",
  "Not published": "Non publiée",
  "Preview page": "Aperçu de la page",
  "Publish page now": "Publier la page maintenant",

  /* ── Utilisateurs, jetons, journaux ─────────────────────────── */
  "Create user": "Créer un utilisateur",
  "Full admin": "Administrateur complet",
  "SSH admin": "Administrateur SSH",
  "TLS admin": "Administrateur TLS",
  "Auditor": "Auditeur",
  "Reset link": "Lien de réinitialisation",
  "Create token": "Créer un jeton",
  "Expires in (days)": "Expire dans (jours)",
  "User filter": "Filtre utilisateur",
  "Action logs": "Journaux d'action",
  "Access logs": "Journaux d'accès",
  "Security logs": "Journaux de sécurité",
});

window.i18n.ajouter({
  /* ── Supervision ────────────────────────────────────────────── */
  "Scan now": "Scanner maintenant",
  "Healthy": "Sain",
  "Expiring": "Bientôt expiré",
  "Expired": "Expiré",
  "Unreachable": "Injoignable",
  "Host / endpoint": "Machine / point d'accès",
  "Add a domain to monitor": "Ajouter un domaine à superviser",
  "Add domain": "Ajouter le domaine",
  "Discover hosts (scan network)": "Découvrir des machines (scan réseau)",
  "Network (blank = server's /24)": "Réseau (vide = /24 du serveur)",
  "Probe port": "Port de sonde",
  "Scan network": "Scanner le réseau",
  "Hostname": "Nom d'hôte",
  "Add selected hosts": "Ajouter les machines sélectionnées",
  "Add / edit monitored host": "Ajouter / modifier une machine supervisée",
  "Add host": "Ajouter une machine",
  "+ Add host": "+ Ajouter une machine",
  "Host details": "Détail de la machine",
  "IP address or hostname": "Adresse IP ou nom d'hôte",
  "IP address": "Adresse IP",
  "OS type": "Système d'exploitation",
  "Save host": "Enregistrer la machine",
  "+ port": "+ port",
  "Manage host": "Gérer la machine",
  "Host name": "Nom de la machine",
  "Alert email (blank = default)": "E-mail d'alerte (vide = par défaut)",
  "SSL test URL": "URL de test SSL",
  "Save host settings": "Enregistrer les réglages de la machine",

  /* ── Déploiement ────────────────────────────────────────────── */
  "Target software": "Logiciel cible",
  "Nginx (Docker container)": "Nginx (conteneur Docker)",
  "Nginx (Podman container)": "Nginx (conteneur Podman)",
  "Kubernetes Ingress": "Ingress Kubernetes",
  "Other / Custom app": "Autre / application personnalisée",
  "Container name": "Nom du conteneur",
  "Certificate file path": "Chemin du fichier de certificat",
  "Private key file path": "Chemin du fichier de clé privée",
  "Full chain path": "Chemin de la chaîne complète",
  "Reload command": "Commande de rechargement",
  "Nginx websocket conf path": "Chemin de conf. websocket Nginx",
  "WebSocket location path": "Chemin de la location WebSocket",
  "WebSocket upstream URL": "URL amont WebSocket",
  "Use sudo in generated commands": "Utiliser sudo dans les commandes générées",
  "Generate deployment plan": "Générer le plan de déploiement",
  "Deployment journal": "Journal de déploiement",
  "Connection credentials": "Identifiants de connexion",
  "Credential": "Identifiant",
  "Port (optional)": "Port (facultatif)",
  "Link credential": "Associer l'identifiant",
  "Application": "Application",
  "Certificate to deploy": "Certificat à déployer",
  "Certificate path": "Chemin du certificat",
  "Cert path": "Chemin du cert.",
  "Key path": "Chemin de la clé",
  "Chain path (optional)": "Chemin de la chaîne (facultatif)",
  "Push credential (optional)": "Identifiant d'envoi (facultatif)",
  "Elevated privileges": "Privilèges élevés",
  "Inherit from the application": "Hériter de l'application",
  "Yes — stage, then sudo install": "Oui — préparer, puis installer avec sudo",
  "Staging directory": "Répertoire de préparation",
  "Auto-deploy on renewal": "Déploiement auto. au renouvellement",
  "Auto-deploy": "Déploiement auto.",
  "Add deployment target": "Ajouter une cible de déploiement",
  "Add application": "Ajouter une application",
  "+ Add application": "+ Ajouter une application",
  "Add credential": "Ajouter un identifiant",
  "+ Add credential": "+ Ajouter un identifiant",
  "Slug": "Identifiant court",
  "Cert format": "Format du certificat",
  "Expected certificate format": "Format de certificat attendu",
  "— unspecified —": "— non précisé —",
  "Default certificate path": "Chemin de certificat par défaut",
  "Default key path": "Chemin de clé par défaut",
  "Default chain path": "Chemin de chaîne par défaut",
  "Default config directory": "Répertoire de configuration par défaut",
  "Default reload command": "Commande de rechargement par défaut",
  "Deploy with sudo by default": "Déployer avec sudo par défaut",
  "Config example": "Exemple de configuration",
  "Secret / password / token": "Secret / mot de passe / jeton",
  "— paste a key manually below —": "— coller une clé manuellement ci-dessous —",

  /* ── Let's Encrypt ──────────────────────────────────────────── */
  "Domains (comma-separated)": "Domaines (séparés par des virgules)",
  "Contact email": "Adresse de contact",
  "Challenge method": "Méthode de validation",
  "Challenge": "Validation",
  "nginx plugin": "greffon nginx",
  "apache plugin": "greffon apache",
  "dns plugin": "greffon dns",
  "Webroot path": "Chemin webroot",
  "DNS plugin": "Greffon DNS",
  "Extra certbot arguments": "Arguments certbot supplémentaires",
  "Renew days before expiry": "Renouveler N jours avant expiration",
  "Use staging (test) environment": "Utiliser l'environnement de test (staging)",
  "Yes (recommended first)": "Oui (recommandé au début)",
  "No (production)": "Non (production)",
  "Add certbot config": "Ajouter une configuration certbot",

  /* ── Profil et authentification ─────────────────────────────── */
  "Change password": "Changer le mot de passe",
  "Current password": "Mot de passe actuel",
  "New password": "Nouveau mot de passe",
  "Repeat new password": "Répéter le nouveau mot de passe",
  "Two-factor authentication": "Authentification à deux facteurs",
  "Checking…": "Vérification…",
  "Code from the app": "Code de l'application",
  "Turn on 2FA": "Activer la 2FA",
  "Set up 2FA": "Configurer la 2FA",
  "Regenerate recovery codes": "Régénérer les codes de secours",
  "Turn off 2FA": "Désactiver la 2FA",
  "Save these recovery codes now.": "Enregistrez ces codes de secours maintenant.",
  "I've saved them — continue": "Je les ai enregistrés — continuer",
  "Passkeys": "Clés d'accès",
  "Name this device": "Nommer cet appareil",
  "Add a passkey": "Ajouter une clé d'accès",
  "Use a passkey": "Utiliser une clé d'accès",
  "Forgot password?": "Mot de passe oublié ?",
  "or": "ou",
  "Password accepted for": "Mot de passe accepté pour",
  "Verification code": "Code de vérification",
  "Verify": "Vérifier",
  "Start over": "Recommencer",
  "Turn on and sign in": "Activer et se connecter",
  "Username or email": "Nom d'utilisateur ou e-mail",
  "Send reset link": "Envoyer le lien de réinitialisation",
  "Back to sign in": "Retour à la connexion",
  "At least 12 characters.": "Au moins 12 caractères.",
  "Show password": "Afficher le mot de passe",
  "Hide password": "Masquer le mot de passe",
  "at least 12 characters": "au moins 12 caractères",

  /* ── Création d'organisation ────────────────────────────────── */
  "Organization name": "Nom de l'organisation",
  "Root CA common name": "Nom commun de l'autorité racine",
  "Root CA validity (years)": "Validité de l'autorité racine (années)",
  "Root CA cipher": "Algorithme de l'autorité racine",
  "Root CA key length": "Longueur de clé de l'autorité racine",
  "Country (2-letter code)": "Pays (code à 2 lettres)",
  "State / Province": "État / province",
  "City / Locality": "Ville / localité",
  "Organizational unit": "Unité organisationnelle",
  "Create intermediate CA now?": "Créer l'autorité intermédiaire maintenant ?",
  "Yes (recommended)": "Oui (recommandé)",
  "Intermediate CA common name": "Nom commun de l'autorité intermédiaire",
  "Intermediate validity (days)": "Validité de l'intermédiaire (jours)",
  "Intermediate cipher": "Algorithme de l'intermédiaire",
  "Intermediate key length": "Longueur de clé de l'intermédiaire",
  "Import an existing Root CA": "Importer une autorité racine existante",
  "Root CA certificate PEM": "PEM du certificat d'autorité racine",
  "private key": "clé privée",
  "issue": "émettre",
  "trust anchor only": "ancre de confiance seule",
  "Leaf vs intermediate:": "Feuille ou intermédiaire :",
  "pick": "choisissez",
  "public": "publique",
  "common name (CN)": "nom commun (CN)",
  "Most certificates are": "La plupart des certificats sont",

  /* ── Valeurs d'exemple lisibles ─────────────────────────────── */
  "Lab Ops": "Exploitation labo",
  "Security": "Sécurité",
  "Production": "Production",
  "Internal lab": "Labo interne",
  "Development": "Développement",
  "Work laptop": "Portable professionnel",
  "blank = never": "vide = jamais",
  "leave blank to keep": "laisser vide pour conserver",
  "optional": "facultatif",
  "port (auto)": "port (auto)",
  "port (e.g. 443)": "port (ex. 443)",
  "from application default": "valeur par défaut de l'application",
  "What/who uses this token": "Qui ou quoi utilise ce jeton",
});

/* Phrases longues. Les clés sont à espaces normalisés : le moteur réduit
 * toute suite d'espaces et de retours à la ligne à une espace simple avant
 * de chercher, sinon l'indentation du markup empêcherait toute correspondance.
 */
window.i18n.ajouter({
  /* ── Page de déploiement du certificat racine ───────────────── */
  "Install this root once on every machine that must trust Akamana-issued certificates. One file per machine, and every service certificate signed beneath it is trusted automatically.":
    "Installez cette racine une fois sur chaque machine qui doit faire confiance aux certificats émis par Akamana. Un fichier par machine, et tout certificat de service signé en dessous devient automatiquement approuvé.",
  "No root certificate is available at the moment. Contact your administrator.":
    "Aucun certificat racine n'est disponible pour le moment. Contactez votre administrateur.",
  "Or run this on the Linux host — it downloads the root certificate and updates the trust store (":
    "Ou lancez ceci sur la machine Linux — cela télécharge le certificat racine et met à jour le magasin de confiance (",
  "Or run this on the Linux host (":
    "Ou lancez ceci sur la machine Linux (",
  "ignores Akamana's self-signed TLS):":
    "ignore le TLS auto-signé d'Akamana) :",
  "One file per machine. Every service certificate signed beneath this root is then trusted automatically.":
    "Un fichier par machine. Tout certificat de service signé sous cette racine est alors approuvé automatiquement.",

  /* ── Première utilisation : la chaîne de confiance ──────────── */
  "Let's set up your first certificate authority":
    "Créons votre première autorité de certification",
  "Akamana issues the certificates that let your servers prove who they are over HTTPS and SSH. Before issuing anything you build a small chain of trust.":
    "Akamana émet les certificats qui permettent à vos serveurs de prouver leur identité en HTTPS et en SSH. Avant toute émission, vous construisez une petite chaîne de confiance.",
  "Your trust anchor. Every device that should trust your certificates gets this one file added to its trust store. Keep its private key very safe.":
    "Votre ancre de confiance. Chaque appareil qui doit approuver vos certificats reçoit ce fichier unique dans son magasin de confiance. Gardez sa clé privée en lieu très sûr.",
  "The root signs an intermediate, and the intermediate signs your day-to-day service certificates — so the root's key can stay locked away.":
    "La racine signe un intermédiaire, et l'intermédiaire signe vos certificats de service courants — ainsi la clé de la racine peut rester à l'abri.",
  "What you put on each website, API or load balancer. Signed by the intermediate, so anything trusting your root trusts them too.":
    "Ce que vous installez sur chaque site web, API ou répartiteur de charge. Signés par l'intermédiaire, donc approuvés par tout ce qui fait confiance à votre racine.",
  "Your chain of trust and every certificate issued under it.":
    "Votre chaîne de confiance et tous les certificats émis en dessous.",
  "The root signs the intermediate; the intermediate signs your service certificates. Issue day-to-day certificates from the intermediate so the root's key can stay locked away.":
    "La racine signe l'intermédiaire ; l'intermédiaire signe vos certificats de service. Émettez les certificats courants depuis l'intermédiaire pour que la clé de la racine reste à l'abri.",
  "Select a certificate to view details and actions.":
    "Sélectionnez un certificat pour voir son détail et les actions possibles.",
  "Allow the private key to be exported later":
    "Autoriser l'export ultérieur de la clé privée",

  /* ── Connexion ──────────────────────────────────────────────── */
  "Sign in to manage keys and certificates":
    "Connectez-vous pour gérer vos clés et vos certificats",
  "Sign in with your device's fingerprint, face, PIN or security key.":
    "Connectez-vous avec l'empreinte, le visage, le code PIN ou la clé de sécurité de votre appareil.",
  "Choose a new password. It must be at least 12 characters.":
    "Choisissez un nouveau mot de passe. Il doit faire au moins 12 caractères.",
  "Who can sign in, and what each of them is allowed to do.":
    "Qui peut se connecter, et ce que chacun a le droit de faire.",

  /* ── SSH ────────────────────────────────────────────────────── */
  "Host CA — proves a server is really that server":
    "Autorité machine — atteste qu'un serveur est bien ce serveur",
  "User CA — proves who a user is":
    "Autorité utilisateur — atteste l'identité d'un utilisateur",

  /* ── Déploiement ────────────────────────────────────────────── */
  "Check whether the app expects file upload, file paths, or pasted PEM text.":
    "Vérifiez si l'application attend un téléversement de fichier, des chemins de fichiers, ou du texte PEM collé.",
  "Copy certificate files to a secure path.":
    "Copiez les fichiers de certificat vers un emplacement sûr.",
  "Restart the site or IIS service.":
    "Redémarrez le site ou le service IIS.",
  "Reload HAProxy.":
    "Rechargez HAProxy.",
  "Start of validity period.":
    "Début de la période de validité.",
  "Private SSH key. Keep this secret.":
    "Clé privée SSH. Gardez-la secrète.",
  "SFTP password stored":
    "Mot de passe SFTP enregistré",
  "SFTP key stored":
    "Clé SFTP enregistrée",
  "No data.":
    "Aucune donnée.",
  "Copy failed":
    "Échec de la copie",
  "(app default)":
    "(valeur par défaut de l'application)",
});

window.i18n.ajouter({
  /* ── Import de clé SSH ──────────────────────────────────────── */
  "Import an SSH key or certificate": "Importer une clé ou un certificat SSH",
  "SSH username": "Nom d'utilisateur SSH",
  "The account this key logs in as. Prefilled from the key comment when it has one.":
    "Le compte auquel cette clé se connecte. Prérempli depuis le commentaire de la clé quand il y en a un.",
  "Allow the private key to be exported later": "Autoriser l'export ultérieur de la clé privée",
  "Paste a key or load a file, then analyse it.": "Collez une clé ou chargez un fichier, puis analysez-la.",
  "Paste a public key, a private key, or both.": "Collez une clé publique, une clé privée, ou les deux.",
  "Analysing...": "Analyse en cours…",
  "Importing...": "Import en cours…",
  "This key looks usable.": "Cette clé semble utilisable.",
  "This key should not be imported as is.": "Cette clé ne devrait pas être importée telle quelle.",
  "Import needs the public key too — paste it above to enable Import.":
    "L'import exige aussi la clé publique — collez-la ci-dessus pour activer Import.",
  "Enter the SSH username this key logs in as (at least 2 characters).":
    "Indiquez le nom d'utilisateur SSH de cette clé (au moins 2 caractères).",
  "Key imported. It now appears under SSH keys.": "Clé importée. Elle apparaît maintenant sous Clés SSH.",
  "Not attached to a host": "Non rattachée à une machine",
  "Paste a certificate or load a file, then analyse it.": "Collez un certificat ou chargez un fichier, puis analysez-le.",
});

window.i18n.ajouter({
  /* ── Page publique de déploiement : les étapes par plateforme ─── */
  "Install into Trusted Root Certification Authorities.":
    "Installer dans les Autorités de certification racines de confiance.",
  "Download the root certificate file (.cer).": "Téléchargez le fichier du certificat racine (.cer).",
  "Download the root certificate file (.pem).": "Téléchargez le fichier du certificat racine (.pem).",
  "Download the root certificate file (.crt).": "Téléchargez le fichier du certificat racine (.crt).",
  "Download the root certificate (.crt / PEM).": "Téléchargez le certificat racine (.crt / PEM).",
  "Open the file and click Install Certificate.": "Ouvrez le fichier et cliquez sur Installer le certificat.",
  "Choose Local Machine, then Trusted Root Certification Authorities.":
    "Choisissez Ordinateur local, puis Autorités de certification racines de confiance.",
  "Confirm and close.": "Confirmez et fermez.",
  "Install into Keychain Access and set certificate trust.":
    "Installer dans Trousseaux d'accès et régler la confiance du certificat.",
  "Open Keychain Access and import the certificate into System keychain.":
    "Ouvrez Trousseaux d'accès et importez le certificat dans le trousseau Système.",
  "Open the certificate and set Trust to Always Trust.":
    "Ouvrez le certificat et réglez Confiance sur Toujours approuver.",
  "Close and authenticate.": "Fermez et authentifiez-vous.",
  "Add the CA to the system trust store with update-ca-certificates.":
    "Ajouter l'autorité au magasin de confiance système avec update-ca-certificates.",
  "Add the CA to the system trust store with update-ca-trust.":
    "Ajouter l'autorité au magasin de confiance système avec update-ca-trust.",
  "Copy it to /usr/local/share/ca-certificates/ (filename must end in .crt).":
    "Copiez-le dans /usr/local/share/ca-certificates/ (le nom doit finir par .crt).",
  "Copy it to /etc/pki/ca-trust/source/anchors/.": "Copiez-le dans /etc/pki/ca-trust/source/anchors/.",
  "Run sudo update-ca-certificates.": "Lancez sudo update-ca-certificates.",
  "Run sudo update-ca-trust extract.": "Lancez sudo update-ca-trust extract.",
  "Restart services using TLS if needed.": "Redémarrez les services utilisant TLS si nécessaire.",
  "Install profile and enable full trust.": "Installer le profil et activer la confiance totale.",
  "Open the downloaded profile and install it.": "Ouvrez le profil téléchargé et installez-le.",
  "Go to Settings > General > About > Certificate Trust Settings.":
    "Allez dans Réglages > Général > Informations > Réglages de confiance des certificats.",
  "Enable full trust for the root certificate.": "Activez la confiance totale pour le certificat racine.",
  "Install CA certificate from security settings.": "Installer le certificat d'autorité depuis les réglages de sécurité.",
  "Open Settings > Security > Encryption and credentials.":
    "Ouvrez Paramètres > Sécurité > Chiffrement et identifiants.",
  "Install a certificate > CA certificate.": "Installer un certificat > Certificat d'autorité.",
  "Select downloaded file and confirm.": "Sélectionnez le fichier téléchargé et confirmez.",
  "Linux (Debian / Ubuntu)": "Linux (Debian / Ubuntu)",
  "Linux (RHEL / Fedora / CentOS)": "Linux (RHEL / Fedora / CentOS)",
  "↓ Download certificate": "↓ Télécharger le certificat",

  /* ── Infobulles des champs ─────────────────────────────────────── */
  "Unique identifier of this record in Akamana.": "Identifiant unique de cet enregistrement dans Akamana.",
  "Main name that this certificate identifies (for example a DNS name).":
    "Nom principal que ce certificat identifie (par exemple un nom DNS).",
  "Certificate role in the chain: root, intermediate, or leaf/service certificate.":
    "Rôle du certificat dans la chaîne : racine, intermédiaire, ou certificat feuille/de service.",
});

window.i18n.ajouter({
  "Import an existing SSH key": "Importer une clé SSH existante",
  "Import an SSH certificate issued elsewhere": "Importer un certificat SSH émis ailleurs",
  "Public key": "Clé publique",
});

window.i18n.ajouter({
  /* ── Affectation aux hôtes ──────────────────────────────────────── */
  "Assign to hosts (optional)": "Affecter à des machines (facultatif)",
  "Hosts": "Machines",
  "Add a host": "Ajouter une machine",
  "Host name": "Nom de la machine",
  "Add host": "Ajouter la machine",
  "No hosts yet — use + to add one": "Aucune machine — utilisez + pour en ajouter une",
  "Hold Ctrl (⌘ on a Mac) to pick several hosts. A certificate served by a load balancer or a round-robin DNS name belongs to every host behind it.":
    "Maintenez Ctrl (⌘ sur Mac) pour en choisir plusieurs. Un certificat servi par un répartiteur de charge ou un nom DNS en round-robin appartient à chacune des machines derrière.",
  "One name or address per line. For a wildcard such as": "Un nom ou une adresse par ligne. Pour un joker comme",
  ", add": ", ajoutez aussi",
  "too: the wildcard does not cover the bare domain.": ": le joker ne couvre pas le domaine nu.",
  "Assign to this host": "Affecter à cette machine",
  "Add this host": "Ajouter cette machine",
  "Assign anyway": "Affecter quand même",
  "assigned": "affectée",
  "No address found for this name.": "Aucune adresse trouvée pour ce nom.",
  "resolves to:": "pointe vers :",
});

window.i18n.ajouter({
  "825 (iOS/macOS maximum)": "825 (maximum iOS/macOS)",
  "1825 — rejected by iOS/macOS": "1825 — refusé par iOS/macOS",
  "Safari on iOS and macOS rejects server certificates valid for more than 825 days, private CAs included. Browsers on other platforms do not enforce this for locally trusted roots.":
    "Safari sur iOS et macOS refuse les certificats serveur valides plus de 825 jours, autorités privées comprises. Les autres navigateurs n'appliquent pas cette limite aux racines installées localement.",
});

window.i18n.ajouter({
  "This certificate will be rejected on iPhone, iPad and Mac.": "Ce certificat sera refusé sur iPhone, iPad et Mac.",
  "Safari refuses server certificates valid for more than 825 days, even from a trusted private CA. Choose 825 days or less if any Apple device will connect to this service — or accept that it will only work elsewhere.":
    "Safari refuse les certificats serveur valides plus de 825 jours, même émis par une autorité privée approuvée. Choisissez 825 jours ou moins si un appareil Apple doit accéder à ce service — ou acceptez qu'il ne fonctionne qu'ailleurs.",
});

window.i18n.ajouter({
  /* ── Arbre des certificats TLS : dates et numéro de série ─────── */
  "Issued": "Émis le",
  "Serial": "Série",
  "This certificate is already revoked.": "Ce certificat est déjà révoqué.",
});
window.i18n.ajouter({
  /* ── Durcissement sécurité (spec 003) : messages du serveur ───── */
  "The current password is not correct.": "Le mot de passe actuel n'est pas correct.",
  "This is the last full_admin account: promote another account first.": "C'est le dernier compte full_admin : promouvez d'abord un autre compte.",
  "This root CA is revoked: it can no longer issue certificates.": "Cette AC racine est révoquée : elle ne peut plus émettre de certificats.",
  "Unknown certificate for this deployment target.": "Certificat inconnu pour cette cible de déploiement.",
  "A CA certificate cannot be deployed to a host: its private key never leaves Akamana.": "Un certificat d'AC ne se déploie pas sur un hôte : sa clé privée ne quitte jamais Akamana.",
  "This certificate is revoked and cannot be deployed.": "Ce certificat est révoqué et ne peut pas être déployé.",
  "This credential is not attached to this machine. Ask a full_admin to attach it first.": "Cet identifiant n'est pas rattaché à cette machine. Demandez à un full_admin de le rattacher d'abord.",
  "This machine has SSH credentials attached: only a full_admin can change its hostname or IP address.": "Des identifiants SSH sont rattachés à cette machine : seul un full_admin peut changer son nom d'hôte ou son adresse IP.",
  "This backup contains mariadb client commands (\!, system, source) and was refused.": "Cette sauvegarde contient des commandes du client mariadb (\!, system, source) et a été refusée.",
  "Unknown root CA.": "AC racine inconnue.",
});
window.i18n.ajouter({
  /* ── Spec 004 : sauvegardes authentifiées, import TLS, racine ── */
  "The private key does not match the certificate.": "La clé privée ne correspond pas au certificat.",
  "This backup does not carry this instance's authenticity mark: it was made elsewhere, made before marks existed, or altered. Restore it only if you trust where it comes from.": "Cette sauvegarde ne porte pas la marque d'authenticité de cette instance : elle a été faite ailleurs, avant l'existence des marques, ou modifiée. Ne la restaurez que si vous avez confiance en sa provenance.",
  "Computing the certificate fingerprint…": "Calcul de l'empreinte du certificat…",
  "cert_level must be leaf or intermediate": "cert_level doit valoir leaf ou intermediate",
});
