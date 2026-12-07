# ACME server

Akamana speaks ACME (RFC 8555). A server obtains and renews its certificate on its
own with a standard client (certbot, acme.sh, Caddy, Traefik) pointed at:

```
https://<akamana host>/acme/directory
```

## How a server is authorized

There is no network challenge. A server's right to a name comes from a key an
administrator creates for it:

1. **Settings → ACME server**: a `full_admin` enables ACME, chooses the CA that
   signs, and the validity (90 days by default, 397 at most). Until then every
   `/acme/` route answers 404.
2. **New key for a machine**: pick a machine of the inventory and list the names it
   may request (default: its hostname). Akamana shows a key id and an HMAC key
   **once**, with ready-made commands.
3. The client registers with that key (External Account Binding, RFC 8555 §7.3.4).
   Its account can only order the listed names; anything else is refused with
   `rejectedIdentifier`.

Consequences:

- Akamana makes no outbound request, and controlling port 80 of a name grants nothing.
- Names are matched exactly. `*.example.com` allows that wildcard only, not
  `a.example.com`.
- Authorizations of an order are born `valid`; clients skip the challenge step.
  certbot and acme.sh still want a challenge method on the command line
  (`--standalone`), which they then do not use.
- Revoking a key stops its accounts at once. Certificates already issued stay valid
  until revoked (from the certificate list, or by the client with `revoke-cert`).

## What is issued

- The client sends a CSR; the private key never leaves it. The certificate is stored
  in the TLS list without a private key, attached to the machine, created by
  `acme:<key name>`.
- Only the names of the order enter the certificate. The CSR must carry exactly
  those names; its other extensions are ignored. Server authentication only.
- CSR keys: RSA ≥ 2048 bits, EC P-256/P-384, Ed25519.
- Every issuance, account creation and revocation is in the audit log
  (`acme.certificate_issued`, `acme.account_created`, `acme.certificate_revoked`).

## Client setup

The server must trust the root CA that signs Akamana's own HTTPS certificate.

certbot:

```
sudo REQUESTS_CA_BUNDLE=/path/to/root.pem certbot certonly --standalone \
  --server https://<akamana host>/acme/directory \
  --eab-kid <key id> --eab-hmac-key <hmac key> \
  --agree-tos --register-unsafely-without-email -d web01.example.com
```

acme.sh (as root: it refuses `sudo acme.sh`, so open a root shell first):

```
sudo -i
acme.sh --register-account --server https://<akamana host>/acme/directory \
  --eab-kid <key id> --eab-hmac-key <hmac key> --ca-bundle /path/to/root.pem
acme.sh --issue --standalone --server https://<akamana host>/acme/directory \
  -d web01.example.com --ca-bundle /path/to/root.pem
```

Both install their own renewal timer; nothing else is needed.

## Install from Akamana

When a machine has an SSH credential attached, tick **Install on the machine now** while
creating its key: Akamana connects over SSH and runs certbot there (`sudo -n`, standalone
mode), then shows certbot's output. Through the API: `"install": true` in the
`POST /api/v1/acme/eab-keys` body; the answer carries `install.status`, `install.exit_code`
and `install.output`. A failed installation keeps the key: run the command by hand.
While certbot runs, the HMAC key is visible in the process list of that machine.

## Protocol notes

- Account keys: ES256, ES384, RS256 (RSA ≥ 2048).
- Every request is a JWS whose signed `url` must equal the URL called. Akamana builds
  that URL from the `public_base_url` setting, falling back to `https://<Host header>`.
  If clients reach Akamana under another name than `public_base_url`, they get
  `unauthorized` with the expected URL in the message.
- Nonces are single-use and live 15 minutes. An order can be finalized for 60 minutes.
- 30 orders per account and per hour (`rateLimited` beyond).
- Not supported: account key rollover (`key-change`), pre-authorization, order lists.

## Administration API

Human sessions only (no API token).

| Method | Path | Who | Purpose |
|--------|------|-----|---------|
| GET | `/api/v1/acme/settings` | TLS managers | `enabled`, `root_id`, `valid_days`, `directory_url` |
| PUT | `/api/v1/acme/settings` | `full_admin` | `{"enabled": true, "root_id": 1, "valid_days": 90}` |
| GET | `/api/v1/acme/eab-keys` | TLS managers | keys, their machine, names, accounts, last use |
| POST | `/api/v1/acme/eab-keys` | TLS managers | `{"machine_id": "…", "allowed_names": ["…"]}` → `id`, `hmac_key` (once) |
| DELETE | `/api/v1/acme/eab-keys/{id}` | TLS managers | revoke the key and its accounts |

Tables: `acme_eab_keys`, `acme_accounts`, `acme_nonces`, `acme_orders` (migration 031).
