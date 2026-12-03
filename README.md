<p align="center">
  <img src="./assets/readme/hero.svg" width="100%" alt="MailDT sends a probe over SMTP, receives it over IMAP, and measures delivery latency plus SPF, DKIM and DMARC results">
</p>

<p align="center">
  <a href="https://github.com/arumes31/mail-delivery-tester/actions/workflows/ci.yml"><img src="https://github.com/arumes31/mail-delivery-tester/actions/workflows/ci.yml/badge.svg" alt="Python CI"></a>
  <a href="https://github.com/arumes31/mail-delivery-tester/actions/workflows/container.yml"><img src="https://github.com/arumes31/mail-delivery-tester/actions/workflows/container.yml/badge.svg" alt="Container"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#security-model">Security model</a> ·
  <a href="#development-and-verification">Development</a>
</p>

# MailDT — Mail Delivery Monitor

MailDT is a self-hosted SMTP/IMAP delivery monitor. It sends unique probes, watches for their return, measures delivery latency, checks SPF/DKIM/DMARC signals, and exposes authenticated operational diagnostics.

<p align="center">
  <img src="./assets/readme/live-monitor.png" width="100%" alt="Live Monitor showing the latest probe per recipient with latency, SPF, DKIM and DMARC results, next to 1-hour, 24-hour and all-time analytics">
</p>

<table>
  <tr>
    <td width="50%"><img src="./assets/readme/home.png" alt="Home dashboard with tool tiles and pinned links"></td>
    <td width="50%"><img src="./assets/readme/decode-spam-headers.png" alt="Spam header decoder report listing extracted domains, mail client and SpamAssassin results"></td>
  </tr>
  <tr>
    <td align="center"><sub>Home: tools and pinned links</sub></td>
    <td align="center"><sub>Decode Spam Headers report</sub></td>
  </tr>
</table>

<sub>Screenshots use demo data on example.com addresses.</sub>

## What it does

| Tool | What you get |
|---|---|
| **Live Monitor** | Probe history, delivery latency, and alerts when a probe exceeds `ALERT_THRESHOLD` |
| **Mail Tester** | Send a message to the monitored inbox and see its authentication results |
| **SMTP Diagnostics** | Interactive SMTP conversation with an allowlisted server (login required) |
| **Blacklist Check** | DNSBL lookup for a public IP, hostname, or domain MX |
| **Decode Spam Headers** | Readable report of `Received` hops and anti-spam headers |
| **Home dashboard** | Pinned links (public or private) to your own tools; optional WHOIS and Web Check pages |

## How it works

1. The **scheduler** sends a probe every `SEND_INTERVAL` seconds through your SMTP server. Each probe carries a private receipt token.
2. It polls the IMAP inbox every `CHECK_INTERVAL` seconds and accepts only probes whose token matches.
3. Delivery latency and SPF/DKIM/DMARC results go to PostgreSQL; the **web** app shows them and raises alerts for late probes.

The web and scheduler services share one container image, run next to PostgreSQL, and sit behind your own HTTPS reverse proxy.

## Quick start

```bash
cp .env.example .env
# edit non-secret settings, then provision ./secrets (see Secrets below)
docker compose pull
docker compose up -d
docker compose ps
```

Use `docker-compose.ghcr.yml` to run the published image:

```bash
docker compose -f docker-compose.ghcr.yml up -d
```

The web port binds to `127.0.0.1:5000` by default. Keep it loopback-only and terminate TLS in a reverse proxy. If the immediate proxy connects from `172.20.0.5`, for example, use its narrow address or subnet:

```dotenv
TRUSTED_PROXY_CIDRS=172.20.0.5/32
```

Do not set a broad public CIDR. When no proxy is used, leave `TRUSTED_PROXY_CIDRS` empty; forwarded headers will be ignored.

### SMTP diagnostic egress policy

Only configured hosts and ports are eligible:

```dotenv
SMTP_DIAGNOSTIC_ALLOWED_HOSTS=smtp1.example.com,smtp2.example.com
SMTP_DIAGNOSTIC_ALLOWED_PORTS=25,465,587
```

Every DNS answer must be globally routable. Use network-level egress policy as an additional control. If the production SMTP host is private, normal probe delivery still works, but the interactive diagnostic will reject it.

### Secrets

The stack refuses to start without its secret files. Example secret provisioning on Linux/macOS:

```bash
install -d -m 700 secrets
openssl rand -base64 48 > secrets/session_key
openssl rand -base64 32 > secrets/admin_password
openssl rand -base64 32 > secrets/db_password
printf '%s\n' 'your-smtp-password' > secrets/smtp_password
printf '%s\n' 'your-imap-password' > secrets/imap_password
: > secrets/admin_totp # leave empty to disable TOTP
chmod 600 secrets/*
# app containers run as UID/GID 65532 and must be able to read their secrets
sudo chown 65532:65532 secrets/session_key secrets/admin_password secrets/admin_totp secrets/smtp_password secrets/imap_password
# db_password is read by both PostgreSQL (UID 70) and the app; the 700 directory keeps other host users out
chmod 644 secrets/db_password
mkdir -p data-web
sudo chown -R 65532:65532 data-web
```

To enable TOTP, put a valid base32 secret in `secrets/admin_totp` before starting the stack. Generate it locally with a trusted password manager/authenticator enrollment workflow and do not commit it.

For an existing PostgreSQL role, an interactive rotation avoids exposing the password in command arguments:

```bash
docker compose exec db psql -U maildt -d maildt -c '\password maildt'
```

Write that same new value to `secrets/db_password`, then deploy the updated stack. If the database username differs, substitute it in both places.

## Configuration

The full non-secret template is [.env.example](.env.example). Important settings include:

| Setting | Purpose |
|---|---|
| `ADMIN_USER` | Required administrator identity |
| `TRUSTED_PROXY_CIDRS` | Exact immediate peers allowed to supply forwarded headers |
| `SMTP_DIAGNOSTIC_ALLOWED_HOSTS` | Exact interactive diagnostic hostname allowlist |
| `SMTP_DIAGNOSTIC_ALLOWED_PORTS` | Interactive diagnostic port allowlist |
| `SEND_INTERVAL` | Probe-send interval in seconds |
| `CHECK_INTERVAL` | IMAP polling interval in seconds |
| `MAIL_TLS_CA_FILE` | Optional PEM CA bundle (path inside the container) for SMTP/IMAP servers with a private CA; verification stays on |
| `ALERT_THRESHOLD` | Delay threshold in seconds |

The Compose stack mounts `DB_PASS_FILE`, `SECRET_KEY_FILE`, `ADMIN_PASSWORD_FILE`, `ADMIN_TOTP_SECRET_FILE`, `SMTP_PASS_FILE`, and `IMAP_PASS_FILE` inside the containers. Direct environment variables remain supported for non-Compose deployments, but setting both forms for one secret is rejected.

## Security model

MailDT intentionally fails closed:

- the database password, Flask signing key, administrator name, and administrator password have no defaults
- deployment secrets can be mounted from files and the supplied Compose stacks do so
- changing the signing key, administrator password, user, or TOTP secret invalidates every existing session
- authentication stores a versioned user identity, not a forgeable `logged_in` boolean
- TOTP handoff state expires after five minutes and never stores or returns the submitted password; each TOTP code is accepted only once
- login and public tool rate limits are stored in the database, so they are shared by all Gunicorn workers and survive worker restarts
- session cookies are always `Secure`, `HttpOnly`, and `SameSite=Lax`; deploy behind HTTPS
- forwarded client/scheme/host headers are accepted only from `TRUSTED_PROXY_CIDRS`
- state-changing administrator operations require a session-bound CSRF token
- SMTP diagnostics require authentication, an exact host/port allowlist, and a public DNS result; IP literals, loopback, private, link-local, multicast, unspecified, reserved, and mixed public/private answers are rejected
- the validated SMTP IP is dialed directly, preventing a second DNS lookup from rebinding the connection
- every credential-bearing SMTP/IMAP connection (probes, inbox polling, alert mail, diagnostics) verifies the server certificate chain and hostname over TLS 1.2+; mail servers signed by a private CA need `MAIL_TLS_CA_FILE`
- returned probes are accepted only with a private receipt token carried in the outbound probe; the probe GUID shown on the dashboard is not sufficient to fake a delivery
- inbox polling isolates each message: malformed, forged, unknown, or duplicate messages are logged and removed instead of blocking later polls, database errors are rolled back per message, and received subjects are escaped before logging
- the public decoder caps input at 256 KiB and 100 `Received` hops, runs under a memory limit, and reads at most 4 MiB of report output; the public blacklist check only accepts targets that are or resolve to public IPv4 addresses (internal names and private MX addresses are refused or skipped) and queries at most three MX addresses within a 25-second budget
- decoder HTTP requests require HTTPS, do not follow redirects, have connect/read deadlines, and reject responses above 512 KiB; anonymous decoder runs perform no DNS or IP-geolocation lookups, and decoder errors are logged server-side instead of returned
- the Content-Security-Policy allows only same-origin scripts and inline scripts carrying a per-request nonce; untrusted values (mail headers, decoder output, remote SMTP replies) are HTML-escaped before rendering
- Pin links must be absolute `http(s)` URLs, and Pin icons must be PNG, JPEG, GIF, WebP, or ICO files (max 512 KB, detected by content); icons are served with a fixed image type and a sandboxing CSP
- Mail Tester IDs are generated server-side and bound to the browser session that started the test; history queries return at most 500 rows, and anonymous callers can only filter by the masked recipient shown on the dashboard
- the container runs as UID/GID 65532, has no runtime package manager, and is deployed read-only with all Linux capabilities dropped

The normal configured SMTP/IMAP monitor can reach private mail infrastructure. The interactive SMTP diagnostic is deliberately stricter because it accepts a browser-supplied target.

## Upgrading from an older deployment

Do this before deploying the updated Compose file:

1. Back up `data/`, `data-web/`, and the current `.env` without placing the backup in the repository.
2. Rotate the old Flask `SECRET_KEY` and administrator password. Reusing either documented default is rejected. The new signing key invalidates all old browser sessions.
3. If the database still uses the example password, rotate the PostgreSQL role interactively before replacing the secret. Avoid putting the new password in shell history or a process argument.
4. Rotate SMTP/IMAP credentials if example or previously disclosed values were used.
5. Create the secret files described in [Secrets](#secrets) with restrictive host permissions.
6. Replace `.env` from `.env.example`; remove legacy `DB_PASS`, `SECRET_KEY`, `ADMIN_PASSWORD`, `SMTP_PASS`, and `IMAP_PASS` entries so they do not conflict with mounted files.
7. Ensure the existing `data-web/` bind mount is writable by UID/GID 65532 on Linux.
8. Configure HTTPS and the narrow immediate-proxy CIDR before exposing the service.

## Development and verification

Python 3.15 (with Python 3.14 support) is the supported runtime. Dependencies are exact and hash-locked.

```bash
uv venv
uv pip install --python .venv/bin/python --require-hashes -r requirements-dev.txt
.venv/bin/ruff check .
.venv/bin/pytest --cov=security --cov=http_utils --cov-fail-under=85
.venv/bin/bandit -c pyproject.toml -r app.py scheduler.py spam_decoder.py decode_wrapper.py security.py http_utils.py -ll -ii
.venv/bin/pip-audit -r requirements.txt
```

Refresh locks only after reviewing upstream changes:

```bash
uv pip compile requirements.in --python-version 3.15 --generate-hashes --output-file requirements.txt
uv pip compile requirements-dev.in --python-version 3.15 --generate-hashes --output-file requirements-dev.txt
```

`decode_spam_headers_official.py` is a vendored upstream decoder and is excluded from the first-party Ruff baseline. Local security fixes are intentionally narrow: duplicate-key removal and bounded HTTPS fetching. Keep its upstream source/version documented when replacing it, and rerun decoder fixtures plus the full security suite.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md). Do not publish credentials, session cookies, email content, or diagnostic transcripts in a public issue.

## License

MIT — see [LICENSE](LICENSE).
