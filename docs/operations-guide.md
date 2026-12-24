<p align="center">
  <img src="../assets/readme/hero.svg?v=2" width="100%" alt="MailDT sends a probe over SMTP, receives it over IMAP, and measures delivery latency plus SPF, DKIM and DMARC results">
</p>

<p align="center">
  <a href="https://github.com/arumes31/mail-delivery-tester/actions/workflows/ci.yml"><img src="https://github.com/arumes31/mail-delivery-tester/actions/workflows/ci.yml/badge.svg" alt="Python CI"></a>
  <a href="https://github.com/arumes31/mail-delivery-tester/actions/workflows/container.yml"><img src="https://github.com/arumes31/mail-delivery-tester/actions/workflows/container.yml/badge.svg" alt="Container"></a>
  <a href="https://github.com/arumes31/mail-delivery-tester/actions/workflows/codeql.yml"><img src="https://github.com/arumes31/mail-delivery-tester/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#key-features">Features</a> ·
  <a href="#getting-started">Getting started</a> ·
  <a href="#project-architecture">Architecture</a> ·
  <a href="#security-model">Security model</a> ·
  <a href="#development-workflow">Development</a>
</p>

# MailDT — Mail Delivery Monitor

MailDT is a self-hosted SMTP/IMAP delivery monitor. It sends unique probes through your mail server, watches for their return, measures delivery latency, checks SPF/DKIM/DMARC results, and alerts you when mail is late. A set of mail diagnostics tools is included.

<p align="center">
  <img src="../assets/readme/live-monitor.png" width="100%" alt="Live Monitor showing the latest probe per recipient with latency, SPF, DKIM and DMARC results, next to 1-hour, 24-hour and all-time analytics">
</p>

<table>
  <tr>
    <td width="50%"><img src="../assets/readme/home.png" alt="Home dashboard with tool tiles and pinned links"></td>
    <td width="50%"><img src="../assets/readme/decode-spam-headers.png" alt="Spam header decoder report listing extracted domains, mail client and SpamAssassin results"></td>
  </tr>
  <tr>
    <td align="center"><sub>Home: tools and pinned links</sub></td>
    <td align="center"><sub>Decode Spam Headers report</sub></td>
  </tr>
</table>

<sub>Screenshots use demo data on example.com addresses.</sub>

## Key Features

| Tool | What you get |
|---|---|
| **Live Monitor** | Probe history, delivery latency, and alerts (email, Discord, webhook) when a probe exceeds its threshold |
| **Mail Tester** | Send a message to the monitored inbox and see its authentication results |
| **SMTP Diagnostics** | Interactive SMTP conversation with an allowlisted server (login required) |
| **Blacklist Check** | DNSBL lookup for a public IP, hostname, or domain MX |
| **Decode Spam Headers** | Readable report of `Received` hops and anti-spam headers |
| **Home dashboard** | Pinned links (public or private) to your own tools; optional WHOIS and Web Check pages |

## Project Architecture

```mermaid
flowchart LR
    S[scheduler] -- "probe + private token (SMTP)" --> M[(your mail servers)]
    M -- "IMAP poll" --> S
    S --> DB[(PostgreSQL)]
    W[web app] --> DB
    P[HTTPS reverse proxy] --> W
    S -. "late probe" .-> A[email / Discord / webhook]
```

1. The **scheduler** sends a probe to each recipient at its interval. Each probe carries a private receipt token.
2. It polls the IMAP inbox every `CHECK_INTERVAL` seconds and accepts only probes whose token matches.
3. Delivery latency and SPF/DKIM/DMARC results go to PostgreSQL; the **web** app shows them, and late probes raise alerts.

The web and scheduler services share one container image, run next to PostgreSQL on an internal network, and sit behind your own HTTPS reverse proxy. There is one administrator account; anonymous visitors see masked recipient addresses and the public tools only.

## Technology Stack

| Layer | Technology |
|---|---|
| Runtime | Python 3.15 (3.14 supported), Gunicorn 26.2 |
| Web | Flask 3.1, Jinja2 templates, Bootstrap, Font Awesome and SortableJS (all served locally, no CDN) |
| Data | PostgreSQL 17, SQLAlchemy 2.1, psycopg2 |
| Scheduling | APScheduler 3.11 |
| Mail and DNS | `smtplib`/`imaplib` over verified TLS, dnspython 2.9 |
| Authentication | Signed session cookies, optional TOTP (pyotp 2.10) |
| Packaging | Docker (non-root, read-only), Docker Compose, hash-locked `requirements.txt` |
| Quality | Ruff, pytest, Bandit, pip-audit, CodeQL, Trivy, gitleaks |

## Getting Started

### Prerequisites

- Docker with the Compose plugin
- An SMTP account and an IMAP mailbox for the probes
- An HTTPS reverse proxy (session cookies are `Secure`, so login needs HTTPS)

### Quick start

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

Do not set a broad public CIDR. When no proxy is used, leave `TRUSTED_PROXY_CIDRS` empty; forwarded headers will be ignored. Rate limits are per client IP, so a proxy that is not listed here makes all visitors share one limit.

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

### Configuration

The full non-secret template is [.env.example](../.env.example). Important settings include:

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

### SMTP diagnostic egress policy

Only configured hosts and ports are eligible:

```dotenv
SMTP_DIAGNOSTIC_ALLOWED_HOSTS=smtp1.example.com,smtp2.example.com
SMTP_DIAGNOSTIC_ALLOWED_PORTS=25,465,587
```

Every DNS answer must be globally routable. Use network-level egress policy as an additional control. If the production SMTP host is private, normal probe delivery still works, but the interactive diagnostic will reject it.

### Upgrading from an older deployment

Do this before deploying the updated Compose file:

1. Back up `data/`, `data-web/`, and the current `.env` without placing the backup in the repository.
2. Rotate the old Flask `SECRET_KEY` and administrator password. Reusing either documented default is rejected. The new signing key invalidates all old browser sessions.
3. If the database still uses the example password, rotate the PostgreSQL role interactively before replacing the secret. Avoid putting the new password in shell history or a process argument.
4. Rotate SMTP/IMAP credentials if example or previously disclosed values were used.
5. Create the secret files described in [Secrets](#secrets) with restrictive host permissions. For an existing database, do not generate a new `secrets/db_password`: write the role's current (or just-rotated) password to it.
6. Replace `.env` from `.env.example` and carry over your existing non-secret settings (in particular `DB_USER` and `DB_NAME`, which must match the existing database); remove legacy `DB_PASS`, `SECRET_KEY`, `ADMIN_PASSWORD`, `SMTP_PASS`, and `IMAP_PASS` entries so they do not conflict with mounted files.
7. Ensure the existing `data-web/` bind mount is writable by UID/GID 65532 on Linux.
8. Configure HTTPS and the narrow immediate-proxy CIDR before exposing the service.

## Project Structure

```text
app.py                           Flask app: models, mail logic, routes, security headers
scheduler.py                     APScheduler service (send, poll, delay check, cleanup)
security.py                      Framework-free security helpers (secrets, allowlists, validation)
http_utils.py                    Bounded HTTPS fetch used by the decoder
spam_decoder.py                  Anti-spam header summary for the Mail Tester
decode_wrapper.py                Resource-limited wrapper around the vendored decoder
decode_spam_headers_official.py  Vendored upstream header decoder
templates/  static/              Jinja2 pages and locally hosted CSS/JS/fonts
tests/                           pytest security and regression suite
scripts/test_postgresql.py       PostgreSQL startup and persistence check used by CI
Dockerfile  docker-compose*.yml  Container image and Compose stacks
.github/workflows/               CI, CodeQL, container build, dependency and secret scans
```

## Security model

MailDT intentionally fails closed:

- the database password, Flask signing key, administrator name, and administrator password have no defaults
- deployment secrets can be mounted from files and the supplied Compose stacks do so
- changing the signing key, administrator password, user, or TOTP secret invalidates every existing session
- logging out revokes every issued session, so a copied session cookie stops working at logout instead of at its 8-hour expiry; if the revocation cannot be stored, logout reports the failure instead of pretending to succeed
- authentication stores a versioned user identity, not a forgeable `logged_in` boolean
- TOTP handoff state expires after five minutes and never stores or returns the submitted password; each TOTP code is accepted only once
- login, public tool, and anonymous dashboard-API rate limits are stored in the database, so they are shared by all Gunicorn workers and survive worker restarts
- session cookies are always `Secure`, `HttpOnly`, and `SameSite=Lax`; deploy behind HTTPS
- forwarded client/scheme/host headers are accepted only from `TRUSTED_PROXY_CIDRS`
- state-changing administrator operations require a session-bound CSRF token
- administrator input is validated server-side: recipients must be a single well-formed address with a probe interval of at least 30 seconds, and Pin titles, icons, sizes, and ordering are restricted to known-safe values
- SMTP diagnostics require authentication, an exact host/port allowlist, and a public DNS result; IP literals, loopback, private, link-local, multicast, unspecified, reserved, and mixed public/private answers are rejected
- the validated SMTP IP is dialed directly, preventing a second DNS lookup from rebinding the connection
- every credential-bearing SMTP/IMAP connection (probes, inbox polling, alert mail, diagnostics) verifies the server certificate chain and hostname over TLS 1.2+; mail servers signed by a private CA need `MAIL_TLS_CA_FILE`
- returned probes are accepted only with a private receipt token carried in the outbound probe; the probe GUID shown on the dashboard is not sufficient to fake a delivery
- inbox polling isolates each message: malformed, forged, unknown, or duplicate messages are logged and removed instead of blocking later polls, database errors are rolled back per message, and received subjects are escaped before logging
- the public decoder caps input at 256 KiB and 100 `Received` hops, runs under a memory limit, and reads at most 4 MiB of report output; the public blacklist check only accepts targets that are or resolve to public IPv4 addresses (internal names and private MX addresses are refused or skipped) and queries at most three MX addresses within a 25-second budget
- decoder HTTP requests require HTTPS, do not follow redirects, have connect/read deadlines, and reject responses above 512 KiB; anonymous decoder runs perform no DNS or IP-geolocation lookups, and decoder errors are logged server-side instead of returned
- the Content-Security-Policy allows no third-party hosts: only same-origin resources, inline scripts carrying a per-request nonce, inline styles, and `data:` images and fonts; untrusted values (mail headers, decoder output, remote SMTP replies) are HTML-escaped before rendering
- Pin links must be absolute `http(s)` URLs, and Pin icons must be PNG, JPEG, GIF, WebP, or ICO files (max 512 KB, detected by content); icons are served with a fixed image type and a sandboxing CSP
- Mail Tester IDs are generated server-side and bound to the browser session that started the test. The consuming result endpoint requires POST and the session CSRF token; results are not cacheable. Reload an already-open tester page after upgrading.
- History queries return at most 500 rows, and anonymous callers can only filter by the masked recipient shown on the dashboard. Anonymous visitors can fetch only icons currently referenced by public widgets.
- the container runs as UID/GID 65532, has no runtime package manager, and is deployed read-only with all Linux capabilities dropped

The normal configured SMTP/IMAP monitor can reach private mail infrastructure. The interactive SMTP diagnostic is deliberately stricter because it accepts a browser-supplied target.

### Data retention

| Data | Kept for |
|---|---|
| Probe history (recipient address, timings, auth results) | 7 days |
| Metric events (counts only) | 30 days |
| Mail Tester messages (headers and body, capped at 262,144 characters each) | Deleted when the result is shown, otherwise after 1 to 2 days |
| Rate-limit entries (client IP) | 1 to 2 days at most |

Cleanup runs once every 24 hours, so a row can outlive its limit by up to a day (longer if a run fails).

Recipient addresses are masked for anonymous visitors. Logs contain recipient addresses and probe IDs, but no passwords or received message bodies. Errors are logged by exception type; the exceptions are a rejected SMTP diagnostic target (its fixed reason) and a decoder failure (the decoder's error output, which can quote pasted headers).

## Development Workflow

- Work on a branch and open a pull request against `main`; `main` is not committed to directly.
- Every pull request runs [Python CI](../.github/workflows/ci.yml) (Ruff, pytest with a coverage floor, a PostgreSQL startup test, Bandit, pip-audit) on Python 3.14 and 3.15, plus CodeQL, dependency review, a gitleaks secret scan, and a container build. A daily Trivy scan checks for known vulnerabilities.
- Dependabot proposes dependency and base-image updates. Actions and base images are pinned by digest.

Local setup (Python 3.15, or 3.14):

```bash
uv venv
uv pip install --python .venv/bin/python --require-hashes -r requirements-dev.txt
```

Refresh locks only after reviewing upstream changes:

```bash
uv pip compile requirements.in --python-version 3.15 --generate-hashes --output-file requirements.txt
uv pip compile requirements-dev.in --python-version 3.15 --generate-hashes --output-file requirements-dev.txt
```

## Coding Standards

- Ruff is the linter (`line-length = 127`, rules `E4`, `E7`, `E9`, `F`, `I`); configuration lives in [pyproject.toml](../pyproject.toml).
- Security decisions belong in [security.py](../security.py), which has no Flask or database imports so it can be tested in isolation.
- Fail closed: a missing secret, unreadable limiter, or unparseable input is refused, never defaulted.
- Never return exception text to clients or log it; log the exception type and pass untrusted text through `log_safe`.
- Escape untrusted values with `escapeHTML` before any `innerHTML` use, and give every inline script the CSP nonce.
- Serve CSS, JS, and fonts from `static/`; do not add CDN references.
- `decode_spam_headers_official.py` is a vendored upstream decoder and is excluded from the first-party Ruff baseline. Local security fixes are intentionally narrow: duplicate-key removal and bounded HTTPS fetching. Keep its upstream source/version documented when replacing it, and rerun decoder fixtures plus the full security suite.

## Testing

Tests are pytest regression tests for the security boundaries: secret loading, proxy trust, redirects, SSRF allowlists, authentication and TOTP, CSRF, rate limits, uploads, mail parsing, and decoder limits. They run against SQLite by default; CI also exercises PostgreSQL.

```bash
.venv/bin/ruff check .
.venv/bin/pytest --cov=security --cov=http_utils --cov-fail-under=85
.venv/bin/bandit -c pyproject.toml -r app.py scheduler.py spam_decoder.py decode_wrapper.py security.py http_utils.py -ll -ii
.venv/bin/pip-audit -r requirements.txt
```

## Contributing

1. Open an issue or draft pull request describing the change.
2. Branch from `main`, keep the change focused, and add a regression test for any security-relevant behaviour. [tests/test_hardening.py](../tests/test_hardening.py) and [tests/test_security.py](../tests/test_security.py) show the expected style.
3. Run the commands in [Testing](#testing) before pushing.
4. Update this README when behaviour, configuration, or the security model changes.

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md). Do not publish credentials, session cookies, email content, or diagnostic transcripts in a public issue.

## License

MIT — see [LICENSE](../LICENSE).
