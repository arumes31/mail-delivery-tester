<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
    <img src=".github/assets/banner-light.svg" width="100%" alt="MailDT: Measure mail delivery, not just SMTP acceptance.">
  </picture>
</p>

<p align="center"><strong>Measure mail delivery, not just SMTP acceptance.</strong></p>

<p align="center">
  <a href="https://github.com/arumes31/mail-delivery-tester/actions/workflows/ci.yml"><img src="https://github.com/arumes31/mail-delivery-tester/actions/workflows/ci.yml/badge.svg" alt="Python CI"></a>
  <a href="https://github.com/arumes31/mail-delivery-tester/actions/workflows/container.yml"><img src="https://github.com/arumes31/mail-delivery-tester/actions/workflows/container.yml/badge.svg" alt="Container"></a>
  <a href="https://github.com/arumes31/mail-delivery-tester/actions/workflows/codeql.yml"><img src="https://github.com/arumes31/mail-delivery-tester/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#key-features">Features</a> ·
  <a href="#getting-started">Getting started</a> ·
  <a href="docs/operations-guide.md#project-architecture">Architecture</a> ·
  <a href="docs/operations-guide.md#security-model">Security model</a> ·
  <a href="docs/operations-guide.md#development-workflow">Development</a>
</p>

# MailDT — Mail Delivery Monitor

MailDT is a self-hosted SMTP/IMAP delivery monitor. It sends unique probes through your mail server, watches for their return, measures delivery latency, checks SPF/DKIM/DMARC results, and alerts you when mail is late. A set of mail diagnostics tools is included.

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

## Key Features

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img src=".github/assets/features-light.svg" width="100%" alt="SMTP probes, IMAP receipt, Delivery latency, DNS checks, Late alerts, Header reports">
</picture>


| Tool | What you get |
|---|---|
| **Live Monitor** | Probe history, delivery latency, and alerts (email, Discord, webhook) when a probe exceeds its threshold |
| **Mail Tester** | Send a message to the monitored inbox and see its authentication results |
| **SMTP Diagnostics** | Interactive SMTP conversation with an allowlisted server (login required) |
| **Blacklist Check** | DNSBL lookup for a public IP, hostname, or domain MX |
| **Decode Spam Headers** | Readable report of `Received` hops and anti-spam headers |
| **Home dashboard** | Pinned links (public or private) to your own tools; optional WHOIS and Web Check pages |

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img src=".github/assets/how-it-works-light.svg" width="100%" alt="Send a unique probe; Match the IMAP receipt; Measure and alert">
</picture>


## Getting started

### Quick start: Docker Compose (GHCR)

Clone this repository and open its directory. Install Docker with Compose v2.
Use the published `ghcr.io/arumes31/mail-delivery-tester:latest` image
(Linux amd64 and arm64). It runs both the web app and scheduler alongside
PostgreSQL using [the bundled Compose file](docker-compose.ghcr.yml).

1. Copy the non-secret settings, then [prepare the required secret files and
   data directory](docs/operations-guide.md#secrets).

   ```bash
   cp .env.example .env
   ```

2. Review the [configuration](docs/operations-guide.md#configuration) and run:

   ```bash
   docker compose -f docker-compose.ghcr.yml pull
   docker compose -f docker-compose.ghcr.yml up -d
   ```

3. Open [http://127.0.0.1:5000](http://127.0.0.1:5000) on the host. The port
   binds to loopback by default. Keep it private and follow the
   [reverse-proxy and egress guidance](docs/operations-guide.md#getting-started)
   before making it reachable from another machine.

This is a three-service deployment with shared secret files and networks; a
single `docker run` does not replace the stack. For a source build, use
`docker compose -f docker-compose.yml up -d --build` with the same configuration.

## Before updating

Back up PostgreSQL and the application data directory; follow the
[upgrade notes](docs/operations-guide.md#upgrading-from-an-older-deployment).
Use the same Compose file to pull and start the updated containers. Pin the
application image by digest if you need to repeat a known deployment.

## Documentation

- [Configuration and secret files](docs/operations-guide.md#configuration)
- [SMTP diagnostic egress policy](docs/operations-guide.md#smtp-diagnostic-egress-policy)
- [Architecture and data retention](docs/operations-guide.md#project-architecture)
- [Development and testing](docs/operations-guide.md#development-workflow)

## Contributing

1. Open an issue or draft pull request describing the change.
2. Branch from `main`, keep the change focused, and add a regression test for any security-relevant behaviour. [tests/test_hardening.py](tests/test_hardening.py) and [tests/test_security.py](tests/test_security.py) show the expected style.
3. Run the commands in [Testing](#testing) before pushing.
4. Update this README when behaviour, configuration, or the security model changes.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md). Do not publish credentials, session cookies, email content, or diagnostic transcripts in a public issue.

## License

MIT — see [LICENSE](LICENSE).
