# HeaderShield

Zero-dependency HTTP security header, CORS misconfiguration, and cookie-flag auditor for web apps and APIs.

## Features

- **Security header posture checks** — Audits `Strict-Transport-Security`, `Content-Security-Policy` (including `unsafe-inline`/`unsafe-eval` warnings), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **CORS & cookie hygiene** — Flags `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`, and `Set-Cookie` headers missing `Secure`, `HttpOnly`, or `SameSite`.
- **Live & offline modes** — Probe live URLs (`headershield scan https://example.com`) or audit saved JSON header dumps (`headershield scan --from-json examples/headers.json`).
- **CI-ready** — Emits 0–100 posture score, A–F grade, `--json`, `--markdown`, and `--fail-on high|medium|low`.

## Installation

```bash
pip install -e .
```

## Usage

```bash
# Audit a saved header snapshot
headershield scan --from-json examples/headers.json --markdown

# Audit a live URL and fail on HIGH findings
headershield scan https://www.anwincm.dev/ --fail-on high --json
```

## CI Integration

A ready-to-use GitHub Actions workflow is included in [`docs/ci.yml`](docs/ci.yml).
