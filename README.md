# websec-audit

[![CI](https://github.com/Eng-Ali-Sewar-CYS/websec-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Eng-Ali-Sewar-CYS/websec-audit/actions)
![Rust](https://img.shields.io/badge/rust-stable-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

A single-binary HTTP security auditor written in Rust. It checks the headers, cookie flags, mixed content and clickjacking defences of a web page, scores them out of 100 and gives a grade from **A+** to **F** — with a concrete fix for every failing check.

```
$ websec-audit https://example.com

websec-audit 0.1.0
Target     : https://example.com/
Final URL  : https://example.com/
Status     : 200
Server     : cloudflare

STATUS  SCORE    CHECK                        DETAIL
------------------------------------------------------------------------------------------
PASS    10/10    Transport security           Traffic is served over HTTPS
FAIL    0/10     Strict-Transport-Security    HSTS header missing
FAIL    0/15     Content-Security-Policy      No CSP header
FAIL    0/10     Clickjacking protection      Neither X-Frame-Options nor CSP frame-ancestors found
FAIL    0/8      X-Content-Type-Options       Missing nosniff (MIME sniffing attacks possible)
FAIL    0/7      Referrer-Policy              Referrer-Policy missing
WARN    0/5      Permissions-Policy           Permissions-Policy missing (camera/mic/geolocation not restricted)
PASS    8/8      Server information leakage   No version disclosure in Server / X-Powered-By
INFO    10/10    Cookie flags                 No Set-Cookie headers in this response
PASS    7/7      Mixed content                No http:// resources found in the HTML
PASS    10/10    DOM link hygiene             No insecure form actions or unprotected target=_blank links
------------------------------------------------------------------------------------------
Score      : 45/100   Grade: D
```

## Checks

| Check | Weight | What it looks at |
|---|---|---|
| Transport security | 10 | HTTPS in use; if not, probes whether the HTTPS endpoint is reachable |
| Strict-Transport-Security | 10 | Header present **and** `max-age >= 15552000` (180 days) |
| Content-Security-Policy | 15 | Present; penalises `unsafe-inline` / `unsafe-eval` |
| Clickjacking protection | 10 | `X-Frame-Options: DENY/SAMEORIGIN` or CSP `frame-ancestors` |
| X-Content-Type-Options | 8 | Must be exactly `nosniff` |
| Referrer-Policy | 7 | Any policy set |
| Permissions-Policy | 5 | Any policy set |
| Server info leakage | 8 | `X-Powered-By` leak, version numbers in `Server` |
| Cookie flags | 10 | Every `Set-Cookie` must carry `Secure`, `HttpOnly`, `SameSite` |
| Mixed content | 7 | `http://` resources inside an `https://` page |
| DOM link hygiene | 10 | `http://` form actions and `target="_blank"` without `rel=noopener` |

**Grading:** A+ ≥ 95 · A ≥ 85 · B ≥ 70 · C ≥ 55 · D ≥ 40 · F < 40

### Deep probes (`--deep`)

Unscored extra checks for common misconfigurations:

- `/.git/config` — public git repository config (serious leak)
- `/.env` — environment file with secrets
- `/server-status` — Apache status page
- `/robots.txt` — index of disallowed paths
- `/.well-known/security.txt` — responsible disclosure file

## Install

```bash
git clone https://github.com/Eng-Ali-Sewar-CYS/websec-audit.git
cd websec-audit
cargo build --release
./target/release/websec-audit --help
```

Or:

```bash
cargo install --git https://github.com/Eng-Ali-Sewar-CYS/websec-audit
```

## Usage

```
websec-audit <URL> [OPTIONS]

Options:
  -t, --timeout <SEC>   Request timeout in seconds [default: 10]
      --json            Machine-readable JSON output
      --deep            Probe well-known sensitive paths
      --insecure        Ignore invalid TLS certificates
      --no-redirect     Do not follow redirects
  -h, --help
  -V, --version
```

### Examples

```bash
# Basic audit
websec-audit https://shop.example.com

# Deep scan, JSON output for a report pipeline
websec-audit https://shop.example.com --deep --json > audit.json

# Audit a host that is still on plain HTTP
websec-audit shop.example.com   # https:// is assumed, use the http:// prefix explicitly if needed
```

### JSON output

```json
{
  "url": "https://example.com/",
  "final_url": "https://example.com/",
  "http_status": 200,
  "score": 45,
  "grade": "D",
  "findings": [
    {
      "id": "https",
      "title": "Transport security",
      "status": "pass",
      "score": 10,
      "max": 10,
      "detail": "Traffic is served over HTTPS",
      "fix": ""
    }
  ],
  "deep": []
}
```

## How it works

- `reqwest` (blocking, rustls) fetches the page once with a 5-hop redirect limit.
- Headers are read case-insensitively; cookies come from all `Set-Cookie` values.
- HTML heuristics run on the lower-cased body (mixed content, form actions, `target="_blank"`).
- Every check returns a `Finding` with `score/max`; the total is normalised to 100 and mapped to a letter grade.
- No JavaScript is executed and no intrusive payloads are sent — the tool is read-only and safe to point at your own staging environments.

## Tests

Use the current stable Rust toolchain and Python 3 (the smoke tests use local fixtures only). OpenSSL is required to generate a temporary HTTPS test certificate.

```bash
cargo test --locked
cargo build --locked --release
python3 tests/smoke.py target/release/websec-audit
```

Covers grade boundaries and score normalisation.

## Legal notice

For **authorized testing and education only**. Only audit systems you own or have written permission to assess.

## License

MIT
