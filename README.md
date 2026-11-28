# headgrade

Grade the HTTP security headers of a site you own or are allowed to test. One file, standard library only, one GET request.

![headgrade run against example.com](headgrade-demo.png)

*Real output against `example.com`, the domain IANA reserves for documentation.*

## Why

Missing security headers are among the cheapest findings to fix and the easiest to forget. `headgrade` tells you which ones are missing, gives a score out of 100, and exits non-zero when the score is below 60, so you can use it in CI.

## Install and run

Needs Python 3.8 or newer. No packages to install.

```bash
git clone https://github.com/DevAbdelfatah/headgrade.git
cd headgrade
python3 headgrade.py https://your-site.example
python3 headgrade.py your-site.example --json
```

## What it checks

| Header | Points | Passes when |
| --- | --- | --- |
| Strict-Transport-Security | 25 | `max-age` is at least 180 days |
| Content-Security-Policy | 25 | present, and does not allow `unsafe-inline` scripts without a nonce or hash |
| X-Content-Type-Options | 15 | `nosniff` |
| X-Frame-Options | 15 | `DENY` or `SAMEORIGIN`, or CSP `frame-ancestors` is set |
| Referrer-Policy | 10 | present |
| Permissions-Policy | 10 | present |

Grades: A is 90 and up, B 75, C 60, D 40, F below 40.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Score is 60 or higher |
| 1 | Score is below 60 |
| 2 | Request failed |

## Tests

```bash
python3 -m unittest discover -s tests
```

## Limits

It reads headers from a single response. It does not test other paths, or judge how strong your CSP really is. Treat the score as a quick triage, not an audit. For a wider check of DNS, TLS and headers together, see [4T-RECON](https://github.com/DevAbdelfatah/4T-RECON).

## Responsible use

Run it only against sites you own or have permission to test.

## License

MIT. See [LICENSE](LICENSE).
