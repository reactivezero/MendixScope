<div align="center">

<img src="docs/logo.png" alt="ReactiveZero" width="92" />

# MendixScope

**An authorized recon & security-assessment console for Mendix™ runtime applications.**

*A [ReactiveZero](https://reactivezero.com) security tool.*

[![License: MIT](https://img.shields.io/badge/License-MIT-c10007.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.12-c10007.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-async-c10007.svg)
![Docker](https://img.shields.io/badge/Docker-ready-c10007.svg)

</div>

---

> ## ⚠️ Authorized testing only
> MendixScope actively probes, enumerates, and (optionally) **executes server-side logic and brute-forces credentials** against Mendix runtimes. Use it **only** against applications you own or are **explicitly authorized** to assess (e.g. a signed penetration-testing engagement). Unauthorized use may be illegal. You are responsible for staying within your scope and rules of engagement.

---

MendixScope turns the knowledge of how the Mendix client/runtime (`/xas/`) protocol works into a single, fast, streaming recon console. Point it at a Mendix app and it fingerprints the runtime, maps the attack surface, detects anonymous access from the client bootstrap, enumerates entity read-access and published services, surfaces client-invocable microflows, and provides live primitives to verify findings — all with a persisted scan history.

## Features

- **Runtime fingerprint & reachability** — confirms a Mendix app via `/xas/` + client bundle, server header, status codes.
- **Security headers audit** — CSP, X-Frame-Options, HSTS, X-Content-Type-Options, etc. on `/` and `/login.html`.
- **Request-handler map** — probes `/xas/`, `/rest/`, `/odata/`, `/ws/`, `/debugger/`, `/p/`, `/link/`, doc UIs and more.
- **Exposed-file scan** — source maps, `m2ee.yaml` / `Settings.yaml`, `.git`, model metadata, deployment paths, directory listings.
- **Anonymous-access detection** — reads `roles[]` from the `get_session_data` bootstrap (not a noisy `System.User` probe), flags guest-enabled apps and `PRODUCTION` environments.
- **Auth & CSRF matrix** — verifies unauthenticated `/xas/` data actions are rejected and CSRF is enforced.
- **Entity read-access enumeration** — counts and (optionally) extracts rows per entity; flags over-broad anonymous reads. Click any entity to run it live.
- **Published-service discovery** — sprays model-derived + common service names across REST / OData / SOAP, mines WSDL operations and OData `$metadata` entity sets.
- **Callable-microflow intelligence** — parses the bootstrap microflow map into parameterless (directly invocable) and parameterized groups.
- **DeepLink enumeration** — discovers deeplinks and `AllowGuests` anonymous entry points.
- **Microflow debugger** — detects a mounted `/debugger/` and brute-forces its password from the **built-in list or your own wordlist**, with a reject-oracle pre-check to avoid false positives.
- **Live primitives** — invoke a microflow (`executeaction`) or run a `retrieve_by_xpath` in a guest or authenticated session to confirm impact; sessions **auto-refresh and retry** on expiry, and the invoke dialog **suggests object GUIDs with human-readable labels** for parameterized microflows.
- **Access-compare audit** — enumerate entity access across several identities (users, guest, and/or SSO cookies) side by side and flag every entity whose access **diverges** across roles. Optional **deep** mode records the readable *attribute set* per identity; a non-committing **create-access probe** surfaces write reach.
- **Retest diff** — compare any two scans of a target to see resolved vs newly-opened findings, entity read-access deltas, service-exposure changes and debugger-status changes — verify a client actually fixed what you reported.
- **Excel reporting** — one-click `.xlsx` export of the entity read-access map, a full multi-sheet **assessment report** (summary, findings, attack surface, services, deeplinks, headers) and the compare matrix (with **Divergences** and **Attributes** sheets).
- **Flexible auth & transport** — authenticate with credentials **or a session cookie / custom headers** (SSO / auth-proxy), route every request through an **HTTP or SOCKS5 proxy** (Burp, Tor, a pivot), and **throttle** with a global request delay to stay under WAF / lockout thresholds.
- **Streaming console + history** — server-sent events drive a live log; every scan and access-compare is persisted to SQLite and replayable.

## Screenshots

| Live recon console | Findings |
|---|---|
| ![Console](docs/screenshots/console.png) | ![Findings](docs/screenshots/findings.png) |

| Callable microflow intelligence | Debugger password brute-force |
|---|---|
| ![Microflows](docs/screenshots/microflows.png) | ![Debugger](docs/screenshots/debugger.png) |

> Screenshots are from an authorized engagement; the target identity has been redacted.

## Quick start

Requires Docker (with Compose).

```bash
git clone https://github.com/reactivezero/MendixScope.git
cd MendixScope
./run.sh                 # build + start, waits until healthy
# → open http://localhost:8780
```

On every `./run.sh` (and `./run.sh rebuild`) the launcher first **fast-forwards the checkout to the latest committed version** and rebuilds from it, so you always run the newest code. It's non-destructive: it skips the pull when the branch has no upstream, you're offline, your history has diverged, or you have uncommitted local changes. Set `NO_UPDATE=1 ./run.sh` to pin the current version.

`run.sh` helpers: `./run.sh down` (stop), `./run.sh logs` (follow), `./run.sh rebuild` (clean rebuild), `PORT=9000 ./run.sh` (custom port), `NO_UPDATE=1 ./run.sh` (skip auto-update).

Or with Compose directly:

```bash
docker compose up -d --build
```

## Usage

1. Open `http://localhost:8780` and enter a target base URL (optionally a username/password, or a session cookie / custom headers for SSO). Set a **proxy** and **request delay** in the sidebar to route/throttle all traffic.
2. Choose options — row count, data extraction, service spraying, debugger spray, extra service/entity names.
3. **Run scan** — watch the streaming console; results populate the Findings, Services, Entities, Microflows, Deeplinks, Debugger, Surface and Retest tabs.
4. Use the live tools (entity click-to-retrieve, the Microflows tab's invoke action with GUID suggestions, the Debugger brute-force panel) to verify findings — behind explicit "arm" confirmations for state-changing actions.
5. **Compare access** — add several identities (credentials, guest, and/or SSO cookies) and enumerate their entity access side by side; the matrix flags where access diverges. Enable *deep* for per-attribute access or *probe create* for write reach.
6. **Retest** — after a fix, re-scan the target and open the **Retest** tab to diff against the earlier scan.
7. **Export** — download the entity read-access map, a full assessment report, or the access-compare matrix as `.xlsx` for evidence / handover.

## Architecture

| Layer | Stack |
|---|---|
| Backend | Python 3.12 · FastAPI · httpx (async, `[socks]`) · openpyxl · SQLite (stdlib) |
| Frontend | Vanilla JS · server-sent events · no build step |
| Delivery | Single Docker image · Uvicorn · self-updating launcher |

```
backend/   recon engine (recon.py), FastAPI app (main.py), persistence (db.py),
           Excel export (xlsx.py), scan-to-scan diff (diffing.py)
frontend/  single-page console (index.html, app.js, styles.css)
```

## Responsible use

This is a dual-use security tool intended for defenders, penetration testers, and Mendix developers hardening their own apps. Keep activity within an authorized scope, prefer read-only options on systems you do not own, and treat any extracted data as sensitive. State-changing actions (microflow execution, debugger brute-force) are gated behind explicit confirmations — keep them that way.

## Credits

Built and maintained by **[ReactiveZero](https://reactivezero.com)**.

© 2026 ReactiveZero. Released under the [MIT License](LICENSE).

*Mendix is a trademark of Mendix Technology BV. MendixScope is an independent tool and is not affiliated with or endorsed by Mendix.*
