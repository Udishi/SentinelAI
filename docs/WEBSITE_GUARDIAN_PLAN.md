# Website Guardian: compatibility assessment and plan

## What exists (inspected)
| Area | Finding | Decision |
|---|---|---|
| Language and server | Python standard library, own HTTP handler | Keep. No new framework |
| Database | SQLite with numbered migrations (`migrations.py`) | Extend with migration 5 |
| Authentication | One account (`users.json`), session cookie, human-actor checks | Map the account to an organisation through `memberships` |
| Frontend | Vanilla JS tabs, CSP without inline scripts | Add a Guardian tab |
| Scanner | `scanner.py` blocks private addresses and pins the checked IP | Reuse `public_ip` |
| Scheduler | None | Build in milestone 7, persisted in the database |
| DNS library | None. The standard library cannot query TXT, MX or CNAME records | See decisions |

## Decisions
- Ownership is proven by a file at `/.well-known/sentinelai-verification.txt` (standard library only). DNS TXT verification needs `dnspython`; it will be added, with MX and CNAME monitoring, only if you approve the dependency.
- One default organisation is created for the first account. Roles exist in the schema, but only a single user is possible until user management is built.
- The existing `/api/scan` can check any public site once. Guardian will scan only verified assets. The two are separate.
- Organisation ownership comes from the session, never from client input.

## Milestones
| # | Milestone | Status |
|---|---|---|
| 1 | Inspection and plan | Done |
| 2 | Schema and migrations | Done (tables for later milestones exist but are unused) |
| 3 | Assets and ownership verification | Done |
| 4-9 | Monitoring engine, baselines and drift, findings and remediation, scheduler and alerts, dashboard, hardening | Not started |
