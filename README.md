# SentinelAI

A security monitoring and investigation platform prototype, written in Python with only the standard library on the server side.
It ingests security events, detects suspicious activity, groups alerts into incidents, explains each alert with stored evidence
and shows everything in a login-protected dashboard.

> **Status:** an educational prototype for local use, not a production SOC. It was built as a learning project with AI coding
> assistance. Behaviour, tests and known gaps are documented so every claim here can be checked.

![Overview](docs/screenshots/overview.png)
![Attack graph](docs/screenshots/graph.png)
![AI investigation](docs/screenshots/ai-investigation.png)

## What it does

**Ingestion and detection**
- Event API protected by an API key, plus Linux `auth.log` import (failed SSH passwords, ISO and classic syslog timestamps,
  protection against usernames that fake a source IP, and refusal to import the same file twice).
- Rule-based detection, including brute force (default: 5 failures in 5 minutes per IP).
- Risk scoring, MITRE ATT&CK labels, a sample threat-intelligence feed and incident grouping.
- A from-scratch Isolation Forest that flags unusual login sources, such as slow password spraying that a fixed threshold misses.

**Investigation**
- Per-alert evidence view: rule, supporting event IDs, confidence, missing evidence and alternative explanations.
- Analyst verdicts (true positive, false positive, needs investigation) and a tuning workflow for the brute-force rule:
  test a change on stored events, approve it as a named person, and keep a version history.
- Relationship graph (Cytoscape.js) and storylines. Observed links and inferred links are shown separately, and analysts can confirm or reject inferences.
- AI Investigation: questions about an incident, answered with citations to stored alert and event IDs, labelled as observed,
  hypothesis, suggestion or gap. Suggested questions run offline; free-text questions need an optional OpenAI-compatible provider
  whose answers are checked (unknown IDs, guilt wording and invented IP addresses are dropped).
- Software cannot change incident status or record verdicts. Only a signed-in person can.

**Websites**
- Passive website scanner: HTTPS, certificate, security headers and cookies, with a fix for each finding and protection against requests to internal addresses (SSRF).
- Website Guardian (partly built): register a domain, prove ownership with a file on the site, keep organisations isolated from each other,
  run manual scans of verified sites and view scan history.

**Dashboard:** login (scrypt password hashing, HttpOnly cookie, lockout), collapsible sidebar, global search, notification bell and an
attack simulator for demos. The Settings page is a placeholder.

## Measured detection results (synthetic scenarios)
From the Purple Team evaluation, 20 runs per scenario, 10 scenarios:

| Version | Attacks detected | Precision | False-positive rate |
|---|---|---|---|
| Rules only | 33% | 56% | 39% |
| Rules + ML | 50% | 62% | 46% |

The scenarios were written for this project and do not predict real-world accuracy. Missed: bad-IP logins, unusual data access,
suspicious connections. False alarms: approved admin changes and many users behind one office IP.

## Run it
Needs Python 3.11 or newer (tested on 3.11 and 3.13 in CI).

```
git clone https://github.com/Udishi/SentinelAI.git
cd SentinelAI
python -m sentinelai.auth        # create your account (writes users.json, which is git-ignored)
python -m sentinelai.api         # open http://127.0.0.1:8000 and sign in
```
In a second terminal, from the same folder:
```
python demo.py                      # simulated brute-force attack
python demo_spray.py                # slow password spraying
python ingest_log.py samples/auth.log
python -m unittest discover -s tests
```
The dashboard also has a **Simulate an attack** button.

**Optional AI provider.** Settings are read from environment variables, not from a `.env` file. For example, in PowerShell:
```
$env:SENTINELAI_LLM_API_KEY="your-key"
$env:SENTINELAI_LLM_BASE_URL="https://your-provider/v1"
$env:SENTINELAI_LLM_MODEL="your-model"
```
Alert details are sent to that provider, so use demo data only. Never commit keys.
This path has been tested with a fake provider only.

## Layout
```
sentinelai/        server code (api, auth, pipeline, rules, ml, incidents, scanner, guardian, investigate, ...)
sentinelai/static/ dashboard (HTML, JS, CSS, bundled Cytoscape, icons and fonts)
tests/             automated tests (unittest)
docs/              Website Guardian plan and database schema
samples/           sample auth.log
```
Data is stored in a local SQLite file (`sentinelai.db`) with numbered migrations. The test suite currently has 126 tests;
see `TEST_REPORT.md` and `DEVELOPMENT_STATUS.md` for what has and has not been verified.

## Limitations
- Local use only: plain HTTP, one user, sessions kept in memory.
- Log import detects failed SSH passwords only; repeated-message lines count once.
- The threat feed uses reserved example IPs, not live intelligence.
- The ML model is trained on synthetic data; real-world accuracy is unknown.
- The website scanner is passive. It does not test for flaws such as SQL injection, so a good grade does not mean a site is safe.
- Website Guardian has no scheduler, configuration baselines, drift detection, email alerts or remediation workflow yet.
- Ownership verification uses a file on the site. DNS TXT verification is not implemented.
- Only scan websites you own or have permission to test.

## Roadmap
- [ ] Guardian: baselines, configuration drift, findings lifecycle, scheduler, notifications, remediation tracking
- [ ] User management and roles, HTTPS deployment, Docker
- [ ] Plain-English threat hunting with a restricted query schema
- [ ] Rule generator with approval and replay testing
- [ ] Test the AI provider path against a real service

## Responsible use
For education, defensive research and authorised testing. Use synthetic data for demos, never upload real credentials or logs,
and review findings before acting on them.

## Third-party software
Cytoscape.js (MIT), Lucide icons (ISC) and Inter (SIL OFL), bundled locally. See `THIRD_PARTY_NOTICES.md`.

## Author
Udishi, B.Tech Information Technology. Interested in AI, machine learning, cybersecurity and software engineering.
