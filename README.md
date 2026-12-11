# SentinelAI

A small security monitoring prototype in Python (standard library only), built with AI assistance as a learning project.

## What works
- Event API (API key) and Linux `auth.log` import for failed SSH passwords
- Rule-based and brute-force detection (5 failures in 5 minutes per IP)
- Risk scoring, sample threat-intel feed, MITRE ATT&CK labels, incident grouping, reports
- Dashboard with login (scrypt hashes, HttpOnly cookie, lockout)

## Run
    python -m sentinelai.auth      # create your account once
    python -m sentinelai.api       # http://127.0.0.1:8000
    python demo.py                 # simulated attack (second terminal)
    python ingest_log.py samples/auth.log
    python -m unittest discover -s tests

## Limitations
- Local use only: plain HTTP, one user, in-memory sessions
- Log import reads only failed SSH password lines for detection; "message repeated" lines count once
- Timestamps without a year or zone are assumed recent and in this computer's zone
- The threat feed uses reserved example IPs, not live data
- Anomaly detection and LLM explanation modules exist but are not connected to the app

## Website scanner
Passive checks of HTTPS, certificate, security headers and cookies, with a fix for each finding.
It blocks internal addresses (SSRF protection). It does not test application flaws such as SQL injection,
so a good grade does not mean a site is safe. Scan only sites you own or may test.

## Machine learning and AI
- Isolation Forest (written from scratch) flags unusual login sources, such as slow password spraying
  that the 5-in-5-minutes rule misses. It is trained on **synthetic** normal behaviour, so real-world accuracy is unknown.
- "Explain" uses an offline template unless `SENTINELAI_LLM_API_KEY` is set (OpenAI-compatible server,
  with `SENTINELAI_LLM_BASE_URL` and `SENTINELAI_LLM_MODEL`). Alert data is then sent to that server.
