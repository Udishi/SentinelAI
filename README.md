# 🛡️ SentinelAI
### Intelligent Security Monitoring & Threat Investigation Platform

**SentinelAI** is a Python-based security monitoring prototype designed to identify suspicious activity, detect authentication attacks, assess security risks and support incident investigation.

It combines rule-based threat detection, security event ingestion, anomaly detection research and AI-assisted security explanations in one developing project.

The project focuses on making security monitoring more understandable, explainable and accessible through practical cybersecurity engineering.

---

## 🚀 Key Features

### 1. Security Event Monitoring
- Event ingestion through an API protected by an API key.
- Linux `auth.log` ingestion.
- Extraction of failed SSH authentication attempts.
- Security event processing and analysis.

### 2. Threat Detection
- Rule-based suspicious activity detection.
- Brute-force detection using a threshold of 5 failed attempts within 5 minutes per IP.
- Risk scoring for suspicious events.
- MITRE ATT&CK technique labels.
- Incident grouping and report generation.

### 3. Security Dashboard
- Login-protected monitoring dashboard.
- Password hashing using scrypt.
- HttpOnly authentication cookies.
- Account lockout protection.
- Security event and incident visibility.

### 4. Website Security Scanner
A passive website security assessment module that checks:

- HTTPS availability.
- SSL/TLS certificate information.
- HTTP security headers.
- Cookie security attributes.
- Potential security configuration weaknesses.

Includes remediation suggestions for identified findings and SSRF protections against internal network addresses.

### 5. Machine Learning Anomaly Detection
- Isolation Forest implementation written from scratch.
- Identifies unusual login-source behaviour.
- Explores detection of slow password-spraying patterns that simple threshold-based rules may miss.
- Uses synthetic normal behaviour for initial training.

Real-world detection accuracy has not yet been established.

### 6. AI-Assisted Incident Explanation
- Supports configurable OpenAI-compatible LLM endpoints.
- Uses environment variables for API configuration.
- Provides an offline template-based explanation when an LLM API key is not configured.

**Note:** The anomaly detection and LLM explanation modules currently exist independently and are not fully integrated into the application.

---

## 🏗️ Project Overview

SentinelAI currently follows a Python-based modular structure.

```text
SentinelAI/
│
├── .github/
│
├── sentinelai/
│   ├── auth.py
│   └── api.py
│
├── tests/
│
├── demo.py
├── demo_spray.py
├── ingest_log.py
│
├── .env.example
├── .gitignore
├── DEVELOPMENT_STATUS.md
├── README.md
└── package-lock.json
```

---

## ⚙️ Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Backend | Python Event API |
| Security | API Keys, scrypt, HttpOnly Cookies |
| Detection | Rule-Based Detection |
| Machine Learning | Isolation Forest |
| AI Integration | OpenAI-Compatible LLM API |
| Threat Intelligence | Sample Threat Intelligence Feed |
| Security Standards | MITRE ATT&CK |
| Testing | Python unittest |

The current monitoring prototype primarily uses Python's standard library.

---

## 💻 Getting Started

### Prerequisites

- Python 3
- Git
- Windows, Linux or macOS

### 1. Clone the repository

```bash
git clone https://github.com/Udishi/SentinelAI.git
```

### 2. Navigate to the project

```bash
cd SentinelAI
```

### 3. Create your account

```bash
python -m sentinelai.auth
```

### 4. Start the API

Open a terminal and execute:

```bash
python -m sentinelai.api
```

The local API runs at:

```text
http://127.0.0.1:8000
```

### 5. Run the simulated attack

Open another terminal in the project directory:

```bash
python demo.py
```

### 6. Import Linux authentication logs

```bash
python ingest_log.py samples/auth.log
```

### 7. Run the test suite

```bash
python -m unittest discover -s tests
```

---

## 🧠 Machine Learning & AI Configuration

The LLM explanation module supports configurable OpenAI-compatible endpoints.

Configure the following environment variables when using an external LLM provider:

```env
SENTINELAI_LLM_API_KEY=your_api_key
SENTINELAI_LLM_BASE_URL=your_provider_endpoint
SENTINELAI_LLM_MODEL=your_model_name
```

Keep actual credentials in your local `.env` file. Never commit API keys, passwords or private configuration files to GitHub.

Without an API key, the application uses its offline explanation template.

---

## 🔍 Security Considerations & Limitations

SentinelAI is an educational security monitoring prototype and is not currently intended for production SOC deployment.

Known limitations:

- Designed primarily for local use.
- Uses plain HTTP locally rather than production HTTPS.
- Supports one user.
- Sessions are stored in memory.
- Log ingestion currently focuses on failed SSH password authentication.
- Repeated authentication log messages are counted once.
- Timestamps without a year or timezone are interpreted using the computer's local timezone and assumed recent.
- Threat intelligence currently uses reserved example IP addresses rather than live threat intelligence.
- Machine learning accuracy has not been validated against real-world datasets.
- ML anomaly detection and LLM explanation modules are not fully connected to the main application.

The website scanner performs passive security configuration checks. It does not establish whether a website is completely secure or test application vulnerabilities such as SQL injection.

Only scan websites you own or have explicit permission to assess.

---

## 🗺️ Development Roadmap

The following are development goals, not claims of completed functionality.

- [ ] Integrate machine learning detection into the main monitoring pipeline.
- [ ] Improve anomaly detection using richer behavioural features.
- [ ] Integrate LLM-powered incident investigation.
- [ ] Add evidence-grounded AI explanations.
- [ ] Introduce advanced incident correlation.
- [ ] Expand security event ingestion.
- [ ] Improve dashboard visualisation and analytics.
- [ ] Add comprehensive automated security tests.
- [ ] Improve authentication and session management.
- [ ] Add Docker-based deployment.

---

## 🧪 Testing

Run the existing automated test suite:

```bash
python -m unittest discover -s tests
```

Additional testing will be added as the application develops.

---

## 🔐 Responsible Use

SentinelAI is intended for educational purposes, defensive security research and authorised security testing.

- Use synthetic data for demonstrations.
- Never upload sensitive authentication logs or credentials.
- Do not scan systems without permission.
- Review security findings before taking action.

---

## 👩‍💻 Author

**Udishi**

B.Tech – Information Technology

Interested in Artificial Intelligence, Machine Learning, Cybersecurity and Software Engineering.

---

⭐ If you find this project interesting, consider starring the repository.

**Repository:** https://github.com/Udishi/SentinelAI