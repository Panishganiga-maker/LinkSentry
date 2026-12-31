# LinkSentry – Smart Link & Scam Context Analyzer

## 1. Problem Statement

People receive website links through SMS, email, messaging applications and QR codes. Some links may be designed to steal personal information, passwords or account details.

It can be difficult for users to identify suspicious links just by looking at them.

LinkSentry is an AI-assisted security prototype that analyzes website URLs and their message context to identify suspicious patterns and provide an explainable risk report.

## 2. Proposed Solution

LinkSentry combines multiple analysis techniques to examine a submitted link before the user decides whether to trust it.

The application provides:

- URL analysis using rule-based checks.
- Machine-learning-based phishing-like URL detection.
- Message analysis for scam-related language and urgency.
- Brand impersonation detection.
- Message and URL consistency checking.
- Domain, DNS and HTTPS information.
- Public threat-intelligence feed checking.
- QR code scanning and URL extraction.
- Local scan history and statistics.

The application does not automatically open submitted URLs.

## 3. Technical Approach

LinkSentry uses multiple independent analysis modules.

### URL Analysis

Checks for suspicious URL characteristics, including:
- Missing HTTPS.
- IP addresses used as hostnames.
- Unusually long URLs.
- Suspicious keywords.
- Unusual hostname structures.
- Suspicious URL characters.

### Machine Learning Detection

Uses the trained V7 logistic regression model with 29 URL features.

The model produces a phishing-like score and compares it against its configured threshold of 0.74.

A model warning contributes to the overall risk assessment, but it is not treated as confirmed proof of phishing.

### Message Analysis

Analyzes the message accompanying a URL for suspicious language, urgency and requests for sensitive information.

### Brand and Consistency Analysis

Checks supported brand names and looks for possible brand impersonation or inconsistencies between the message and the linked website.

### Domain Intelligence

Checks:
- DNS resolution.
- HTTPS availability.
- SSL certificate verification.
- HTTPS connection status.

A successful DNS or HTTPS check does not prove that a website is legitimate.

### Threat Intelligence

Checks submitted URLs against configured public threat feeds:
- OpenPhish
- Phishunt
- DigitalSide URLs
- DigitalSide Domains

Feed results are cached locally. Some sources may occasionally be unavailable.

### QR Code Scanner

Uses OpenCV and image processing to extract QR code content. Recognized web URLs can then be analyzed by LinkSentry.

### Risk Report and History

Combines the available analysis results into an explainable risk report.

The application provides four risk levels:
- Low Risk
- Moderate Risk
- High Risk
- Very High Risk

Scan history and statistics are stored using SQLite.

## 4. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Streamlit | User interface |
| NumPy | Numerical machine-learning calculations |
| Joblib | Loading the trained model |
| tldextract | Domain extraction |
| OpenCV | QR code scanning |
| Pillow | Image processing |
| SQLite | Scan history storage |
| Pytest | Automated testing |
| GitHub Actions | Automated test execution |

## 5. Project Structure

```text
LinkSentry/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── core/
│   ├── url_scanner.py
│   ├── ml_detector.py
│   ├── message_analyzer.py
│   ├── brand_detector.py
│   ├── consistency_checker.py
│   ├── domain_intelligence.py
│   ├── threat_intelligence.py
│   └── risk_engine.py
│
├── models/
│   └── url_model_v7.joblib
│
├── utils/
│   ├── qr_scanner.py
│   └── database.py
│
├── tests/
│   ├── test_url_scanner.py
│   ├── test_risk_engine.py
│   ├── test_brand_detector.py
│   ├── test_message_analyzer.py
│   ├── test_consistency_checker.py
│   ├── test_database.py
│   └── test_qr_scanner.py
│
├── screenshots/
│
└── .github/
    └── workflows/
        └── tests.yml
## 6. Installation and Execution

### Requirements
- Python 3.14
- pip
- Internet connection for live threat intelligence and domain checks

### Install

```powershell
git clone YOUR_PUBLIC_GITHUB_REPOSITORY_URL
cd LinkSentry
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### Run LinkSentry

```powershell
python -m streamlit run app.py
```

Open the local address displayed by Streamlit in your browser.

## 7. Automated Testing

LinkSentry includes 31 automated tests.

Run locally:

```powershell
python -m pytest -v
```

Tests cover URL scanning, message analysis, brand detection, consistency checking, risk calculation, QR scanning and database operations.

GitHub Actions is configured in `.github/workflows/tests.yml` to run tests on pushes and pull requests.

## 8. Model Evaluation and Limitations

V7 held-out PhiUSIIL test results:

| Metric | Result |
|---|---:|
| Precision | 98.60% |
| Recall | 55.30% |
| Specificity | 99.38% |
| F1 Score | 70.86% |

CompPhish held-out legitimate-labelled URLs had a 10.81% false-positive rate.

These results are dataset-specific. The model can miss phishing URLs and incorrectly flag legitimate-labelled URLs.

LinkSentry is an educational security prototype, not a guarantee of website safety.

## 9. Screenshots and Demonstration

### Main Interface
![LinkSentry Home](screenshots/home.png)

### Legitimate URL Analysis
![Legitimate URL Analysis](screenshots/legitimate-scan.png)

### Suspicious URL Analysis
![Suspicious URL Analysis](screenshots/suspicious-scan.png)

### QR Scanner
![LinkSentry QR Scanner](screenshots/qr-scanner.png)

### History and Statistics
![LinkSentry History and Statistics](screenshots/history.png)

A working demonstration video and deployment link will be provided as part of the final project submission.

## 10. Future Scope

- Improve detection of previously unseen phishing URLs.
- Reduce false positives.
- Expand brand coverage.
- Improve threat-feed availability.
- Improve detection of new URL patterns.

## 11. Project Information

**Project:** LinkSentry – Smart Link & Scam Context Analyzer

**Challenge:** SOSC Recruitment Round 3 – Challenge 3 (Open Innovation)

**Project type:** Independent student software project
