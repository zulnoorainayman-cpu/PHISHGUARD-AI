# PHISHGUARD AI
Advanced Website Impersonation Intelligence Platform

PHISHGUARD AI investigates public websites for potential impersonation signals. It can compare a suspect website with a user-supplied trusted reference, record evidence in SQLite, and export PDF/CSV reports.

## Run on Windows
1. Install Python 3.10+ and enable Add Python to PATH.
2. Extract this folder.
3. Double-click `run_project.bat`.
4. Open http://127.0.0.1:5000. Keep the terminal window open while using the app.

## Current implementation status
- Website URL validation and public-page retrieval with configured timeout/size limits.
- Reference comparison using title, HTML tag structure, description, and hostname similarity.
- HTTPS/certificate information, external-link host extraction, SQLite history, deletion, and PDF/CSV exports.
- Flask API and modern light enterprise frontend.
- A trained Random Forest provides a supplementary phishing-URL risk estimate using 10 URL-derived features; model metrics and artifact are included.

## Important limitations
The current similarity comparison does not perform screenshot, logo, favicon, redirect-chain, WHOIS/domain-age, or external threat-feed analysis. A classification is an indicator, not a confirmed fraud determination. A valid HTTPS certificate does not establish that a website is genuine. Do not submit credentials to sites being investigated.

## Tests
Run `python -m pytest tests -v` from the project folder after installing requirements.


## Detection modes

1. **Reference-based detection:** enter the investigated website and the genuine website for the same brand.
2. **Automatic brand detection:** enter only the investigated website. The system checks a small, explicit built-in catalogue (PayPal, Google, Microsoft, Amazon, Apple, Facebook, Instagram, Netflix, WhatsApp and Adobe), selects a likely candidate using hostname similarity and page title/description terms, and compares against that catalogue entry's official URL.

Automatic brand identification is a heuristic starter feature, not a live threat-intelligence service. The catalogue is limited, page metadata can be copied, and its match score is not a probability. A result labelled **Suspected Brand Misuse** is an investigative signal, not proof of fraud. A lack of a match does not establish that a site is safe.


## Machine-learning model scope
The bundled PhiUSIIL model estimates phishing-like URL patterns. It does not independently detect visual website clones. Clone comparison and automatic brand identification remain separate evidence-based components. See `documentation/DATASET_DETAILS.md` for dataset labels, split strategy, metrics and limitations.


## Machine-learning model scope
The bundled PhiUSIIL model estimates phishing-like URL patterns. It does not independently detect visual website clones. Clone comparison and automatic brand identification remain separate evidence-based components. See `documentation/DATASET_DETAILS.md` for dataset labels, split strategy, metrics and limitations.

The dataset is stored as a ZIP archive under `machine_learning/datasets/` to keep the individual file small enough for GitHub web uploads. The training script reads the archive directly.
