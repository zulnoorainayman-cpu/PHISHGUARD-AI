
# PHISHGUARD AI

## AI-Based Phishing and Website Clone Detection System

PHISHGUARD AI is a hybrid cybersecurity investigation platform designed to assess potentially phishing and brand-imitating websites using URL analysis, machine learning, brand intelligence, redirect-chain inspection, and website content comparison.

## Features

- Automatic URL-based website assessment.
- Reference-based website comparison.
- Random Forest phishing URL-risk assessment.
- Known-brand identification and lookalike-domain detection.
- Redirect-chain inspection.
- HTTPS and SSL certificate information.
- Website metadata and HTML structure comparison.
- Login form inspection when page retrieval succeeds.
- Explainable investigation evidence.
- Scan history with search and classification filters.
- View and delete previous investigations.
- PDF and CSV report generation.
- Dashboard statistics and ML status.

## Detection Classifications

1. Potentially Original
2. Potentially Cloned
3. Suspected Brand Misuse
4. Suspicious
5. Inconclusive

These classifications are investigative assessments, not definitive proof of malicious activity.

## Detection Modes

### 1. Automatic Detection

Enter only the website URL.

The system evaluates URL characteristics, known-brand similarity, machine-learning risk indicators, and redirect information.

The built-in brand catalogue includes:

- PayPal
- Google
- Microsoft
- Amazon
- Apple
- Facebook
- Instagram
- Netflix
- WhatsApp
- Adobe

### 2. Reference-Based Detection

Enter the suspicious website URL and a trusted official reference URL.

The system compares available website information, including page titles, metadata, HTML structure, and hostname similarity.

## Technology Stack

- Python
- Flask
- HTML
- CSS
- JavaScript
- Scikit-learn
- Random Forest
- Pandas
- NumPy
- SQLite
- ReportLab
- Requests

## Machine Learning

PHISHGUARD AI uses a trained Random Forest model to estimate phishing-like URL patterns using URL-derived features.

The ML assessment is supplementary evidence. It does not independently prove that a website is fraudulent or visually cloned.

## Redirect Intelligence

The system inspects HTTP redirect chains when website retrieval succeeds.

It records redirect destinations, cross-domain transitions, and HTTPS-to-HTTP downgrades.

Redirect indicators are supporting evidence and do not independently establish maliciousness.

## Installation on Windows

1. Install Python 3.10 or newer.
2. Open the project directory.
3. Create a virtual environment:

   `python -m venv .venv`

4. Activate it:

   `.venv\Scripts\activate`

5. Install dependencies:

   `pip install -r requirements.txt`

6. Start the application:

   `python backend/app.py`

7. Open:

   `http://127.0.0.1:5000`

## Testing

Run the automated tests:

`python -m pytest -v`

## Deployment

The application can be deployed as a Python Flask web service.

Build command:

`pip install -r requirements.txt`

Start command:

`python backend/app.py`

The Flask application reads the deployment platform's PORT environment variable and listens on all interfaces.

## Security Safeguards

- Only HTTP and HTTPS URLs are accepted.
- Private and local network addresses are blocked by backend validation.
- Page retrieval uses configured timeouts and response-size limits.
- Credentials are never requested or submitted.

## Limitations

- URL similarity does not prove that a website is a clone.
- The brand catalogue is limited.
- Website content comparison depends on successful page retrieval.
- Screenshot-based visual clone comparison is not implemented.
- The ML model estimates URL-based phishing risk, not confirmed fraud.
- Redirect analysis may be incomplete when a website cannot be reached.
- HTTPS does not guarantee that a website is legitimate.
- Free hosting storage may be temporary; important reports should be backed up.

## Project Purpose

PHISHGUARD AI demonstrates how machine learning, website analysis, and cybersecurity techniques can be combined into an explainable website investigation platform.

**Project:** PHISHGUARD AI  
**Category:** Cybersecurity and Machine Learning
