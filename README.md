# PhishGuard: AI & Explainable Phishing Intelligence

PhishGuard is an explainable, heuristic and probabilistic phishing analysis service and SOC analyst dashboard. Upload a suspicious `.eml` or `.txt` email, a text-based `.pdf`, a `.docx` Word document, or a `.jpg`/`.jpeg`/`.png` image to receive an immediate risk score (0–100), with every score point attributed to observable threat indicators and forensic evidence. You can also paste raw RFC 822 email text.

---

## Architecture & How It Works

```
.eml / .txt ─► email parser ─┐
.pdf / .docx ─► text extract ├─► analyzers ─► Collector ─► Noisy-OR Scoring ─► JSON / Web Dashboard
.jpg / .png ─► browser OCR ──┘
                               ├─ headers and attachments (emails only)
                               ├─ URLs
                               └─ language
```

### The Explainability Formula (Noisy-OR)
Unlike opaque black-box machine learning models, PhishGuard calculates threat probability via the **Noisy-OR model**:

$$\text{Total Risk Score } S = 1 - \prod_{i=1}^n (1 - w_i)$$

Each indicator's individual mathematical contribution is calculated by:

$$\text{Contribution}_i = S_{\text{total}} - S_{\text{without } i}$$

This guarantees that every percentage point contributing to the verdict is explainable and verifiable.

---

## Categorical Verdicts

| Verdict | Risk Score | Recommended Operational Action |
| :--- | :--- | :--- |
| **Likely Phishing** | $70 - 100$ | Quarantine message immediately. Search mail store and block IOCs on firewall/proxy. |
| **Suspicious** | $35 - 69$ | Hold for SOC analyst review. Alert recipient not to interact with links or attachments. |
| **Low Risk** | $0 - 34$ | Normal delivery with routine ambient monitoring. |

---

## 4 Threat Pillars & Indicator Catalogue

PhishGuard evaluates messages across 4 core vectors encompassing **23 explainable rules**:

1. **Email Headers & Authentication**
   - SPF Fail (`AUTH_SPF_FAIL`) & Softfail (`AUTH_SPF_SOFTFAIL`)
   - DKIM Cryptographic Failure (`AUTH_DKIM_FAIL`)
   - DMARC Policy Rejection (`AUTH_DMARC_FAIL`)
   - Missing Authentication (`AUTH_MISSING`)
   - Reply-To Domain Divergence (`REPLYTO_MISMATCH`)
   - Return-Path Divergence (`RETURNPATH_MISMATCH`)
   - Brand Display Name Impersonation (`DISPLAY_NAME_SPOOF`)

2. **Links & Hostnames**
   - Raw IP Host Destination (`URL_IP_HOST`)
   - Deceptive Userinfo `@` in URL (`URL_USERINFO`)
   - Unicode IDN Homograph Lookalike Attacks (`URL_HOMOGRAPH`)
   - Brand Spoofing in Subdomain / Host (`URL_BRAND_IN_HOST`)
   - Levenshtein Typosquatting (`URL_TYPOSQUAT`)
   - Link Text vs Target Anchor Mismatch (`URL_LINK_TEXT_MISMATCH`)
   - Concealing URL Shorteners (`URL_SHORTENER`)
   - High-Risk Top-Level Domains (`URL_SUSPICIOUS_TLD`)

3. **Linguistic & Social Engineering Lures**
   - Artificial Urgency & Account Threat Cues (`LANG_URGENCY`)
   - Credential Harvesting / Verification Demands (`LANG_CREDENTIAL_REQUEST`)
   - Business Email Compromise / Wire Transfer Redirection (`LANG_PAYMENT_CHANGE`)
   - Executive & Authority Impersonation (`LANG_AUTHORITY_IMPERSONATION`)
   - Legal Penalty Threats (`LANG_THREAT`)
   - Secrecy & Out-of-Band Restrictions (`LANG_SECRECY`)
   - Impersonal / Generic Greetings (`LANG_GENERIC_GREETING`)
   - Classic Phishing Lure Combination (`LANG_LURE_COMBO`)

4. **Attachments & Payloads**
   - Executable & Script Extensions (`ATTACH_EXECUTABLE`: `.exe`, `.bat`, `.ps1`, `.js`, etc.)
   - Macro-Enabled Office Documents (`ATTACH_MACRO_OFFICE`: `.docm`, `.xlsm`, `.dotm`, etc.)

---

## Running the Web Application

### Prerequisites
- Python 3.12 or newer
- Dependencies listed in `requirements.txt`

### Quick Start

```bash
cd "C:\Download\AI PHISING DETETCTION"
python main.py
```
*Or using Uvicorn directly:*
```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open your browser to:
- **Interactive SOC Dashboard**: [http://127.0.0.1:8000/](http://127.0.0.1:8000/)
- **Interactive Swagger / OpenAPI Docs**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- **Health Check Endpoint**: [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)

### Public Deployment on Vercel

This project is configured to deploy seamlessly on **Vercel** as a Python Serverless Function using `vercel.json` and `api/index.py`.

#### Method 1: Automatic Deployment via GitHub (Recommended)
1. Push this repository to your GitHub:
   ```bash
   git remote add origin https://github.com/yeswanthkaturi02/AI-Phising-emaill-analyzer.git
   git add .
   git commit -m "feat: PhishGuard AI phishing analyzer with Vercel deployment support"
   git branch -M main
   git push -u origin main
   ```
2. Go to the [Vercel Dashboard](https://vercel.com/dashboard) and click **"Add New..."** → **"Project"**.
3. Import your GitHub repository (`yeswanthkaturi02/AI-Phising-emaill-analyzer`).
4. Keep the default settings (Vercel automatically detects `vercel.json` and `requirements.txt`).
5. Click **Deploy**. Vercel will build and assign you a live production URL (e.g., `https://phishguard-app.vercel.app`).

#### Method 2: Deploy directly via Vercel CLI
```bash
vercel --prod
```

---

## Web Application Features

- **Dual Input Modes**:
  - Drag-and-drop upload for `.eml`/`.txt`, text-based `.pdf`, `.docx`, and `.jpg`/`.jpeg`/`.png` files (10 MB maximum).
  - PDF and Word document text and links are extracted for phishing indicator analysis. English image OCR runs in the browser; the image itself is not sent to the API.
  - Scanned/image-only PDFs, legacy `.doc` Word files, and Outlook `.msg` files are not supported. Image OCR and its language data require an internet connection.
  - Raw RFC 822 email text paste with character counters and format hints.
- **1-Click Preloaded Attack Scenarios**:
  - *PayPal Phish*: High threat credential harvester with SPF/DMARC fail, homograph/IP link, urgency.
  - *CEO Fraud (BEC)*: Business email compromise impersonating executive management for wire transfer.
  - *DHL Macro Delivery*: Fake logistics notice bearing a `.xlsm` macro attachment.
  - *Benign Corporate Sync*: Clean, authenticated internal team meeting invitation.
- **Executive Threat Dossier**:
  - PhishGuard SVG logo used in the navigation header and browser favicon.
  - Animated SVG radial risk gauge (0 to 100).
  - Dynamic verdict badge with glowing severity indicators.
  - Envelope metadata dossier (Subject, From, Display Name, Reply-To, Recipient, Timestamp).
- **Incident Response & Defense Tools**:
  - Step-by-step SOC Incident Response Playbook.
  - Extracted Indicators of Compromise (IOCs) with 1-click **Defanged (hxxp / [.])** format export for SIEM/EDR ingest.
  - Export Full Analysis Report as formatted JSON or Copy Markdown SOC Summary.
- **Interactive Rulebook Modal**:
  - Searchable catalog of all 23 detection rules, categories, descriptions, and weights.
- **Raw Email Inspector**:
  - Sanitized body text preview, hyperlink extraction table, and attachment list.

---

## Running the Automated Test Suite

```bash
python -m pytest -q
```
