# PII Leak Scanner

A Streamlit app that scans CSV/Excel files for leaked PII and secrets before sharing.

## What it detects
- Email addresses
- Phone numbers (international + Egyptian formats like 010/011/012/015 and +20)
- Egyptian National IDs
- Credit card numbers (Luhn validated)
- IBANs and US SSNs
- API keys / tokens / secrets (AWS, GitHub, Stripe, JWT, generic high-entropy tokens, private keys)
- IPv4 addresses
- Possible PII columns via an ML column classifier (name + value patterns) even when column names are generic

## How it works (architecture)
- ingest.py — reads CSV/Excel with pandas, samples columns safely (row cap) to handle large files.
- ules.py — deterministic regex/rule detectors + masking utilities (email/phone/card/ID/IBAN/secret).
- model.py — column-level ML features + inference (falls back to heuristics if no model file).
- 	rain.py — generates synthetic training data and trains a Logistic Regression model.
- scanner.py — combines rules + model, computes per-column findings and overall risk score (0-100).
- eport.py — builds JSON report and exports redacted CSV (mask or SHA-256 hash with salt).
- pp.py — Streamlit UI.

## Setup (local)
`ash
pip install -r requirements.txt
python train.py
streamlit run app.py
`

## Usage
1. Open the app.
2. Upload a .csv, .tsv, .xlsx, or .xls file.
3. Review the overall risk score and per-column findings.
4. (Optional) Export:
   - Findings CSV
   - JSON report
   - Redacted CSV (masked or hashed)

## Notes / safety
- The UI shows **masked examples only** (no raw PII values).
- Scanning uses a configurable row/sample cap for performance on large files.
- Detection is strong but not perfect. Always review before sharing sensitive data.
- For maximum privacy, run locally (avoid uploading confidential files to hosted services).

## Deploy (Streamlit Community Cloud)
1. Push this folder to a GitHub repo.
2. In Streamlit Community Cloud, create a new app pointing to pp.py.
3. Ensure equirements.txt is included. The included models/pii_column_model.joblib lets the app run without training on startup.
