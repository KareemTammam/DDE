import io
import json
import os
from typing import Dict, List

import pandas as pd
import streamlit as st

from ingest import load_full_dataframe, read_tabular_file
from model import load_model
from report import (
    build_report,
    dataframe_to_csv_bytes,
    dataframe_to_excel_bytes,
    findings_to_csv_bytes,
    redact_dataframe,
    report_to_json,
    summarize_findings_for_display,
)
from scanner import scan_tables

st.set_page_config(
    page_title="PII Leak Scanner",
    page_icon="🛡️",
    layout="wide",
)

# -----------------------------
# Styling
# -----------------------------
st.markdown(
    """
    <style>
    .block-container {padding-top: 1.5rem; padding-bottom: 2rem;}
    .risk-high {background:#ffe5e5;color:#b30000;padding:4px 10px;border-radius:999px;font-weight:700;display:inline-block;}
    .risk-medium {background:#fff3cd;color:#8a5a00;padding:4px 10px;border-radius:999px;font-weight:700;display:inline-block;}
    .risk-low {background:#e8f4ff;color:#0b5ea8;padding:4px 10px;border-radius:999px;font-weight:700;display:inline-block;}
    .risk-safe {background:#e9f8ee;color:#1e7a3b;padding:4px 10px;border-radius:999px;font-weight:700;display:inline-block;}
    .muted {color:#666;font-size:0.92rem;}
    .small-note {color:#666;font-size:0.85rem;}
    </style>
    """,
    unsafe_allow_html=True,
)


def risk_badge(level: str) -> str:
    cls = {
        "High": "risk-high",
        "Medium": "risk-medium",
        "Low": "risk-low",
        "Safe": "risk-safe",
    }.get(level, "risk-low")
    return f'<span class="{cls}">{level}</span>'


@st.cache_resource
def get_model():
    return load_model()


def _bytesio_copy(uploaded_file) -> io.BytesIO:
    # Streamlit UploadedFile is file-like but we need to re-read multiple times
    data = uploaded_file.getvalue()
    return io.BytesIO(data)


def main():
    st.title("🛡️ PII Leak Scanner")
    st.caption(
        "Scan CSV/Excel files for leaked PII and secrets (emails, phones, IDs, cards, API keys) before sharing. "
        "Deterministic rules + ML column classifier. Examples are shown masked only."
    )

    with st.sidebar:
        st.header("Scan Settings")
        max_rows = st.slider("Max rows to read per sheet", 200, 20000, 5000, step=100)
        sample_per_col = st.slider("Sample values per column", 50, 1000, 200, step=50)
        st.divider()
        st.header("Redaction / Export")
        redact_mode = st.radio("Redaction mode", ["Mask (recommended)", "Hash (SHA-256 + salt)"], index=0)
        salt = st.text_input("Salt (for hash mode)", value="pii-leak-scanner")
        st.divider()
        st.markdown('<p class="small-note">Tip: run this locally for sensitive files. On hosted deployments, avoid uploading confidential data.</p>', unsafe_allow_html=True)

    model = get_model()
    model_status = "Loaded trained model" if model.is_loaded else "No trained model found (using heuristic fallback). Run `python train.py` to train."
    st.info(f"Model status: {model_status}")

    uploaded = st.file_uploader(
        "Upload a CSV or Excel file",
        type=["csv", "tsv", "xlsx", "xls"],
        accept_multiple_files=False,
    )

    if not uploaded:
        st.markdown("### What it detects")
        c1, c2, c3 = st.columns(3)
        with c1:
            st.markdown("- Email addresses\n- Phone numbers (incl. Egyptian formats)\n- Names / addresses (via ML)")
        with c2:
            st.markdown("- Egyptian national IDs\n- Credit card numbers (Luhn validated)\n- IBAN / US SSN")
        with c3:
            st.markdown("- API keys / tokens / secrets\n- Private keys / JWTs\n- IPv4 addresses")
        st.markdown("---")
        st.markdown("#### Try it quickly")
        st.markdown("Upload a file to see a risk score, per-column findings, masked examples, and a redacted export.")
        return

    # Read and scan
    file_bytes = _bytesio_copy(uploaded)
    try:
        tables = read_tabular_file(file_bytes, uploaded.name, max_rows=max_rows, sample_per_column=sample_per_col)
    except Exception as e:
        st.error(f"Failed to read file: {e}")
        return

    with st.spinner("Scanning for PII and secrets..."):
        results = scan_tables(tables, model=model)

    report = build_report(results, source_name=uploaded.name)

    # Overall summary
    st.subheader("Scan Summary")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Overall risk", f"{report['overall_risk_score']}/100", report["overall_risk_level"])
    m2.metric("Tables scanned", report["tables_scanned"])
    m3.metric("Columns scanned", report["total_columns"])
    m4.metric("PII columns flagged", report["total_pii_columns"])

    # Per table results
    for res in results:
        st.markdown("---")
        header_cols = st.columns([3, 1, 1, 1])
        with header_cols[0]:
            st.markdown(f"### {res.table_name}")
            st.markdown(f'<span class="muted">Rows scanned: {res.row_count} · Columns: {res.column_count}</span>', unsafe_allow_html=True)
        with header_cols[1]:
            st.markdown("**Risk score**")
            st.markdown(f"## {res.risk_score}/100")
        with header_cols[2]:
            st.markdown("**Risk level**")
            st.markdown(risk_badge(res.risk_level), unsafe_allow_html=True)
        with header_cols[3]:
            st.markdown("**PII columns**")
            st.markdown(f"## {len(res.pii_columns)}")

        # Findings table
        display_rows = summarize_findings_for_display(res)
        df_display = pd.DataFrame(display_rows)
        st.dataframe(df_display, use_container_width=True, hide_index=True)

        # Details expanders for PII columns
        pii_findings = [f for f in res.findings if f.is_pii]
        if pii_findings:
            with st.expander(f"Details for flagged columns ({len(pii_findings)})", expanded=False):
                for f in pii_findings:
                    st.markdown(f"**{f.column}** — {f.risk_level} ({f.confidence:.0%} confidence)")
                    st.write({
                        "Detected types": f.pii_types,
                        "Model probability": round(f.model_probability, 4),
                        "Signals": f.model_signals,
                        "Recommendation": f.recommendation,
                        "Masked examples": f.examples_masked,
                    })
        else:
            st.success("No PII columns detected in this table based on current rules/model.")

        # Exports
        st.markdown("#### Export")
        export_cols = st.columns(4)

        # Findings CSV
        with export_cols[0]:
            st.download_button(
                label="Download findings (CSV)",
                data=findings_to_csv_bytes(res),
                file_name=f"{_safe_name(res.table_name)}_findings.csv",
                mime="text/csv",
                key=f"findings_{res.table_name}",
            )

        # JSON report (per file, but include once is enough; we provide per table too)
        with export_cols[1]:
            st.download_button(
                label="Download report (JSON)",
                data=report_to_json(report),
                file_name=f"{_safe_name(uploaded.name)}_report.json",
                mime="application/json",
                key=f"report_{res.table_name}",
            )

        # Redacted export
        with export_cols[2]:
            if st.button("Prepare redacted file", key=f"prep_{res.table_name}"):
                st.session_state[f"redact_ready_{res.table_name}"] = True

        with export_cols[3]:
            if st.session_state.get(f"redact_ready_{res.table_name}"):
                redacted_bytes, redacted_name, mime = _build_redacted_export(
                    uploaded=uploaded,
                    res=res,
                    redact_mode=redact_mode,
                    salt=salt,
                )
                if redacted_bytes is not None:
                    st.download_button(
                        label=f"Download redacted ({'hash' if redact_mode.startswith('Hash') else 'masked'})",
                        data=redacted_bytes,
                        file_name=redacted_name,
                        mime=mime,
                        key=f"dl_redacted_{res.table_name}",
                    )

    st.markdown("---")
    with st.expander("How risk is calculated"):
        st.markdown(
            """
- **Rules layer (deterministic):** detects emails, phone numbers (including Egyptian formats), Egyptian national IDs, credit cards (Luhn-validated), IBANs, SSNs, IPv4s, and common API keys/tokens/secrets.
- **ML layer (column-level):** uses column name patterns and value statistics (match ratios, length, uniqueness, entropy, character composition) to flag likely PII even when column names are generic.
- **Risk score (0-100):** driven by the highest-risk column plus breadth (how many PII columns were found). High-sensitivity types (secrets/cards/national IDs/IBAN/SSN) floor the score to High.
- **Safety:** the UI shows masked examples only; raw values are not displayed.
            """
        )

    with st.expander("Notes / limitations"):
        st.markdown(
            """
- This tool reduces leak risk but **cannot guarantee 100% detection**.
- Names/addresses without clear patterns may be missed by rules and rely on the ML/heuristic layer; review results manually.
- For very large files, the scanner reads a capped sample (configurable in the sidebar) for performance.
- For maximum privacy, run locally instead of uploading sensitive files to a hosted app.
            """
        )


def _safe_name(name: str) -> str:
    keep = []
    for ch in name:
        if ch.isalnum() or ch in ("-", "_", "."):
            keep.append(ch)
        else:
            keep.append("_")
    out = "".join(keep).strip("_")
    return out[:80] or "file"


def _build_redacted_export(uploaded, res, redact_mode: str, salt: str):
    """Build a redacted file for a scanned table."""
    # Map column -> rule names for masking
    pii_map: Dict[str, List[str]] = {}
    for f in res.findings:
        if f.is_pii:
            pii_map[f.column] = f.pii_types if f.pii_types else ["possible_pii"]

    if not pii_map:
        st.info("No PII columns to redact for this table.")
        return None, None, None

    mode = "hash" if redact_mode.startswith("Hash") else "mask"

    # Load full data for the specific sheet
    buf = _bytesio_copy(uploaded)
    try:
        df = load_full_dataframe(buf, uploaded.name, sheet_name=res.sheet_name)
    except Exception as e:
        st.error(f"Could not load full data for redaction: {e}")
        return None, None, None

    redacted = redact_dataframe(df, pii_map, mode=mode, salt=salt or "pii-leak-scanner")

    # Export as CSV (safe default). If original was Excel, also fine to offer CSV.
    out_name = f"{_safe_name(res.table_name)}_redacted.csv"
    data = dataframe_to_csv_bytes(redacted)
    return data, out_name, "text/csv"


if __name__ == "__main__":
    main()
