import io
from typing import Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from ingest import load_full_dataframe, read_tabular_file
from model import load_model
from report import (
    build_report,
    dataframe_to_csv_bytes,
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
    initial_sidebar_state="expanded",
)

# -----------------------------
# Styling
# -----------------------------
st.markdown(
    """
    <style>
    .block-container {padding-top: 1.2rem; padding-bottom: 2rem; max-width: 1400px;}
    /* Hero */
    .hero {
        background: linear-gradient(135deg, #4F46E5 0%, #7C3AED 35%, #EC4899 100%);
        padding: 28px 28px 22px 28px;
        border-radius: 18px;
        color: white;
        box-shadow: 0 10px 30px rgba(0,0,0,0.25);
        margin-bottom: 18px;
        border: 1px solid rgba(255,255,255,0.12);
    }
    .hero h1 {margin: 0; font-size: 2.1rem; font-weight: 800; color: white;}
    .hero p {margin: 8px 0 0 0; font-size: 1.02rem; color: rgba(255,255,255,0.92);}
    .hero .chips {margin-top: 14px; display: flex; flex-wrap: wrap; gap: 8px;}
    .chip {
        background: rgba(255,255,255,0.16);
        border: 1px solid rgba(255,255,255,0.18);
        padding: 6px 10px;
        border-radius: 999px;
        font-size: 0.82rem;
        color: #fff;
        backdrop-filter: blur(4px);
    }

    /* Section title boxes */
    .section-box {
        background: linear-gradient(135deg, rgba(79,70,229,0.25) 0%, rgba(124,58,237,0.25) 50%, rgba(236,72,153,0.18) 100%);
        border: 1px solid rgba(124,58,237,0.35);
        padding: 14px 18px;
        border-radius: 14px;
        margin: 10px 0 14px 0;
        box-shadow: 0 6px 18px rgba(0,0,0,0.12);
    }
    .section-box h2, .section-box h3 {margin: 0; color: #F3F4F6;}
    .section-box .sub {color: #CBD5E1; font-size: 0.92rem; margin-top: 4px;}

    /* Metric cards */
    .metric-card {
        background: linear-gradient(180deg, rgba(30,41,59,0.95) 0%, rgba(15,23,42,0.95) 100%);
        border: 1px solid rgba(148,163,184,0.18);
        border-radius: 16px;
        padding: 16px 16px 14px 16px;
        box-shadow: 0 8px 20px rgba(0,0,0,0.18);
        min-height: 110px;
    }
    .metric-label {color: #94A3B8; font-size: 0.85rem; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.04em;}
    .metric-value {color: #F8FAFC; font-size: 1.9rem; font-weight: 800; line-height: 1.1;}
    .metric-delta {margin-top: 8px; font-size: 0.9rem; font-weight: 600;}

    /* Risk badges */
    .badge {padding: 5px 12px; border-radius: 999px; font-weight: 700; display: inline-block; font-size: 0.85rem;}
    .risk-high {background: rgba(239,68,68,0.18); color: #FCA5A5; border: 1px solid rgba(239,68,68,0.35);}
    .risk-medium {background: rgba(245,158,11,0.18); color: #FCD34D; border: 1px solid rgba(245,158,11,0.35);}
    .risk-low {background: rgba(59,130,246,0.18); color: #93C5FD; border: 1px solid rgba(59,130,246,0.35);}
    .risk-safe {background: rgba(34,197,94,0.18); color: #86EFAC; border: 1px solid rgba(34,197,94,0.35);}

    /* Info panels */
    .info-panel {
        background: rgba(30,41,59,0.7);
        border: 1px solid rgba(148,163,184,0.18);
        border-radius: 14px;
        padding: 16px 18px;
        margin: 8px 0 14px 0;
    }
    .info-panel h4 {margin: 0 0 8px 0; color: #F3F4F6;}
    .info-panel p, .info-panel li {color: #CBD5E1; font-size: 0.94rem;}
    .info-panel ul {margin: 0; padding-left: 18px;}

    .summary-good {border-left: 5px solid #22C55E;}
    .summary-warn {border-left: 5px solid #F59E0B;}
    .summary-bad {border-left: 5px solid #EF4444;}

    .legend-row {display:flex; gap:10px; flex-wrap:wrap; margin-top:8px;}
    .legend-item {display:flex; align-items:center; gap:8px; color:#CBD5E1; font-size:0.88rem;}
    .dot {width:10px; height:10px; border-radius:50%; display:inline-block;}

    .small-muted {color:#94A3B8; font-size:0.86rem;}
    </style>
    """,
    unsafe_allow_html=True,
)


RISK_COLORS = {
    "High": "#EF4444",
    "Medium": "#F59E0B",
    "Low": "#3B82F6",
    "Safe": "#22C55E",
}
RISK_BG = {
    "High": "rgba(239,68,68,0.15)",
    "Medium": "rgba(245,158,11,0.15)",
    "Low": "rgba(59,130,246,0.15)",
    "Safe": "rgba(34,197,94,0.15)",
}


def risk_badge(level: str) -> str:
    cls = {
        "High": "risk-high",
        "Medium": "risk-medium",
        "Low": "risk-low",
        "Safe": "risk-safe",
    }.get(level, "risk-low")
    return f'<span class="badge {cls}">{level}</span>'


def section_title(title: str, subtitle: str = ""):
    sub_html = f'<div class="sub">{subtitle}</div>' if subtitle else ""
    st.markdown(
        f"""
        <div class="section-box">
            <h3>{title}</h3>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def metric_card(label: str, value: str, delta: str = "", delta_color: str = "#CBD5E1"):
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value}</div>
            <div class="metric-delta" style="color:{delta_color};">{delta}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


@st.cache_resource
def get_model():
    return load_model()


def _bytesio_copy(uploaded_file) -> io.BytesIO:
    data = uploaded_file.getvalue()
    return io.BytesIO(data)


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
    pii_map: Dict[str, List[str]] = {}
    for f in res.findings:
        if f.is_pii:
            pii_map[f.column] = f.pii_types if f.pii_types else ["possible_pii"]

    if not pii_map:
        st.info("No PII columns to redact for this table.")
        return None, None, None

    mode = "hash" if redact_mode.startswith("Hash") else "mask"

    buf = _bytesio_copy(uploaded)
    try:
        df = load_full_dataframe(buf, uploaded.name, sheet_name=res.sheet_name)
    except Exception as e:
        st.error(f"Could not load full data for redaction: {e}")
        return None, None, None

    redacted = redact_dataframe(df, pii_map, mode=mode, salt=salt or "pii-leak-scanner")
    out_name = f"{_safe_name(res.table_name)}_redacted.csv"
    data = dataframe_to_csv_bytes(redacted)
    return data, out_name, "text/csv"


def make_risk_gauge(score: int, level: str):
    color = RISK_COLORS.get(level, "#3B82F6")
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": "/100", "font": {"size": 42, "color": "#F8FAFC"}},
            title={"text": f"Overall Risk ({level})", "font": {"size": 18, "color": "#CBD5E1"}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#94A3B8", "tickfont": {"color": "#94A3B8"}},
                "bar": {"color": color, "thickness": 0.35},
                "bgcolor": "rgba(15,23,42,0.6)",
                "borderwidth": 1,
                "bordercolor": "rgba(148,163,184,0.25)",
                "steps": [
                    {"range": [0, 35], "color": "rgba(34,197,94,0.20)"},
                    {"range": [35, 70], "color": "rgba(245,158,11,0.20)"},
                    {"range": [70, 100], "color": "rgba(239,68,68,0.20)"},
                ],
                "threshold": {
                    "line": {"color": "#F8FAFC", "width": 3},
                    "thickness": 0.8,
                    "value": score,
                },
            },
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=20, r=20, t=50, b=10),
        height=280,
        font={"color": "#E5E7EB"},
    )
    return fig


def make_pii_donut(pii_count: int, safe_count: int):
    fig = go.Figure(
        data=[
            go.Pie(
                labels=["PII / Sensitive", "Safe"],
                values=[pii_count, safe_count],
                hole=0.62,
                marker=dict(colors=["#EF4444", "#22C55E"], line=dict(color="#0B1220", width=2)),
                textinfo="label+value",
                textfont=dict(color="#F8FAFC", size=13),
                hovertemplate="%{label}: %{value} columns<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        title=dict(text="PII vs Safe Columns", font=dict(size=18, color="#CBD5E1")),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=10, t=50, b=10),
        height=280,
        showlegend=True,
        legend=dict(font=dict(color="#CBD5E1")),
        annotations=[dict(text=f"{pii_count} PII", x=0.5, y=0.5, font_size=18, font_color="#F8FAFC", showarrow=False)],
    )
    return fig


def make_confidence_bar(findings):
    rows = []
    for f in findings:
        rows.append({
            "Column": f.column,
            "Confidence (%)": round(f.confidence * 100, 1),
            "Risk": f.risk_level,
            "Type": "PII" if f.is_pii else "Safe",
        })
    df = pd.DataFrame(rows)
    if df.empty:
        return None
    df = df.sort_values(["Confidence (%)", "Column"], ascending=[True, True])
    fig = px.bar(
        df,
        x="Confidence (%)",
        y="Column",
        color="Risk",
        orientation="h",
        color_discrete_map=RISK_COLORS,
        text="Confidence (%)",
        hover_data={"Type": True, "Risk": True, "Confidence (%)": True},
    )
    fig.update_traces(texttemplate="%{text:.0f}%", textposition="outside", cliponaxis=False)
    fig.update_layout(
        title=dict(text="Confidence by Column (higher = more likely PII)", font=dict(size=18, color="#CBD5E1")),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=30, t=50, b=10),
        height=max(280, 45 * len(df) + 80),
        xaxis=dict(range=[0, 115], gridcolor="rgba(148,163,184,0.12)", color="#94A3B8", title="Confidence (%)"),
        yaxis=dict(color="#CBD5E1", title=""),
        legend=dict(font=dict(color="#CBD5E1")),
        font=dict(color="#E5E7EB"),
    )
    return fig


def make_type_chart(findings):
    counts: Dict[str, int] = {}
    for f in findings:
        if not f.is_pii:
            continue
        for t in f.pii_types:
            counts[t] = counts.get(t, 0) + 1
    if not counts:
        return None
    df = pd.DataFrame({"PII Type": list(counts.keys()), "Columns": list(counts.values())})
    df = df.sort_values("Columns", ascending=False)
    fig = px.bar(
        df,
        x="PII Type",
        y="Columns",
        color="PII Type",
        text="Columns",
        color_discrete_sequence=px.colors.qualitative.Bold,
    )
    fig.update_traces(textposition="outside")
    fig.update_layout(
        title=dict(text="Detected PII Types (count of columns)", font=dict(size=18, color="#CBD5E1")),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=10, t=50, b=10),
        height=320,
        xaxis=dict(color="#CBD5E1", title=""),
        yaxis=dict(color="#94A3B8", gridcolor="rgba(148,163,184,0.12)", title="Columns"),
        showlegend=False,
        font=dict(color="#E5E7EB"),
    )
    return fig


def make_risk_distribution(findings):
    order = ["High", "Medium", "Low", "Safe"]
    counts = {k: 0 for k in order}
    for f in findings:
        counts[f.risk_level] = counts.get(f.risk_level, 0) + 1
    df = pd.DataFrame({"Risk Level": order, "Columns": [counts[o] for o in order]})
    fig = px.bar(
        df,
        x="Risk Level",
        y="Columns",
        color="Risk Level",
        text="Columns",
        color_discrete_map=RISK_COLORS,
    )
    fig.update_traces(textposition="outside")
    fig.update_layout(
        title=dict(text="Risk Level Distribution", font=dict(size=18, color="#CBD5E1")),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=10, t=50, b=10),
        height=320,
        xaxis=dict(color="#CBD5E1", title=""),
        yaxis=dict(color="#94A3B8", gridcolor="rgba(148,163,184,0.12)", title="Columns"),
        showlegend=False,
        font=dict(color="#E5E7EB"),
    )
    return fig

def human_summary(res) -> str:
    if res.risk_level == "High":
        return f"This file has a HIGH leak risk ({res.risk_score}/100). We found {len(res.pii_columns)} sensitive column(s). Do not share this file as-is — mask or remove the flagged columns first."
    if res.risk_level == "Medium":
        return f"This file has a MEDIUM leak risk ({res.risk_score}/100). Some columns look sensitive ({len(res.pii_columns)} flagged). Review and mask them before sharing."
    if res.risk_level == "Low":
        return f"This file has a LOW leak risk ({res.risk_score}/100). A small number of columns may contain personal data. Review the flagged columns before sharing."
    return f"This file looks SAFE ({res.risk_score}/100). No obvious PII columns were detected by the rules/model. Still do a quick manual check for sensitive business data."


def summary_class(level: str) -> str:
    if level == "High":
        return "summary-bad"
    if level == "Medium":
        return "summary-warn"
    return "summary-good"


def result_explanation():
    st.markdown(
        """
        <div class="info-panel">
            <h4>How to read the results (simple)</h4>
            <ul>
                <li><b>Risk Score (0-100):</b> higher = more dangerous to share. <b>70-100 High</b>, <b>35-69 Medium</b>, <b>1-34 Low</b>, <b>0 Safe</b>.</li>
                <li><b>PII?</b> means the column likely contains personal/sensitive data (like email, phone, ID, card, secret).</li>
                <li><b>Confidence:</b> how sure the scanner is. Example: 95% means very likely PII.</li>
                <li><b>Detected Types:</b> what kind of data was found (email, phone, credit_card, secret, etc.).</li>
                <li><b>Recommendation:</b> what to do before sharing (mask, hash, or remove).</li>
                <li><b>Masked Examples:</b> samples are hidden on purpose (e.g. <code>a***@gmail.com</code>) so you can verify without exposing real data.</li>
            </ul>
            <div class="legend-row">
                <div class="legend-item"><span class="dot" style="background:#EF4444"></span>High risk</div>
                <div class="legend-item"><span class="dot" style="background:#F59E0B"></span>Medium risk</div>
                <div class="legend-item"><span class="dot" style="background:#3B82F6"></span>Low risk</div>
                <div class="legend-item"><span class="dot" style="background:#22C55E"></span>Safe</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def main():
    # Hero
    st.markdown(
        """
        <div class="hero">
            <h1>🛡️ PII Leak Scanner</h1>
            <p>Scan CSV/Excel files for personal data and secrets before you share them. Get a clear risk score, visual insights, and a redacted export.</p>
            <div class="chips">
                <span class="chip">📧 Emails</span>
                <span class="chip">📱 Phones (incl. Egypt)</span>
                <span class="chip">🪪 National IDs</span>
                <span class="chip">💳 Cards</span>
                <span class="chip">🔑 API Keys / Secrets</span>
                <span class="chip">🤖 ML Column Detection</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.sidebar:
        st.markdown("## ⚙️ Scan Settings")
        max_rows = st.slider("Max rows to read per sheet", 200, 20000, 5000, step=100,
                             help="For big files, the scanner reads a sample to stay fast.")
        sample_per_col = st.slider("Sample values per column", 50, 1000, 200, step=50,
                                   help="How many values per column to inspect.")
        st.markdown("---")
        st.markdown("## 🧼 Redaction / Export")
        redact_mode = st.radio("Redaction mode", ["Mask (recommended)", "Hash (SHA-256 + salt)"], index=0,
                               help="Mask hides part of the value. Hash replaces it with a salted hash (irreversible).")
        salt = st.text_input("Salt (for hash mode)", value="pii-leak-scanner")
        st.markdown("---")
        st.markdown("## 🧭 Quick guide")
        st.markdown(
            """
            <div class="small-muted">
            <b>1.</b> Upload a file<br>
            <b>2.</b> Check the risk score & charts<br>
            <b>3.</b> Review flagged columns<br>
            <b>4.</b> Download a redacted copy
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.markdown("---")
        st.caption("Tip: for sensitive files, run locally (don't upload to public hosted apps).")

    model = get_model()
    model_status = "Loaded trained model" if model.is_loaded else "No trained model found (using heuristic fallback). Run `python train.py` to train."
    if model.is_loaded:
        st.success(f"Model status: {model_status}")
    else:
        st.warning(f"Model status: {model_status}")

    section_title("1) Upload a file", "Supported formats: CSV, TSV, XLSX, XLS")
    uploaded = st.file_uploader(
        "Upload a CSV or Excel file",
        type=["csv", "tsv", "xlsx", "xls"],
        accept_multiple_files=False,
        label_visibility="collapsed",
    )

    if not uploaded:
        section_title("What this tool checks", "A quick overview before you scan")
        c1, c2, c3 = st.columns(3)
        with c1:
            st.markdown(
                """<div class="info-panel"><h4>📇 Personal identifiers</h4>
                <ul><li>Email addresses</li><li>Phone numbers (incl. Egypt)</li><li>Names / addresses (ML)</li><li>National IDs / SSN</li></ul></div>""",
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                """<div class="info-panel"><h4>💳 Financial & sensitive</h4>
                <ul><li>Credit card numbers (Luhn)</li><li>IBANs</li><li>Other sensitive IDs</li></ul></div>""",
                unsafe_allow_html=True,
            )
        with c3:
            st.markdown(
                """<div class="info-panel"><h4>🔐 Secrets & tech identifiers</h4>
                <ul><li>API keys / tokens</li><li>Private keys / JWTs</li><li>IPv4 addresses</li></ul></div>""",
                unsafe_allow_html=True,
            )

        st.markdown(
            """<div class="info-panel summary-good">
            <h4>Try the included sample</h4>
            <p>A test file is included in the project folder: <code>sample_test_data.csv</code>. Upload it to see how the dashboard and redaction work.</p>
            </div>""",
            unsafe_allow_html=True,
        )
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
    main_res = results[0]

    # Overall summary
    section_title("2) Scan summary", "What we found and how risky it is to share this file")

    top = st.columns([1.2, 1, 1, 1, 1])
    with top[0]:
        st.plotly_chart(make_risk_gauge(report["overall_risk_score"], report["overall_risk_level"]), use_container_width=True)
    with top[1]:
        metric_card("Overall risk", f"{report['overall_risk_score']}/100", report["overall_risk_level"], RISK_COLORS.get(report["overall_risk_level"], "#CBD5E1"))
    with top[2]:
        metric_card("Tables scanned", str(report["tables_scanned"]), "sheets/files detected", "#93C5FD")
    with top[3]:
        metric_card("Columns scanned", str(report["total_columns"]), "total columns checked", "#C4B5FD")
    with top[4]:
        pii_delta_color = "#FCA5A5" if report["total_pii_columns"] > 0 else "#86EFAC"
        pii_delta = "needs review" if report["total_pii_columns"] > 0 else "no PII detected"
        metric_card("PII columns flagged", str(report["total_pii_columns"]), pii_delta, pii_delta_color)

    # Human-readable summary
    st.markdown(
        f"""
        <div class="info-panel {summary_class(main_res.risk_level)}">
            <h4>Plain-English summary</h4>
            <p style="margin:0;">{human_summary(main_res)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    result_explanation()

    # Visuals
    section_title("3) Visual insights", "Charts to understand what was detected")
    chart_left, chart_right = st.columns(2)
    with chart_left:
        st.plotly_chart(make_pii_donut(len(main_res.pii_columns), len(main_res.safe_columns)), use_container_width=True)
    with chart_right:
        st.plotly_chart(make_risk_distribution(main_res.findings), use_container_width=True)

    chart_left2, chart_right2 = st.columns(2)
    with chart_left2:
        fig = make_type_chart(main_res.findings)
        if fig:
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.markdown('<div class="info-panel summary-good"><h4>No PII type chart</h4><p>No PII types were detected, so there is nothing to plot here.</p></div>', unsafe_allow_html=True)
    with chart_right2:
        fig = make_confidence_bar(main_res.findings)
        if fig:
            st.plotly_chart(fig, use_container_width=True)

    # Per table details
    for res in results:
        section_title(f"4) Column findings — {res.table_name}", "Detailed per-column results (masked examples only)")
        info_c1, info_c2, info_c3 = st.columns(3)
        with info_c1:
            metric_card("Table risk", f"{res.risk_score}/100", res.risk_level, RISK_COLORS.get(res.risk_level, "#CBD5E1"))
        with info_c2:
            metric_card("Rows scanned", str(res.row_count), "sampled/capped for performance", "#93C5FD")
        with info_c3:
            metric_card("Flagged columns", f"{len(res.pii_columns)}/{res.column_count}", "PII / total", "#FCA5A5" if res.pii_columns else "#86EFAC")

        display_rows = summarize_findings_for_display(res)
        df_display = pd.DataFrame(display_rows)

        # Style the dataframe
        def style_risk(val):
            colors = {
                "High": "background-color: rgba(239,68,68,0.20); color: #FCA5A5; font-weight: 700;",
                "Medium": "background-color: rgba(245,158,11,0.20); color: #FCD34D; font-weight: 700;",
                "Low": "background-color: rgba(59,130,246,0.20); color: #93C5FD; font-weight: 700;",
                "Safe": "background-color: rgba(34,197,94,0.20); color: #86EFAC; font-weight: 700;",
            }
            return colors.get(val, "")

        def style_pii(val):
            if str(val).strip().lower() == "yes":
                return "background-color: rgba(239,68,68,0.12); color: #FCA5A5; font-weight: 700;"
            return "color: #86EFAC;"

        try:
            styled = df_display.style.map(style_risk, subset=["Risk"]).map(style_pii, subset=["PII?"])
            st.dataframe(styled, use_container_width=True, hide_index=True, height=min(420, 45 * len(df_display) + 60))
        except Exception:
            st.dataframe(df_display, use_container_width=True, hide_index=True)

        # Plain language per-flag
        pii_findings = [f for f in res.findings if f.is_pii]
        if pii_findings:
            with st.expander(f"🔎 Plain-English explanation for flagged columns ({len(pii_findings)})", expanded=True):
                for f in pii_findings:
                    color = RISK_COLORS.get(f.risk_level, "#CBD5E1")
                    types = ", ".join(f.pii_types) if f.pii_types else "possible PII"
                    examples = " | ".join(f.examples_masked) if f.examples_masked else "No examples to show"
                    st.markdown(
                        f"""
                        <div class="info-panel" style="border-left: 5px solid {color};">
                            <h4>{f.column} {risk_badge(f.risk_level)}</h4>
                            <p><b>What was found:</b> {types}</p>
                            <p><b>How sure:</b> {f.confidence:.0%} confidence (model: {f.model_probability:.0%})</p>
                            <p><b>Why it was flagged:</b> {", ".join(f.model_signals) if f.model_signals else "Detected by rules/model"}</p>
                            <p><b>What to do:</b> {f.recommendation}</p>
                            <p style="margin-bottom:0;"><b>Masked examples:</b> <code>{examples}</code></p>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
        else:
            st.markdown('<div class="info-panel summary-good"><h4>✅ No PII columns detected</h4><p>No obvious sensitive columns were found in this table based on current rules and model.</p></div>', unsafe_allow_html=True)

        # Exports
        section_title("5) Export & redaction", "Download reports or a cleaned (redacted) copy")
        export_cols = st.columns(4)
        with export_cols[0]:
            st.download_button(
                label="⬇️ Download findings (CSV)",
                data=findings_to_csv_bytes(res),
                file_name=f"{_safe_name(res.table_name)}_findings.csv",
                mime="text/csv",
                key=f"findings_{res.table_name}",
                use_container_width=True,
            )
        with export_cols[1]:
            st.download_button(
                label="⬇️ Download report (JSON)",
                data=report_to_json(report),
                file_name=f"{_safe_name(uploaded.name)}_report.json",
                mime="application/json",
                key=f"report_{res.table_name}",
                use_container_width=True,
            )
        with export_cols[2]:
            if st.button("🧼 Prepare redacted file", key=f"prep_{res.table_name}", use_container_width=True):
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
                        label=f"⬇️ Download redacted ({'hash' if redact_mode.startswith('Hash') else 'masked'})",
                        data=redacted_bytes,
                        file_name=redacted_name,
                        mime=mime,
                        key=f"dl_redacted_{res.table_name}",
                        use_container_width=True,
                    )

    st.markdown("---")
    with st.expander("How detection works (technical)"):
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


if __name__ == "__main__":
    main()
