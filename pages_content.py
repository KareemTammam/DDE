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
from style import RISK_COLORS, PII_TYPE_PALETTE, get_colors, kpi_card, page_header


def _plot_layout(dark: bool):
    c = get_colors(dark)
    return dict(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color=c["text"]),
        margin=dict(l=10, r=10, t=45, b=10),
        legend=dict(font=dict(color=c["text_muted"])),
        title=dict(font=dict(color=c["text"], size=16)),
    )


def _axis_style(dark: bool, title_text: str = ""):
    c = get_colors(dark)
    return dict(
        gridcolor=c["border"],
        zerolinecolor=c["border"],
        color=c["text_muted"],
        tickfont=dict(color=c["text_muted"]),
        title=dict(text=title_text, font=dict(color=c["text_muted"])),
    )


def _risk_badge(level: str) -> str:
    cls = {
        "High": "risk-high",
        "Medium": "risk-medium",
        "Low": "risk-low",
        "Safe": "risk-safe",
    }.get(level, "risk-low")
    return f'<span class="risk-badge {cls}">{level}</span>'


def _safe_name(name: str) -> str:
    keep = []
    for ch in name:
        if ch.isalnum() or ch in ("-", "_", "."):
            keep.append(ch)
        else:
            keep.append("_")
    out = "".join(keep).strip("_")
    return out[:80] or "file"


def _bytesio_copy(uploaded_file) -> io.BytesIO:
    return io.BytesIO(uploaded_file.getvalue())


@st.cache_resource
def get_model_cached():
    return load_model()


def _human_summary(res) -> str:
    if res.risk_level == "High":
        return f"This file has a <b>HIGH</b> leak risk ({res.risk_score}/100). We found <b>{len(res.pii_columns)}</b> sensitive column(s). Do not share this file as-is — mask or remove the flagged columns first."
    if res.risk_level == "Medium":
        return f"This file has a <b>MEDIUM</b> leak risk ({res.risk_score}/100). Some columns look sensitive (<b>{len(res.pii_columns)}</b> flagged). Review and mask them before sharing."
    if res.risk_level == "Low":
        return f"This file has a <b>LOW</b> leak risk ({res.risk_score}/100). A small number of columns may contain personal data. Review the flagged columns before sharing."
    return f"This file looks <b>SAFE</b> ({res.risk_score}/100). No obvious PII columns were detected by the rules/model. Still do a quick manual check for sensitive business data."


def _summary_class(level: str) -> str:
    if level == "High":
        return "result-bad"
    if level == "Medium":
        return "result-warn"
    return "result-good"


# -----------------------------------------------------------------------------
# Charts
# -----------------------------------------------------------------------------

def make_risk_gauge(score: int, level: str, dark: bool):
    c = get_colors(dark)
    color = RISK_COLORS.get(level, c["primary"])
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": "/100", "font": {"size": 40, "color": c["text"], "family": "Inter"}},
            title={"text": f"Overall Risk ({level})", "font": {"size": 16, "color": c["text_muted"], "family": "Inter"}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": c["text_muted"], "tickfont": {"color": c["text_muted"]}},
                "bar": {"color": color, "thickness": 0.32},
                "bgcolor": c["surface"],
                "borderwidth": 1,
                "bordercolor": c["border"],
                "steps": [
                    {"range": [0, 35], "color": "rgba(16,185,129,0.12)"},
                    {"range": [35, 70], "color": "rgba(245,158,11,0.12)"},
                    {"range": [70, 100], "color": "rgba(239,68,68,0.12)"},
                ],
                "threshold": {"line": {"color": c["text"], "width": 3}, "thickness": 0.75, "value": score},
            },
        )
    )
    fig.update_layout(**_plot_layout(dark), height=290)
    return fig


def make_pii_donut(pii_count: int, safe_count: int, dark: bool):
    c = get_colors(dark)
    fig = go.Figure(
        data=[
            go.Pie(
                labels=["PII / Sensitive", "Safe"],
                values=[pii_count, safe_count],
                hole=0.62,
                marker=dict(colors=["#EF4444", "#10B981"], line=dict(color=c["surface"], width=2)),
                textinfo="label+value",
                textfont=dict(color=c["text"], size=13),
                hovertemplate="%{label}: %{value} columns<extra></extra>",
            )
        ]
    )
    layout = _plot_layout(dark)
    layout["title"] = dict(text="PII vs Safe Columns", font=dict(size=16, color=c["text"], family="Inter"))
    layout["height"] = 290
    layout["annotations"] = [dict(text=f"{pii_count} PII", x=0.5, y=0.5, font_size=18, font_color=c["text"], showarrow=False)]
    fig.update_layout(**layout)
    return fig


def make_risk_distribution(findings, dark: bool):
    c = get_colors(dark)
    order = ["High", "Medium", "Low", "Safe"]
    counts = {k: 0 for k in order}
    for f in findings:
        counts[f.risk_level] = counts.get(f.risk_level, 0) + 1
    df = pd.DataFrame({"Risk Level": order, "Columns": [counts[o] for o in order]})
    fig = px.bar(df, x="Risk Level", y="Columns", color="Risk Level", text="Columns", color_discrete_map=RISK_COLORS)
    fig.update_traces(textposition="outside", cliponaxis=False)
    layout = _plot_layout(dark)
    layout["title"] = dict(text="Risk Level Distribution", font=dict(size=16, color=c["text"], family="Inter"))
    layout["height"] = 320
    layout["showlegend"] = False
    fig.update_layout(**layout)
    fig.update_xaxes(**_axis_style(dark, title_text=""))
    fig.update_yaxes(**_axis_style(dark, title_text="Columns"))
    return fig


def make_type_chart(findings, dark: bool):
    c = get_colors(dark)
    counts: Dict[str, int] = {}
    for f in findings:
        if not f.is_pii:
            continue
        for t in f.pii_types:
            counts[t] = counts.get(t, 0) + 1
    if not counts:
        return None
    df = pd.DataFrame({"PII Type": list(counts.keys()), "Columns": list(counts.values())}).sort_values("Columns", ascending=False)
    fig = px.bar(df, x="PII Type", y="Columns", color="PII Type", text="Columns", color_discrete_sequence=PII_TYPE_PALETTE)
    fig.update_traces(textposition="outside", cliponaxis=False)
    layout = _plot_layout(dark)
    layout["title"] = dict(text="Detected PII Types (column count)", font=dict(size=16, color=c["text"], family="Inter"))
    layout["height"] = 320
    layout["showlegend"] = False
    fig.update_layout(**layout)
    fig.update_xaxes(**_axis_style(dark, title_text=""))
    fig.update_yaxes(**_axis_style(dark, title_text="Columns"))
    return fig


def make_confidence_bar(findings, dark: bool):
    c = get_colors(dark)
    rows = []
    for f in findings:
        rows.append({
            "Column": f.column,
            "Confidence": round(f.confidence * 100, 1),
            "Risk": f.risk_level,
            "Type": "PII" if f.is_pii else "Safe",
        })
    if not rows:
        return None
    df = pd.DataFrame(rows).sort_values(["Confidence", "Column"], ascending=[True, True])
    fig = px.bar(
        df, x="Confidence", y="Column", color="Risk", orientation="h",
        color_discrete_map=RISK_COLORS, text="Confidence",
        hover_data={"Type": True, "Risk": True, "Confidence": True},
    )
    fig.update_traces(texttemplate="%{text:.0f}%", textposition="outside", cliponaxis=False)
    layout = _plot_layout(dark)
    layout["title"] = dict(text="Confidence by Column", font=dict(size=16, color=c["text"], family="Inter"))
    layout["height"] = max(300, 42 * len(df) + 90)
    fig.update_layout(**layout)
    fig.update_xaxes(**_axis_style(dark, title_text="Confidence (%)"), range=[0, 115])
    fig.update_yaxes(**_axis_style(dark, title_text=""))
    return fig


def make_top_risky(findings, dark: bool):
    c = get_colors(dark)
    risky = [f for f in findings if f.is_pii]
    if not risky:
        return None
    risky = sorted(risky, key=lambda x: x.confidence, reverse=True)[:8]
    df = pd.DataFrame({
        "Column": [f.column for f in risky],
        "Confidence (%)": [round(f.confidence * 100, 1) for f in risky],
        "Risk": [f.risk_level for f in risky],
    })
    fig = px.bar(df, x="Confidence (%)", y="Column", orientation="h", color="Risk",
                 color_discrete_map=RISK_COLORS, text="Confidence (%)")
    fig.update_traces(textposition="outside", cliponaxis=False)
    fig.update_layout(**_plot_layout(dark), height=320, showlegend=False,
                      title=dict(text="Top Risky Columns", font=dict(size=16, color=c["text"], family="Inter")))
    fig.update_xaxes(**_axis_style(dark, title_text="Confidence (%)"), range=[0, 115])
    fig.update_yaxes(**_axis_style(dark, title_text=""), autorange="reversed")
    return fig


def make_detection_mix(findings, dark: bool):
    c = get_colors(dark)
    # show how many columns were flagged by rules vs model-only
    rule_only = 0
    both = 0
    model_only = 0
    for f in findings:
        if not f.is_pii:
            continue
        has_rule = any(r.matches > 0 for r in f.rule_matches)
        has_model = f.model_probability >= 0.5
        if has_rule and has_model:
            both += 1
        elif has_rule:
            rule_only += 1
        elif has_model:
            model_only += 1
        else:
            model_only += 1
    if (rule_only + both + model_only) == 0:
        return None
    df = pd.DataFrame({
        "Detection Source": ["Rules + ML", "Rules only", "ML/Heuristic only"],
        "Columns": [both, rule_only, model_only],
    })
    fig = px.bar(df, x="Detection Source", y="Columns", color="Detection Source", text="Columns",
                 color_discrete_sequence=["#2563EB", "#F59E0B", "#10B981"])
    fig.update_traces(textposition="outside", cliponaxis=False)
    fig.update_layout(**_plot_layout(dark), height=320, showlegend=False,
                      title=dict(text="How Columns Were Detected", font=dict(size=16, color=c["text"], family="Inter")))
    fig.update_xaxes(**_axis_style(dark, title_text=""))
    fig.update_yaxes(**_axis_style(dark), title="Columns", gridcolor=c["border"])
    return fig

# -----------------------------------------------------------------------------
# Pages
# -----------------------------------------------------------------------------

def render_home():
    dark = st.session_state.get("dark_mode", False)
    c = get_colors(dark)

    left, right = st.columns([1.2, 1])
    with left:
        st.markdown(
            """
            <div class="hero-frame">
                <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:0.6rem;">
                    <span class="badge">Data Privacy</span>
                    <span class="badge">PII Detection</span>
                    <span class="badge">Rules + ML</span>
                </div>
                <div class="hero-title">PII Leak Scanner</div>
                <div class="hero-sub">
                    Scan CSV/Excel files for personal and sensitive data before you share them.
                    Get a clear risk score, visual insights, and a safe redacted export.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.write("")
        b1, b2 = st.columns([1, 1])
        with b1:
            if st.button("Scan a file now", use_container_width=True):
                st.session_state["nav_request"] = "Scan & Report"
                st.rerun()
        with b2:
            if st.button("How it works", use_container_width=True):
                st.session_state["nav_request"] = "About the Project"
                st.rerun()

    with right:
        # demo gauge / donut preview
        st.plotly_chart(make_risk_gauge(72, "High", dark), use_container_width=True)

    st.write("")
    a, b, c1, d = st.columns(4)
    with a:
        kpi_card("Detection", "Rules + ML", "Regex rules + column model")
    with b:
        kpi_card("File types", "CSV / Excel", "CSV, TSV, XLSX, XLS")
    with c1:
        kpi_card("PII types", "9+", "Emails, phones, IDs, cards, secrets...")
    with d:
        kpi_card("Privacy", "Masked only", "Raw values never shown")

    st.write("")
    page_header("What it detects", "Common personal data and secrets that should not be shared.", icon="🔎")
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(
            """<div class="card">
            <h4>Personal identifiers</h4>
            <p class="muted">Email addresses, phone numbers (including Egyptian formats), names/addresses (ML), national IDs, SSN.</p>
            </div>""",
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            """<div class="card">
            <h4>Financial & sensitive IDs</h4>
            <p class="muted">Credit card numbers (Luhn-validated), IBANs, and other sensitive identifiers.</p>
            </div>""",
            unsafe_allow_html=True,
        )
    with c3:
        st.markdown(
            """<div class="card">
            <h4>Secrets & technical data</h4>
            <p class="muted">API keys/tokens, private keys/JWT-like secrets, IPv4 addresses, and credential-like fields.</p>
            </div>""",
            unsafe_allow_html=True,
        )

    st.write("")
    page_header("How the scan works", "A simple flow from upload to a safe file.", icon="🧭")
    s1, s2, s3, s4 = st.columns(4)
    with s1:
        st.markdown('<div class="card"><span class="step-num">1</span><b>Upload</b><p class="muted">Choose a CSV or Excel file.</p></div>', unsafe_allow_html=True)
    with s2:
        st.markdown('<div class="card"><span class="step-num">2</span><b>Detect</b><p class="muted">Rules + ML scan each column.</p></div>', unsafe_allow_html=True)
    with s3:
        st.markdown('<div class="card"><span class="step-num">3</span><b>Understand</b><p class="muted">See risk score, charts, and explanations.</p></div>', unsafe_allow_html=True)
    with s4:
        st.markdown('<div class="card"><span class="step-num">4</span><b>Export</b><p class="muted">Download a masked/hashed redacted copy.</p></div>', unsafe_allow_html=True)

    st.write("")
    page_header("Visual preview", "Example of the kind of insights you get after scanning.", icon="📊")
    # Sample preview charts (static demo data)
    demo_findings = [
        type("F", (), {"column":"email","confidence":0.98,"risk_level":"High","is_pii":True,"pii_types":["email"],"rule_matches":[1],"model_probability":0.9})(),
        type("F", (), {"column":"phone","confidence":0.95,"risk_level":"High","is_pii":True,"pii_types":["phone"],"rule_matches":[1],"model_probability":0.85})(),
        type("F", (), {"column":"national_id","confidence":0.92,"risk_level":"High","is_pii":True,"pii_types":["national_id"],"rule_matches":[1],"model_probability":0.8})(),
        type("F", (), {"column":"note","confidence":0.12,"risk_level":"Safe","is_pii":False,"pii_types":[],"rule_matches":[],"model_probability":0.1})(),
        type("F", (), {"column":"city","confidence":0.08,"risk_level":"Safe","is_pii":False,"pii_types":[],"rule_matches":[],"model_probability":0.05})(),
    ]
    p1, p2 = st.columns(2)
    with p1:
        st.plotly_chart(make_pii_donut(3, 2, dark), use_container_width=True)
    with p2:
        st.plotly_chart(make_risk_distribution(demo_findings, dark), use_container_width=True)

    st.write("")
    st.markdown(
        """<div class="result-panel result-good">
        <h4 style="margin:0 0 0.4rem 0;">Privacy note</h4>
        <div class="muted">This scanner shows <b>masked examples only</b> (like <code>a***@gmail.com</code>). For sensitive files, run it locally.</div>
        </div>""",
        unsafe_allow_html=True,
    )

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


def render_scan():
    dark = st.session_state.get("dark_mode", False)
    c = get_colors(dark)
    page_header("Scan & Report", "Upload a file, see the risk, understand the findings, and export a redacted copy.", icon="🛡️")

    # Settings
    with st.container():
        st.markdown('<div class="card">', unsafe_allow_html=True)
        st.markdown("#### Scan settings")
        col1, col2, col3 = st.columns([1, 1, 1])
        with col1:
            max_rows = st.slider("Max rows to read per sheet", 200, 20000, 5000, step=100,
                                 help="For big files, the scanner reads a sample to stay fast.")
        with col2:
            sample_per_col = st.slider("Sample values per column", 50, 1000, 200, step=50,
                                       help="How many values per column to inspect.")
        with col3:
            redact_mode = st.radio("Redaction mode", ["Mask (recommended)", "Hash (SHA-256 + salt)"], index=0)
            salt = st.text_input("Salt (for hash mode)", value="pii-leak-scanner")
        st.markdown('</div>', unsafe_allow_html=True)

    st.write("")
    st.markdown('<div class="card">', unsafe_allow_html=True)
    st.markdown("#### 1) Upload a file")
    uploaded = st.file_uploader("Upload a CSV or Excel file", type=["csv", "tsv", "xlsx", "xls"], accept_multiple_files=False, label_visibility="collapsed")
    st.caption("Supported: CSV, TSV, XLSX, XLS. Tip: for sensitive files, run locally.")
    st.markdown('</div>', unsafe_allow_html=True)

    if not uploaded:
        st.write("")
        st.markdown(
            """<div class="result-panel result-good">
            <h4 style="margin:0 0 0.4rem 0;">Try the included sample</h4>
            <div class="muted">A test file is included in the project folder: <code>sample_test_data.csv</code>. Upload it to see the dashboard and redaction.</div>
            </div>""",
            unsafe_allow_html=True,
        )
        return

    model = get_model_cached()
    model_status = "Loaded trained model" if model.is_loaded else "No trained model found (using heuristic fallback). Run `python train.py` to train."
    if model.is_loaded:
        st.success(f"Model status: {model_status}")
    else:
        st.warning(f"Model status: {model_status}")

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

    # store for sidebar
    st.session_state["last_scan"] = {
        "name": uploaded.name,
        "score": report["overall_risk_score"],
        "level": report["overall_risk_level"],
        "pii_cols": report["total_pii_columns"],
    }

    # Summary
    st.write("")
    page_header("Scan summary", "What we found and how risky it is to share this file.", icon="📋")

    top = st.columns([1.2, 1, 1, 1, 1])
    with top[0]:
        st.plotly_chart(make_risk_gauge(report["overall_risk_score"], report["overall_risk_level"], dark), use_container_width=True)
    with top[1]:
        kpi_card("Overall risk", f"{report['overall_risk_score']}/100", report["overall_risk_level"])
    with top[2]:
        kpi_card("Tables scanned", str(report["tables_scanned"]), "sheets/files detected")
    with top[3]:
        kpi_card("Columns scanned", str(report["total_columns"]), "total columns checked")
    with top[4]:
        kpi_card("PII columns flagged", str(report["total_pii_columns"]), "needs review" if report["total_pii_columns"] > 0 else "no PII detected")

    st.markdown(
        f"""<div class="result-panel {_summary_class(main_res.risk_level)}">
        <h4 style="margin:0 0 0.4rem 0;">Plain-English summary</h4>
        <div class="muted">{_human_summary(main_res)}</div>
        </div>""",
        unsafe_allow_html=True,
    )

    # How to read
    with st.expander("How to read the results (simple)", expanded=False):
        st.markdown(
            """
- **Risk Score (0-100):** higher = more dangerous to share. **70-100 High**, **35-69 Medium**, **1-34 Low**, **0 Safe**.
- **PII?** means the column likely contains personal/sensitive data (email, phone, ID, card, secret, etc.).
- **Confidence:** how sure the scanner is (example: 95% = very likely PII).
- **Detected Types:** what kind of data was found.
- **Recommendation:** what to do before sharing (mask, hash, or remove).
- **Masked Examples:** samples are hidden on purpose (e.g. `a***@gmail.com`) so you can verify without exposing real data.
            """
        )

    # Visuals
    st.write("")
    page_header("Visual insights", "Charts to understand what was detected.", icon="📊")
    c1, c2 = st.columns(2)
    with c1:
        st.plotly_chart(make_pii_donut(len(main_res.pii_columns), len(main_res.safe_columns), dark), use_container_width=True)
    with c2:
        st.plotly_chart(make_risk_distribution(main_res.findings, dark), use_container_width=True)

    c3, c4 = st.columns(2)
    with c3:
        fig = make_type_chart(main_res.findings, dark)
        if fig:
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.markdown('<div class="result-panel result-good"><h4 style="margin:0">No PII type chart</h4><div class="muted">No PII types were detected, so there is nothing to plot here.</div></div>', unsafe_allow_html=True)
    with c4:
        fig = make_top_risky(main_res.findings, dark)
        if fig:
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.markdown('<div class="result-panel result-good"><h4 style="margin:0">No risky columns</h4><div class="muted">No PII columns were flagged.</div></div>', unsafe_allow_html=True)

    c5, c6 = st.columns(2)
    with c5:
        fig = make_confidence_bar(main_res.findings, dark)
        if fig:
            st.plotly_chart(fig, use_container_width=True)
    with c6:
        fig = make_detection_mix(main_res.findings, dark)
        if fig:
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.markdown('<div class="result-panel result-good"><h4 style="margin:0">Detection mix</h4><div class="muted">No flagged columns to show detection source.</div></div>', unsafe_allow_html=True)

    # Details per table
    for res in results:
        st.write("")
        page_header(f"Column findings — {res.table_name}", "Detailed per-column results (masked examples only).", icon="📄")
        m1, m2, m3 = st.columns(3)
        with m1:
            kpi_card("Table risk", f"{res.risk_score}/100", res.risk_level)
        with m2:
            kpi_card("Rows scanned", str(res.row_count), "sampled/capped for performance")
        with m3:
            kpi_card("Flagged columns", f"{len(res.pii_columns)}/{res.column_count}", "PII / total")

        display_rows = summarize_findings_for_display(res)
        df_display = pd.DataFrame(display_rows)

        # style for table
        def style_risk(val):
            styles = {
                "High": "background-color: rgba(239,68,68,0.15); color: #DC2626; font-weight: 700;",
                "Medium": "background-color: rgba(245,158,11,0.15); color: #D97706; font-weight: 700;",
                "Low": "background-color: rgba(59,130,246,0.15); color: #2563EB; font-weight: 700;",
                "Safe": "background-color: rgba(16,185,129,0.15); color: #059669; font-weight: 700;",
            }
            return styles.get(val, "")

        def style_pii(val):
            if str(val).strip().lower() == "yes":
                return "background-color: rgba(239,68,68,0.12); color: #DC2626; font-weight: 700;"
            return "color: #059669; font-weight: 600;"

        try:
            styled = df_display.style.map(style_risk, subset=["Risk"]).map(style_pii, subset=["PII?"])
            st.dataframe(styled, use_container_width=True, hide_index=True, height=min(420, 45 * len(df_display) + 60))
        except Exception:
            st.dataframe(df_display, use_container_width=True, hide_index=True)

        pii_findings = [f for f in res.findings if f.is_pii]
        if pii_findings:
            with st.expander(f"Plain-English explanation for flagged columns ({len(pii_findings)})", expanded=True):
                for f in pii_findings:
                    types = ", ".join(f.pii_types) if f.pii_types else "possible PII"
                    examples = " | ".join(f.examples_masked) if f.examples_masked else "No examples to show"
                    st.markdown(
                        f"""<div class="explain-box" style="border-left: 5px solid {RISK_COLORS.get(f.risk_level, c['primary'])};">
                        <h4 style="margin:0 0 0.4rem 0;">{f.column} {_risk_badge(f.risk_level)}</h4>
                        <div class="muted"><b>What was found:</b> {types}</div>
                        <div class="muted"><b>How sure:</b> {f.confidence:.0%} confidence (model: {f.model_probability:.0%})</div>
                        <div class="muted"><b>Why it was flagged:</b> {", ".join(f.model_signals) if f.model_signals else "Detected by rules/model"}</div>
                        <div class="muted"><b>What to do:</b> {f.recommendation}</div>
                        <div class="muted" style="margin-top:0.2rem;"><b>Masked examples:</b> <code>{examples}</code></div>
                        </div>""",
                        unsafe_allow_html=True,
                    )
        else:
            st.markdown('<div class="result-panel result-good"><h4 style="margin:0">No PII columns detected</h4><div class="muted">No obvious sensitive columns were found in this table based on current rules and model.</div></div>', unsafe_allow_html=True)

        # Exports
        st.write("")
        page_header("Export & redaction", "Download reports or a cleaned (redacted) copy.", icon="⬇️")
        e1, e2, e3, e4 = st.columns(4)
        with e1:
            st.download_button(
                label="Download findings (CSV)",
                data=findings_to_csv_bytes(res),
                file_name=f"{_safe_name(res.table_name)}_findings.csv",
                mime="text/csv",
                key=f"findings_{res.table_name}",
                use_container_width=True,
            )
        with e2:
            st.download_button(
                label="Download report (JSON)",
                data=report_to_json(report),
                file_name=f"{_safe_name(uploaded.name)}_report.json",
                mime="application/json",
                key=f"report_{res.table_name}",
                use_container_width=True,
            )
        with e3:
            if st.button("Prepare redacted file", key=f"prep_{res.table_name}", use_container_width=True):
                st.session_state[f"redact_ready_{res.table_name}"] = True
        with e4:
            if st.session_state.get(f"redact_ready_{res.table_name}"):
                redacted_bytes, redacted_name, mime = _build_redacted_export(uploaded, res, redact_mode, salt)
                if redacted_bytes is not None:
                    st.download_button(
                        label=f"Download redacted ({'hash' if redact_mode.startswith('Hash') else 'masked'})",
                        data=redacted_bytes,
                        file_name=redacted_name,
                        mime=mime,
                        key=f"dl_redacted_{res.table_name}",
                        use_container_width=True,
                    )

    st.write("")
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
- For very large files, the scanner reads a capped sample (configurable in the settings) for performance.
- For maximum privacy, run locally instead of uploading sensitive files to a hosted app.
            """
        )


def render_about():
    dark = st.session_state.get("dark_mode", False)
    page_header("About the Project", "What this tool is, how it detects PII, and how to use it safely.", icon="ℹ️")

    st.markdown('<div class="card">', unsafe_allow_html=True)
    st.markdown(
        """
### PII Leak Scanner
A simple tool that scans CSV/Excel files for **personally identifiable information (PII)** and **secrets** before you share them.

**What it can detect**
- Emails, phone numbers (including Egyptian formats), Egyptian national IDs
- Credit card numbers (Luhn-validated), IBANs, SSNs
- API keys / tokens / secrets / private-key blocks / JWT-like tokens
- IPv4 addresses
- Possible names/addresses using an ML column classifier (with a heuristic fallback)

**How it works**
1. **Rules (regex + validation):** fast, precise detection for structured patterns.
2. **ML (column-level):** uses column name + value statistics to flag likely PII even with generic column names.
3. **Risk scoring:** combines severity and how many columns are affected (0-100).

**Privacy**
- The app shows **masked examples only**.
- For maximum privacy, run locally (don't upload sensitive files to public hosts).
        """
    )
    st.markdown('</div>', unsafe_allow_html=True)

    st.write("")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown('<div class="card"><h4>Run locally</h4><p class="muted"><code>pip install -r requirements.txt</code><br><code>python train.py</code> (optional)<br><code>python -m streamlit run app.py</code></p></div>', unsafe_allow_html=True)
    with c2:
        st.markdown('<div class="card"><h4>Outputs</h4><p class="muted">Risk score, visual charts, per-column explanations, findings CSV/JSON report, and a redacted CSV (mask or SHA-256+salt).</p></div>', unsafe_allow_html=True)

    st.write("")
    st.markdown(
        """
        <div style="text-align:center; padding: 10px 0 6px 0;">
            <a class="dev-signature" href="https://github.com/" target="_blank" title="Kareem Tammam" style="-webkit-text-fill-color:transparent;">Kareem Tammam</a>
            <div class="dev-signature-sub">Crafted with passion</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
