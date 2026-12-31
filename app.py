import io
from typing import Dict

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
# Theme / Styling
# -----------------------------
def get_theme(mode: str) -> Dict:
    if mode == "Dark":
        return {
            "mode": "Dark",
            "bg": "#14181D",
            "surface": "#1C2229",
            "surface2": "#202831",
            "text": "#E7EBEE",
            "muted": "#A8B3BD",
            "border": "#2E3A44",
            "hero_a": "#2E5C63",
            "hero_b": "#3A6F78",
            "hero_c": "#567A6B",
            "accent": "#7FB0B8",
            "accent2": "#D9A06A",
            "shadow": "rgba(0,0,0,0.25)",
            "plot_paper": "rgba(0,0,0,0)",
            "plot_plot": "rgba(0,0,0,0)",
            "grid": "#2E3A44",
            "gauge_bg": "#1A2027",
            "risk": {"High": "#D46A5E", "Medium": "#D2A24A", "Low": "#5C93B8", "Safe": "#6AA37F"},
            "risk_soft": {
                "High": "background-color:#3A2525;color:#F0B0A8;font-weight:700;",
                "Medium": "background-color:#3A321F;color:#F0D48A;font-weight:700;",
                "Low": "background-color:#1F2E3A;color:#A9D0EA;font-weight:700;",
                "Safe": "background-color:#1F3328;color:#A8D8BA;font-weight:700;",
            },
            "pii_yes": "background-color:#3A2525;color:#F0B0A8;font-weight:700;",
            "pii_no": "color:#A8D8BA;font-weight:600;",
            "summary_good_bg": "#1C2A23",
            "summary_warn_bg": "#2C281B",
            "summary_bad_bg": "#2E211F",
            "good": "#6AA37F",
            "warn": "#D2A24A",
            "bad": "#D46A5E",
        }
    # Light
    return {
        "mode": "Light",
        "bg": "#F6F7F8",
        "surface": "#FFFFFF",
        "surface2": "#F3F6F7",
        "text": "#24323D",
        "muted": "#5F6F7A",
        "border": "#DCE5E8",
        "hero_a": "#2F5D62",
        "hero_b": "#3E7C86",
        "hero_c": "#6A8E7F",
        "accent": "#2F6F8F",
        "accent2": "#D97745",
        "shadow": "rgba(36, 50, 61, 0.06)",
        "plot_paper": "rgba(0,0,0,0)",
        "plot_plot": "rgba(0,0,0,0)",
        "grid": "#E6ECEF",
        "gauge_bg": "#F4F7F8",
        "risk": {"High": "#C85A4A", "Medium": "#D89B2B", "Low": "#3A7CA5", "Safe": "#3C8A5A"},
        "risk_soft": {
            "High": "background-color:#FBEAE8;color:#B94A3A;font-weight:700;",
            "Medium": "background-color:#FBF3E3;color:#A46A10;font-weight:700;",
            "Low": "background-color:#EAF2F8;color:#2E6B96;font-weight:700;",
            "Safe": "background-color:#EDF6F0;color:#2F7D57;font-weight:700;",
        },
        "pii_yes": "background-color:#FDF2F0;color:#B94A3A;font-weight:700;",
        "pii_no": "color:#2F7D57;font-weight:600;",
        "summary_good_bg": "#F7FBF8",
        "summary_warn_bg": "#FCFAF3",
        "summary_bad_bg": "#FDF7F6",
        "good": "#3C8A5A",
        "warn": "#D89B2B",
        "bad": "#C85A4A",
    }


def apply_theme_css(t: Dict):
    is_dark = t["mode"] == "Dark"
    badge_high_bg = "#3A2525" if is_dark else "#FBEAE8"
    badge_high_fg = "#F0B0A8" if is_dark else "#B94A3A"
    badge_high_bd = "#5A3330" if is_dark else "#F2CFC9"
    badge_med_bg = "#3A321F" if is_dark else "#FBF3E3"
    badge_med_fg = "#F0D48A" if is_dark else "#A46A10"
    badge_med_bd = "#5A4A28" if is_dark else "#F0DEB8"
    badge_low_bg = "#1F2E3A" if is_dark else "#EAF2F8"
    badge_low_fg = "#A9D0EA" if is_dark else "#2E6B96"
    badge_low_bd = "#314A5C" if is_dark else "#D3E4F0"
    badge_safe_bg = "#1F3328" if is_dark else "#EDF6F0"
    badge_safe_fg = "#A8D8BA" if is_dark else "#2F7D57"
    badge_safe_bd = "#2F4D3B" if is_dark else "#D2E8D9"

    st.markdown(
        f"""
        <style>
        .stApp {{
            background: {t['bg']};
            color: {t['text']};
        }}
        .block-container {{padding-top: 1.2rem; padding-bottom: 2rem; max-width: 1400px;}}

        /* Hero */
        .hero {{
            background: linear-gradient(120deg, {t['hero_a']} 0%, {t['hero_b']} 55%, {t['hero_c']} 100%);
            padding: 28px 28px 22px 28px;
            border-radius: 16px;
            color: #F8FAF9;
            box-shadow: 0 8px 24px {t['shadow']};
            margin-bottom: 18px;
            border: 1px solid rgba(255,255,255,0.10);
        }}
        .hero h1 {{margin: 0; font-size: 2.1rem; font-weight: 800; color: #F8FAF9; letter-spacing: -0.02em;}}
        .hero p {{margin: 8px 0 0 0; font-size: 1.0rem; color: rgba(248,250,249,0.92); max-width: 900px;}}
        .hero .chips {{margin-top: 14px; display: flex; flex-wrap: wrap; gap: 8px;}}
        .chip {{
            background: rgba(255,255,255,0.13);
            border: 1px solid rgba(255,255,255,0.20);
            padding: 6px 10px;
            border-radius: 999px;
            font-size: 0.82rem;
            color: #F8FAF9;
        }}

        /* Section title boxes */
        .section-box {{
            background: {t['surface2']};
            border: 1px solid {t['border']};
            border-left: 6px solid {t['hero_b']};
            padding: 14px 18px;
            border-radius: 12px;
            margin: 10px 0 14px 0;
            box-shadow: 0 2px 8px {t['shadow']};
        }}
        .section-box h3 {{margin: 0; color: {t['text']}; font-size: 1.15rem; font-weight: 700;}}
        .section-box .sub {{color: {t['muted']}; font-size: 0.92rem; margin-top: 4px;}}

        /* Metric cards */
        .metric-card {{
            background: {t['surface']};
            border: 1px solid {t['border']};
            border-radius: 14px;
            padding: 16px 16px 14px 16px;
            box-shadow: 0 2px 10px {t['shadow']};
            min-height: 110px;
        }}
        .metric-label {{color: {t['muted']}; font-size: 0.82rem; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600;}}
        .metric-value {{color: {t['text']}; font-size: 1.9rem; font-weight: 800; line-height: 1.1;}}
        .metric-delta {{margin-top: 8px; font-size: 0.9rem; font-weight: 600;}}

        /* Risk badges */
        .badge {{padding: 5px 12px; border-radius: 999px; font-weight: 700; display: inline-block; font-size: 0.84rem;}}
        .risk-high {{background: {badge_high_bg}; color: {badge_high_fg}; border: 1px solid {badge_high_bd};}}
        .risk-medium {{background: {badge_med_bg}; color: {badge_med_fg}; border: 1px solid {badge_med_bd};}}
        .risk-low {{background: {badge_low_bg}; color: {badge_low_fg}; border: 1px solid {badge_low_bd};}}
        .risk-safe {{background: {badge_safe_bg}; color: {badge_safe_fg}; border: 1px solid {badge_safe_bd};}}

        /* Info panels */
        .info-panel {{
            background: {t['surface']};
            border: 1px solid {t['border']};
            border-radius: 12px;
            padding: 16px 18px;
            margin: 8px 0 14px 0;
        }}
        .info-panel h4 {{margin: 0 0 8px 0; color: {t['text']};}}
        .info-panel p, .info-panel li {{color: {t['muted']}; font-size: 0.94rem;}}
        .info-panel ul {{margin: 0; padding-left: 18px;}}

        .summary-good {{border-left: 5px solid {t['good']}; background: {t['summary_good_bg']};}}
        .summary-warn {{border-left: 5px solid {t['warn']}; background: {t['summary_warn_bg']};}}
        .summary-bad {{border-left: 5px solid {t['bad']}; background: {t['summary_bad_bg']};}}

        .legend-row {{display:flex; gap:14px; flex-wrap:wrap; margin-top:10px;}}
        .legend-item {{display:flex; align-items:center; gap:8px; color:{t['muted']}; font-size:0.88rem;}}
        .dot {{width:10px; height:10px; border-radius:50%; display:inline-block;}}
        .small-muted {{color:{t['muted']}; font-size:0.86rem; line-height: 1.6;}}

        /* Signature */
        .signature-wrap {{
            margin-top: 18px;
            padding: 14px 16px;
            border-radius: 12px;
            background: {t['surface2']};
            border: 1px solid {t['border']};
            text-align: center;
        }}
        .signature-label {{
            display: block;
            font-size: 0.72rem;
            color: {t['muted']};
            letter-spacing: 0.08em;
            text-transform: uppercase;
            margin-bottom: 4px;
        }}
        .signature-name {{
            display: inline-block;
            font-size: 1.35rem;
            font-weight: 800;
            letter-spacing: 0.01em;
            text-decoration: none;
            background: linear-gradient(120deg, {t['accent']} 0%, {t['hero_b']} 45%, {t['accent2']} 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            transition: transform 0.18s ease, filter 0.18s ease, letter-spacing 0.18s ease;
            cursor: pointer;
            position: relative;
        }}
        .signature-name:hover {{
            transform: translateY(-2px) scale(1.02);
            filter: drop-shadow(0 4px 10px rgba(0,0,0,0.18));
            letter-spacing: 0.03em;
        }}
        .signature-name:active {{ transform: translateY(0px) scale(0.99); }}
        .signature-name::after {{
            content: "";
            display: block;
            height: 2px;
            width: 100%;
            margin-top: 4px;
            border-radius: 999px;
            background: linear-gradient(90deg, {t['accent']}, {t['accent2']});
            transform: scaleX(0.25);
            transform-origin: center;
            transition: transform 0.22s ease;
            opacity: 0.85;
        }}
        .signature-name:hover::after {{ transform: scaleX(1); }}
        [data-testid="stDataFrame"] {{ border: 1px solid {t['border']}; border-radius: 10px; overflow: hidden; }}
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


def metric_card(label: str, value: str, delta: str = "", delta_color: str = "#5F6F7A"):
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


def render_signature():
    st.markdown(
        """
        <div class="signature-wrap">
            <span class="signature-label">made by</span>
            <a class="signature-name" href="https://github.com/" target="_blank" title="Kareem Tammam">Kareem Tammam</a>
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


def make_risk_gauge(score: int, level: str, t: Dict):
    color = t["risk"].get(level, t["accent"])
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": "/100", "font": {"size": 42, "color": t["text"]}},
            title={"text": f"Overall Risk ({level})", "font": {"size": 18, "color": t["muted"]}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": t["muted"], "tickfont": {"color": t["muted"]}},
                "bar": {"color": color, "thickness": 0.35},
                "bgcolor": t["gauge_bg"],
                "borderwidth": 1,
                "bordercolor": t["border"],
                "steps": [
                    {"range": [0, 35], "color": "rgba(106,163,127,0.18)" if t["mode"] == "Dark" else "#EAF3EE"},
                    {"range": [35, 70], "color": "rgba(210,162,74,0.18)" if t["mode"] == "Dark" else "#FBF5E6"},
                    {"range": [70, 100], "color": "rgba(212,106,94,0.18)" if t["mode"] == "Dark" else "#F9ECEA"},
                ],
                "threshold": {"line": {"color": t["text"], "width": 3}, "thickness": 0.8, "value": score},
            },
        )
    )
    fig.update_layout(
        paper_bgcolor=t["plot_paper"],
        plot_bgcolor=t["plot_plot"],
        margin=dict(l=20, r=20, t=50, b=10),
        height=280,
        font={"color": t["text"]},
    )
    return fig


def make_pii_donut(pii_count: int, safe_count: int, t: Dict):
    fig = go.Figure(
        data=[
            go.Pie(
                labels=["PII / Sensitive", "Safe"],
                values=[pii_count, safe_count],
                hole=0.62,
                marker=dict(colors=[t["accent2"], t["risk"]["Safe"]], line=dict(color=t["surface"], width=2)),
                textinfo="label+value",
                textfont=dict(color=t["text"], size=13),
                hovertemplate="%{label}: %{value} columns<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        title=dict(text="PII vs Safe Columns", font=dict(size=18, color=t["muted"])),
        paper_bgcolor=t["plot_paper"],
        plot_bgcolor=t["plot_plot"],
        margin=dict(l=10, r=10, t=50, b=10),
        height=280,
        showlegend=True,
        legend=dict(font=dict(color=t["muted"])),
        annotations=[dict(text=f"{pii_count} PII", x=0.5, y=0.5, font_size=18, font_color=t["text"], showarrow=False)],
    )
    return fig


def make_confidence_bar(findings, t: Dict):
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
        color_discrete_map=t["risk"],
        text="Confidence (%)",
        hover_data={"Type": True, "Risk": True, "Confidence (%)": True},
    )
    fig.update_traces(texttemplate="%{text:.0f}%", textposition="outside", cliponaxis=False)
    fig.update_layout(
        title=dict(text="Confidence by Column (higher = more likely PII)", font=dict(size=18, color=t["muted"])),
        paper_bgcolor=t["plot_paper"],
        plot_bgcolor=t["plot_plot"],
        margin=dict(l=10, r=30, t=50, b=10),
        height=max(280, 45 * len(df) + 80),
        xaxis=dict(range=[0, 115], gridcolor=t["grid"], color=t["muted"], title="Confidence (%)"),
        yaxis=dict(color=t["muted"], title=""),
        legend=dict(font=dict(color=t["muted"])),
        font=dict(color=t["text"]),
    )
    return fig


def make_type_chart(findings, t: Dict):
    counts: Dict[str, int] = {}
    for f in findings:
        if not f.is_pii:
            continue
        for tt in f.pii_types:
            counts[tt] = counts.get(tt, 0) + 1
    if not counts:
        return None
    df = pd.DataFrame({"PII Type": list(counts.keys()), "Columns": list(counts.values())})
    df = df.sort_values("Columns", ascending=False)
    palette = (
        ["#3A7CA5", "#D97745", "#5B8C72", "#C89B3C", "#7A6A86", "#3E7C86", "#C85A4A", "#6B7C86"]
        if t["mode"] == "Light"
        else ["#5C93B8", "#D9A06A", "#6AA37F", "#D2A24A", "#9A8AA5", "#7FB0B8", "#D46A5E", "#A8B3BD"]
    )
    fig = px.bar(
        df,
        x="PII Type",
        y="Columns",
        color="PII Type",
        text="Columns",
        color_discrete_sequence=palette,
    )
    fig.update_traces(textposition="outside")
    fig.update_layout(
        title=dict(text="Detected PII Types (count of columns)", font=dict(size=18, color=t["muted"])),
        paper_bgcolor=t["plot_paper"],
        plot_bgcolor=t["plot_plot"],
        margin=dict(l=10, r=10, t=50, b=10),
        height=320,
        xaxis=dict(color=t["muted"], title=""),
        yaxis=dict(color=t["muted"], gridcolor=t["grid"], title="Columns"),
        showlegend=False,
        font=dict(color=t["text"]),
    )
    return fig


def make_risk_distribution(findings, t: Dict):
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
        color_discrete_map=t["risk"],
    )
    fig.update_traces(textposition="outside")
    fig.update_layout(
        title=dict(text="Risk Level Distribution", font=dict(size=18, color=t["muted"])),
        paper_bgcolor=t["plot_paper"],
        plot_bgcolor=t["plot_plot"],
        margin=dict(l=10, r=10, t=50, b=10),
        height=320,
        xaxis=dict(color=t["muted"], title=""),
        yaxis=dict(color=t["muted"], gridcolor=t["grid"], title="Columns"),
        showlegend=False,
        font=dict(color=t["text"]),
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


def result_explanation(t: Dict):
    st.markdown(
        f"""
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
                <div class="legend-item"><span class="dot" style="background:{t['risk']['High']}"></span>High risk</div>
                <div class="legend-item"><span class="dot" style="background:{t['risk']['Medium']}"></span>Medium risk</div>
                <div class="legend-item"><span class="dot" style="background:{t['risk']['Low']}"></span>Low risk</div>
                <div class="legend-item"><span class="dot" style="background:{t['risk']['Safe']}"></span>Safe</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def main():
    # Sidebar (theme + settings)
    with st.sidebar:
        st.markdown("## Appearance")
        theme_mode = st.radio("Theme", ["Light", "Dark"], horizontal=True, index=0, help="Switch between light and dark mode.")
        st.markdown("---")
        st.markdown("## Scan Settings")
        max_rows = st.slider("Max rows to read per sheet", 200, 20000, 5000, step=100,
                             help="For big files, the scanner reads a sample to stay fast.")
        sample_per_col = st.slider("Sample values per column", 50, 1000, 200, step=50,
                                   help="How many values per column to inspect.")
        st.markdown("---")
        st.markdown("## Redaction / Export")
        redact_mode = st.radio("Redaction mode", ["Mask (recommended)", "Hash (SHA-256 + salt)"], index=0,
                               help="Mask hides part of the value. Hash replaces it with a salted hash (irreversible).")
        salt = st.text_input("Salt (for hash mode)", value="pii-leak-scanner")
        st.markdown("---")
        st.markdown("## Quick guide")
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
        st.caption("Tip: for sensitive files, run locally instead of uploading to a public hosted app.")
        render_signature()

    t = get_theme(theme_mode)
    apply_theme_css(t)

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
                """<div class="info-panel"><h4>Personal identifiers</h4>
                <ul><li>Email addresses</li><li>Phone numbers (incl. Egypt)</li><li>Names / addresses (ML)</li><li>National IDs / SSN</li></ul></div>""",
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                """<div class="info-panel"><h4>Financial & sensitive</h4>
                <ul><li>Credit card numbers (Luhn)</li><li>IBANs</li><li>Other sensitive IDs</li></ul></div>""",
                unsafe_allow_html=True,
            )
        with c3:
            st.markdown(
                """<div class="info-panel"><h4>Secrets & technical IDs</h4>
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
        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        # Signature visible on home screen too
        st.markdown(
            """
            <div style="text-align:center; padding: 10px 0 6px 0;">
                <span class="signature-label">made by</span>
                <a class="signature-name" href="https://github.com/" target="_blank" title="Kareem Tammam">Kareem Tammam</a>
            </div>
            """,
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
        st.plotly_chart(make_risk_gauge(report["overall_risk_score"], report["overall_risk_level"], t), use_container_width=True)
    with top[1]:
        metric_card("Overall risk", f"{report['overall_risk_score']}/100", report["overall_risk_level"], t["risk"].get(report["overall_risk_level"], t["muted"]))
    with top[2]:
        metric_card("Tables scanned", str(report["tables_scanned"]), "sheets/files detected", t["risk"]["Low"])
    with top[3]:
        metric_card("Columns scanned", str(report["total_columns"]), "total columns checked", t["hero_c"])
    with top[4]:
        pii_delta_color = t["bad"] if report["total_pii_columns"] > 0 else t["good"]
        pii_delta = "needs review" if report["total_pii_columns"] > 0 else "no PII detected"
        metric_card("PII columns flagged", str(report["total_pii_columns"]), pii_delta, pii_delta_color)

    st.markdown(
        f"""
        <div class="info-panel {summary_class(main_res.risk_level)}">
            <h4>Plain-English summary</h4>
            <p style="margin:0;">{human_summary(main_res)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    result_explanation(t)

    # Visuals
    section_title("3) Visual insights", "Charts to understand what was detected")
    chart_left, chart_right = st.columns(2)
    with chart_left:
        st.plotly_chart(make_pii_donut(len(main_res.pii_columns), len(main_res.safe_columns), t), use_container_width=True)
    with chart_right:
        st.plotly_chart(make_risk_distribution(main_res.findings, t), use_container_width=True)

    chart_left2, chart_right2 = st.columns(2)
    with chart_left2:
        fig = make_type_chart(main_res.findings, t)
        if fig:
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.markdown('<div class="info-panel summary-good"><h4>No PII type chart</h4><p>No PII types were detected, so there is nothing to plot here.</p></div>', unsafe_allow_html=True)
    with chart_right2:
        fig = make_confidence_bar(main_res.findings, t)
        if fig:
            st.plotly_chart(fig, use_container_width=True)

    # Per table details
    for res in results:
        section_title(f"4) Column findings — {res.table_name}", "Detailed per-column results (masked examples only)")
        info_c1, info_c2, info_c3 = st.columns(3)
        with info_c1:
            metric_card("Table risk", f"{res.risk_score}/100", res.risk_level, t["risk"].get(res.risk_level, t["muted"]))
        with info_c2:
            metric_card("Rows scanned", str(res.row_count), "sampled/capped for performance", t["risk"]["Low"])
        with info_c3:
            metric_card("Flagged columns", f"{len(res.pii_columns)}/{res.column_count}", "PII / total", t["bad"] if res.pii_columns else t["good"])

        display_rows = summarize_findings_for_display(res)
        df_display = pd.DataFrame(display_rows)

        def style_risk(val):
            return t["risk_soft"].get(val, "")

        def style_pii(val):
            if str(val).strip().lower() == "yes":
                return t["pii_yes"]
            return t["pii_no"]

        try:
            styled = df_display.style.map(style_risk, subset=["Risk"]).map(style_pii, subset=["PII?"])
            st.dataframe(styled, use_container_width=True, hide_index=True, height=min(420, 45 * len(df_display) + 60))
        except Exception:
            st.dataframe(df_display, use_container_width=True, hide_index=True)

        pii_findings = [f for f in res.findings if f.is_pii]
        if pii_findings:
            with st.expander(f"Plain-English explanation for flagged columns ({len(pii_findings)})", expanded=True):
                for f in pii_findings:
                    color = t["risk"].get(f.risk_level, t["muted"])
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
            st.markdown('<div class="info-panel summary-good"><h4>No PII columns detected</h4><p>No obvious sensitive columns were found in this table based on current rules and model.</p></div>', unsafe_allow_html=True)

        # Exports
        section_title("5) Export & redaction", "Download reports or a cleaned (redacted) copy")
        export_cols = st.columns(4)
        with export_cols[0]:
            st.download_button(
                label="Download findings (CSV)",
                data=findings_to_csv_bytes(res),
                file_name=f"{_safe_name(res.table_name)}_findings.csv",
                mime="text/csv",
                key=f"findings_{res.table_name}",
                use_container_width=True,
            )
        with export_cols[1]:
            st.download_button(
                label="Download report (JSON)",
                data=report_to_json(report),
                file_name=f"{_safe_name(uploaded.name)}_report.json",
                mime="application/json",
                key=f"report_{res.table_name}",
                use_container_width=True,
            )
        with export_cols[2]:
            if st.button("Prepare redacted file", key=f"prep_{res.table_name}", use_container_width=True):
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

    # Footer signature
    st.markdown(
        """
        <div style="margin-top:10px; text-align:center; padding: 10px 0 6px 0;">
            <span class="signature-label">made by</span>
            <a class="signature-name" href="https://github.com/" target="_blank" title="Kareem Tammam">Kareem Tammam</a>
        </div>
        """,
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()
