"""Page content, plain-English explanations and visualizations for PII Leak Scanner."""

import io
from typing import Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import plotly.io as pio
import streamlit as st
import streamlit.components.v1 as components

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
from rules import RuleMatch
from scanner import ColumnFinding, TableScanResult, scan_tables
from style import PII_TYPE_PALETTE, RISK_COLORS, get_colors, kpi_card, page_header, render_signature


def _full_width() -> dict:
    """Compatible with both old and new Streamlit versions."""
    try:
        import streamlit as _st
        parts = _st.__version__.split(".")
        ver = (int(parts[0]), int(parts[1]))
    except Exception:
        ver = (1, 60)
    return {"width": "stretch"} if ver >= (1, 50) else {"use_container_width": True}

# -----------------------------------------------------------------------------
# Safe shared Plotly helpers (never pass duplicate keyword arguments)
# -----------------------------------------------------------------------------

def _plot_layout(dark: bool, title: str = "", height: int = 320, showlegend: bool = False) -> dict:
    c = get_colors(dark)
    layout = dict(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color=c["text"]),
        margin=dict(l=12, r=12, t=50 if title else 20, b=12),
        height=height,
        showlegend=showlegend,
    )
    if title:
        layout["title"] = dict(text=title, font=dict(color=c["text"], size=16, family="Inter"))
    if showlegend:
        layout["legend"] = dict(font=dict(color=c["text_muted"]), title=dict(font=dict(color=c["text_muted"])))
    return layout


def _apply_layout(fig, dark: bool, title: str = "", height: int = 320, showlegend: bool = False):
    fig.update_layout(**_plot_layout(dark, title=title, height=height, showlegend=showlegend))
    return fig


def _style_axes(
    fig,
    dark: bool,
    x_title: str = "",
    y_title: str = "",
    x_range=None,
    y_range=None,
    y_autorange: str = None,
):
    c = get_colors(dark)
    x_axis = dict(
        gridcolor=c["border"],
        zerolinecolor=c["border"],
        linecolor=c["border"],
        color=c["text_muted"],
        tickfont=dict(color=c["text_muted"]),
        title=dict(text=x_title, font=dict(color=c["text_muted"])),
    )
    if x_range is not None:
        x_axis["range"] = x_range
    fig.update_xaxes(**x_axis)

    y_axis = dict(
        gridcolor=c["border"],
        zerolinecolor=c["border"],
        linecolor=c["border"],
        color=c["text_muted"],
        tickfont=dict(color=c["text_muted"]),
        title=dict(text=y_title, font=dict(color=c["text_muted"])),
    )
    if y_range is not None:
        y_axis["range"] = y_range
    if y_autorange is not None:
        y_axis["autorange"] = y_autorange
    fig.update_yaxes(**y_axis)
    return fig


def _chart(fig, note: str = "", dark: bool = False, animate: bool = False, height: int = None):
    """Display a chart with a short plain-English explanation underneath."""
    if fig is None:
        return
    if animate and getattr(fig, "frames", None):
        c = get_colors(dark)
        fig_id = f"chart_{abs(hash((id(fig), note, dark, height))) % 10_000_000}"
        # auto-play once on load; click chart for effect; buttons remain interactive
        post = (
            "try{"
            f"var gd=document.getElementById('{fig_id}');"
            "if(gd&&gd.data){"
            "Plotly.animate(gd,null,{frame:{duration:700,redraw:true},transition:{duration:500,easing:'cubic-in-out'},fromcurrent:true});"
            "gd.style.cursor='pointer';"
            "gd.on('plotly_click',function(){"
            "  var hasV100=false;"
            "  if(gd._transitionData&&gd._transitionData._frames){hasV100=gd._transitionData._frames.some(function(f){return f.name==='v100';});}"
            "  if(!hasV100 && gd.layout && gd.layout.updatemenus){hasV100=true;}" 
            "  try{"
            "    Plotly.animate(gd,['v100'],{frame:{duration:900,redraw:true},transition:{duration:800,easing:'cubic-in-out'},mode:'immediate'});"
            "  }catch(e2){"
            "    Plotly.animate(gd,null,{frame:{duration:500,redraw:true},transition:{duration:400,easing:'bounce'},fromcurrent:false});"
            "  }"
            "});"
            "gd.on('plotly_hover',function(){gd.style.filter='drop-shadow(0 0 14px rgba(37,99,235,0.35))';});"
            "gd.on('plotly_unhover',function(){gd.style.filter='none';});"
            "}"
            "}catch(e){}"
        )
        html = pio.to_html(
            fig,
            include_plotlyjs="cdn",
            full_html=False,
            div_id=fig_id,
            config={"displayModeBar": False, "responsive": True},
            post_script=post,
        )
        h = int(height or fig.layout.height or 320) + 30
        # Streamlit 1.61 uses components.html (deprecated warning) / iframe differs.
        # Use components.html when available for broad compatibility.
        _html_renderer = getattr(components, "html", None) or getattr(components, "iframe", None)
        _html_renderer(
            f"""<div style="width:100%; transition: transform .25s ease, filter .25s ease; border-radius:14px;"
                 onmouseover="this.style.transform='scale(1.01)'; this.style.filter='drop-shadow(0 10px 22px rgba(37,99,235,0.18))';"
                 onmouseout="this.style.transform='scale(1)'; this.style.filter='none';">{html}</div>""",
            height=h,
            scrolling=False,
        )
    else:
        st.plotly_chart(fig, **_full_width())
    if note:
        c = get_colors(dark)
        st.markdown(
            f'<div style="font-size:0.82rem; color:{c["text_muted"]}; margin-top:-0.6rem; margin-bottom:0.8rem;">'
            f'&#128161; {note}</div>',
            unsafe_allow_html=True,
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


def _human_summary(res: TableScanResult) -> str:
    if res.risk_level == "High":
        return (
            f"This file has a <b>HIGH</b> leak risk ({res.risk_score}/100). "
            f"We found <b>{len(res.pii_columns)}</b> sensitive column(s) out of {res.column_count}. "
            "Do not share this file as-is — mask, hash, or remove the flagged columns first."
        )
    if res.risk_level == "Medium":
        return (
            f"This file has a <b>MEDIUM</b> leak risk ({res.risk_score}/100). "
            f"Some columns look sensitive (<b>{len(res.pii_columns)}</b> flagged). "
            "Review and mask them before sharing."
        )
    if res.risk_level == "Low":
        return (
            f"This file has a <b>LOW</b> leak risk ({res.risk_score}/100). "
            "A small number of columns may contain personal data. Review the flagged columns before sharing."
        )
    return (
        f"This file looks <b>SAFE</b> ({res.risk_score}/100). "
        "No obvious PII columns were detected by the rules/model. "
        "Still do a quick manual check for sensitive business data."
    )


def _summary_class(level: str) -> str:
    return {"High": "result-bad", "Medium": "result-warn"}.get(level, "result-good")


# -----------------------------------------------------------------------------
# Visualizations (all theme-aware; every layout/axes call is duplicate-free)
# -----------------------------------------------------------------------------

def make_risk_gauge(score: int, level: str, dark: bool, animate: bool = False):
    c = get_colors(dark)
    color = RISK_COLORS.get(level, c["primary"])
    value = 0 if animate else score
    threshold_value = 0 if animate else score
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=value,
            number={"suffix": "/100", "font": {"size": 40, "color": c["text"], "family": "Inter"}},
            title={"text": f"Overall Risk ({level})", "font": {"size": 16, "color": c["text_muted"], "family": "Inter"}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": c["text_muted"], "tickfont": {"color": c["text_muted"]}},
                "bar": {"color": color, "thickness": 0.32},
                "bgcolor": c["surface"],
                "borderwidth": 1,
                "bordercolor": c["border"],
                "steps": [
                    {"range": [0, 35], "color": "rgba(16,185,129,0.14)"},
                    {"range": [35, 70], "color": "rgba(245,158,11,0.14)"},
                    {"range": [70, 100], "color": "rgba(239,68,68,0.14)"},
                ],
                "threshold": {"line": {"color": c["text"], "width": 3}, "thickness": 0.75, "value": threshold_value},
            },
        )
    )
    fig = _apply_layout(fig, dark, height=310)

    if animate:
        # Sweep 0 -> 100 -> target score (auto-plays on load via _chart post_script)
        frame_values = list(range(0, 101, 5)) + [100, 85, 100, score]
        frames = []
        for v in frame_values:
            frames.append(go.Frame(
                name=f"v{v}",
                data=[go.Indicator(
                    mode="gauge+number",
                    value=v,
                    number={"suffix": "/100", "font": {"size": 40, "color": c["text"], "family": "Inter"}},
                    title={"text": f"Overall Risk ({level})", "font": {"size": 16, "color": c["text_muted"], "family": "Inter"}},
                    gauge={
                        "axis": {"range": [0, 100], "tickcolor": c["text_muted"], "tickfont": {"color": c["text_muted"]}},
                        "bar": {"color": color, "thickness": 0.32},
                        "bgcolor": c["surface"],
                        "borderwidth": 1,
                        "bordercolor": c["border"],
                        "steps": [
                            {"range": [0, 35], "color": "rgba(16,185,129,0.14)"},
                            {"range": [35, 70], "color": "rgba(245,158,11,0.14)"},
                            {"range": [70, 100], "color": "rgba(239,68,68,0.14)"},
                        ],
                        "threshold": {"line": {"color": c["text"], "width": 3}, "thickness": 0.75, "value": v},
                    },
                )]
            ))
        fig.frames = frames
        fig.update_layout(
            updatemenus=[dict(
                type="buttons",
                direction="left",
                x=0.5, xanchor="center", y=-0.08, yanchor="top",
                pad=dict(t=10, r=10),
                bgcolor=c["surface"], bordercolor=c["border"], borderwidth=1,
                font=dict(color=c["text"], size=12, family="Inter"),
                buttons=[
                    dict(label="? Play", method="animate",
                         args=[None, {"frame": {"duration": 45, "redraw": True},
                                      "transition": {"duration": 35, "easing": "cubic-in-out"},
                                      "fromcurrent": True, "mode": "immediate"}]),
                    dict(label="Hit 100", method="animate",
                         args=[[f"v100"], {"frame": {"duration": 600, "redraw": True},
                                           "transition": {"duration": 500, "easing": "cubic-in-out"},
                                           "mode": "immediate"}]),
                    dict(label=f"Score {score}", method="animate",
                         args=[[f"v{score}"], {"frame": {"duration": 500, "redraw": True},
                                               "transition": {"duration": 400, "easing": "cubic-in-out"},
                                               "mode": "immediate"}]),
                ],
            )]
        )
    return fig


def make_pii_donut(pii_count: int, safe_count: int, dark: bool, animate: bool = False):
    c = get_colors(dark)
    values = [pii_count, safe_count]
    if sum(values) == 0:
        return None
    start_vals = [max(1, pii_count), 0] if animate else values
    fig = go.Figure(
        data=[
            go.Pie(
                labels=["PII / Sensitive", "Safe"],
                values=start_vals,
                hole=0.62,
                marker=dict(colors=["#EF4444", "#10B981"], line=dict(color=c["surface"], width=2)),
                textinfo="label+value",
                textfont=dict(color=c["text"], size=13),
                hovertemplate="%{label}: %{value} columns<extra></extra>",
                pull=[0.06, 0.02],
                rotation=90,
                sort=False,
            )
        ]
    )
    fig = _apply_layout(fig, dark, title="PII vs Safe Columns", height=300, showlegend=True)
    fig.add_annotation(text=f"{pii_count} PII", x=0.5, y=0.5, font_size=18, font_color=c["text"], showarrow=False)
    fig.update_traces(selector=dict(type="pie"), hoverinfo="label+value+percent")
    fig.update_layout(transition={"duration": 500, "easing": "cubic-in-out"})
    if animate:
        fig.frames = [
            go.Frame(name="start", data=[go.Pie(labels=["PII / Sensitive", "Safe"], values=[1, 0], hole=0.62,
                    marker=dict(colors=["#EF4444", "#10B981"], line=dict(color=c["surface"], width=2)),
                    textinfo="label+value", textfont=dict(color=c["text"], size=13), pull=[0.08, 0], rotation=90, sort=False)]),
            go.Frame(name="mid", data=[go.Pie(labels=["PII / Sensitive", "Safe"], values=[pii_count, max(1, safe_count // 2)], hole=0.62,
                    marker=dict(colors=["#EF4444", "#10B981"], line=dict(color=c["surface"], width=2)),
                    textinfo="label+value", textfont=dict(color=c["text"], size=13), pull=[0.06, 0.02], rotation=180, sort=False)]),
            go.Frame(name="final", data=[go.Pie(labels=["PII / Sensitive", "Safe"], values=values, hole=0.62,
                    marker=dict(colors=["#EF4444", "#10B981"], line=dict(color=c["surface"], width=2)),
                    textinfo="label+value", textfont=dict(color=c["text"], size=13), pull=[0.06, 0.02], rotation=360, sort=False)]),
        ]
        fig.update_layout(updatemenus=[dict(
            type="buttons", direction="left", x=0.5, xanchor="center", y=-0.12, yanchor="top",
            bgcolor=c["surface"], bordercolor=c["border"], font=dict(color=c["text"], size=12),
            buttons=[dict(label="? Replay", method="animate", args=[["start", "mid", "final"], {"frame": {"duration": 600, "redraw": True}, "transition": {"duration": 500, "easing": "cubic-in-out"}, "fromcurrent": True}])],
        )])
    return fig


def make_risk_distribution(findings, dark: bool, animate: bool = False):
    order = ["High", "Medium", "Low", "Safe"]
    counts = {k: 0 for k in order}
    for f in findings:
        counts[f.risk_level] = counts.get(f.risk_level, 0) + 1
    vals = [counts[o] for o in order]
    y0 = [0 for _ in vals] if animate else vals
    df = pd.DataFrame({"Risk Level": order, "Columns": y0})
    fig = px.bar(df, x="Risk Level", y="Columns", color="Risk Level", text=[counts[o] for o in order],
                 color_discrete_map=RISK_COLORS)
    fig.update_traces(textposition="outside", cliponaxis=False,
                      hovertemplate="<b>%{x}</b><br>Columns: %{y}<extra></extra>")
    fig = _apply_layout(fig, dark, title="Risk Level Distribution", height=320)
    _style_axes(fig, dark, y_title="Columns")
    fig.update_layout(transition={"duration": 500, "easing": "cubic-in-out"}, bargap=0.28)
    if animate:
        # grow bars from 0 -> final
        fig.frames = [
            go.Frame(name="start", data=[go.Bar(x=order, y=[0, 0, 0, 0], text=vals, textposition="outside")]),
            go.Frame(name="final", data=[go.Bar(x=order, y=vals, text=vals, textposition="outside")]),
        ]
        fig.update_layout(updatemenus=[dict(
            type="buttons", direction="left", x=0.5, xanchor="center", y=-0.12, yanchor="top",
            bgcolor=get_colors(dark)["surface"], bordercolor=get_colors(dark)["border"], font=dict(color=get_colors(dark)["text"], size=12),
            buttons=[
                dict(label="? Replay", method="animate", args=[["start", "final"], {"frame": {"duration": 600, "redraw": True}, "transition": {"duration": 500, "easing": "cubic-in-out"}, "fromcurrent": True}]),
            ],
        )])
    return fig


def make_type_chart(findings, dark: bool, animate: bool = False):
    counts: Dict[str, int] = {}
    for f in findings:
        if not f.is_pii:
            continue
        for t in f.pii_types:
            counts[t] = counts.get(t, 0) + 1
    if not counts:
        return None
    df = pd.DataFrame({"PII Type": list(counts.keys()), "Columns": list(counts.values())}).sort_values("Columns", ascending=False)
    x = df["PII Type"].tolist()
    y = df["Columns"].tolist()
    y0 = [0] * len(y) if animate else y
    df0 = pd.DataFrame({"PII Type": x, "Columns": y0})
    fig = px.bar(df0, x="PII Type", y="Columns", color="PII Type", text=y,
                 color_discrete_sequence=PII_TYPE_PALETTE)
    fig.update_traces(textposition="outside", cliponaxis=False,
                      hovertemplate="<b>%{x}</b><br>Columns: %{y}<extra></extra>")
    fig = _apply_layout(fig, dark, title="Detected PII Types (column count)", height=330)
    _style_axes(fig, dark, y_title="Columns")
    fig.update_layout(transition={"duration": 500, "easing": "cubic-in-out"}, bargap=0.3)
    if animate:
        fig.frames = [
            go.Frame(name="start", data=[go.Bar(x=x, y=[0]*len(y), text=y, textposition="outside")]),
            go.Frame(name="final", data=[go.Bar(x=x, y=y, text=y, textposition="outside")]),
        ]
        fig.update_layout(updatemenus=[dict(
            type="buttons", direction="left", x=0.5, xanchor="center", y=-0.15, yanchor="top",
            bgcolor=get_colors(dark)["surface"], bordercolor=get_colors(dark)["border"], font=dict(color=get_colors(dark)["text"], size=12),
            buttons=[dict(label="? Replay", method="animate", args=[["start", "final"], {"frame": {"duration": 600, "redraw": True}, "transition": {"duration": 500, "easing": "cubic-in-out"}, "fromcurrent": True}])],
        )])
    return fig


def make_top_risky(findings, dark: bool):
    risky = [f for f in findings if f.is_pii]
    if not risky:
        return None
    risky = sorted(risky, key=lambda x: x.confidence, reverse=True)[:10]
    df = pd.DataFrame({
        "Column": [f.column for f in risky],
        "Confidence (%)": [round(f.confidence * 100, 1) for f in risky],
        "Risk": [f.risk_level for f in risky],
    })
    fig = px.bar(df, x="Confidence (%)", y="Column", orientation="h", color="Risk",
                 color_discrete_map=RISK_COLORS, text="Confidence (%)",
                 hover_data={"Risk": True, "Confidence (%)": True})
    fig.update_traces(texttemplate="%{text:.0f}%", textposition="outside", cliponaxis=False)
    fig = _apply_layout(fig, dark, title="Top 10 Riskiest Columns", height=max(300, 38 * len(df) + 80))
    _style_axes(fig, dark, x_title="Confidence (%)", x_range=[0, 115], y_autorange="reversed")
    return fig


def make_confidence_bar(findings, dark: bool):
    if not findings:
        return None
    rows = [{
        "Column": f.column,
        "Confidence": round(f.confidence * 100, 1),
        "Model": round(f.model_probability * 100, 1),
        "Risk": f.risk_level,
        "PII?": "Yes" if f.is_pii else "No",
    } for f in findings]
    df = pd.DataFrame(rows).sort_values(["Confidence", "Column"], ascending=[True, True])
    fig = px.bar(df, x="Confidence", y="Column", color="Risk", orientation="h",
                 color_discrete_map=RISK_COLORS, text="Confidence",
                 hover_data={"Model": True, "PII?": True, "Risk": True})
    fig.update_traces(texttemplate="%{text:.0f}%", textposition="outside", cliponaxis=False)
    fig = _apply_layout(fig, dark, title="Confidence by Column (all columns)",
                        height=max(300, 38 * len(df) + 85), showlegend=True)
    _style_axes(fig, dark, x_title="Confidence (%)", x_range=[0, 115])
    return fig


def make_confidence_histogram(findings, dark: bool):
    if not findings:
        return None
    c = get_colors(dark)
    values = [round(f.confidence * 100, 1) for f in findings]
    fig = go.Figure(go.Histogram(
        x=values,
        nbinsx=10,
        marker=dict(color=c["primary"], line=dict(color=c["surface"], width=1)),
        hovertemplate="Confidence %{x}%<br>%{y} columns<extra></extra>",
    ))
    fig = _apply_layout(fig, dark, title="Confidence Distribution Across Columns", height=320)
    _style_axes(fig, dark, x_title="Confidence (%)", y_title="Number of columns")
    return fig


def make_model_vs_rules_scatter(findings, dark: bool):
    if not findings:
        return None
    rows = [{
        "Column": f.column,
        "Rule confidence (%)": round(f.confidence * 100, 1),
        "ML probability (%)": round(f.model_probability * 100, 1),
        "Risk": f.risk_level,
        "Rules hit": sum(1 for r in f.rule_matches if r.matches > 0),
    } for f in findings]
    df = pd.DataFrame(rows)
    fig = px.scatter(df, x="ML probability (%)", y="Rule confidence (%)", color="Risk",
                     size="Rules hit", hover_name="Column", text="Column",
                     color_discrete_map=RISK_COLORS, size_max=22)
    fig.update_traces(textposition="top center", textfont=dict(size=9))
    fig = _apply_layout(fig, dark, title="ML Probability vs Rule Confidence", height=340, showlegend=True)
    _style_axes(fig, dark, x_title="ML model probability (%)", y_title="Combined rule confidence (%)",
                x_range=[-5, 105], y_range=[-5, 105])
    return fig


def make_detection_mix(findings, dark: bool, animate: bool = False):
    rule_only = both = model_only = 0
    for f in findings:
        if not f.is_pii:
            continue
        has_rule = any(r.matches > 0 for r in f.rule_matches)
        has_model = f.model_probability >= 0.5
        if has_rule and has_model:
            both += 1
        elif has_rule:
            rule_only += 1
        else:
            model_only += 1
    if (rule_only + both + model_only) == 0:
        return None
    x = ["Rules + ML", "Rules only", "ML / Heuristic only"]
    y = [both, rule_only, model_only]
    y0 = [0, 0, 0] if animate else y
    df = pd.DataFrame({"Detection Source": x, "Columns": y0})
    fig = px.bar(df, x="Detection Source", y="Columns", color="Detection Source", text=y,
                 color_discrete_sequence=["#2563EB", "#F59E0B", "#10B981"])
    fig.update_traces(textposition="outside", cliponaxis=False,
                      hovertemplate="<b>%{x}</b><br>Columns: %{y}<extra></extra>")
    fig = _apply_layout(fig, dark, title="How Columns Were Detected", height=320)
    _style_axes(fig, dark, y_title="Columns")
    fig.update_layout(transition={"duration": 500, "easing": "cubic-in-out"}, bargap=0.3)
    if animate:
        fig.frames = [
            go.Frame(name="start", data=[go.Bar(x=x, y=[0,0,0], text=y, textposition="outside")]),
            go.Frame(name="final", data=[go.Bar(x=x, y=y, text=y, textposition="outside")]),
        ]
        fig.update_layout(updatemenus=[dict(
            type="buttons", direction="left", x=0.5, xanchor="center", y=-0.15, yanchor="top",
            bgcolor=get_colors(dark)["surface"], bordercolor=get_colors(dark)["border"], font=dict(color=get_colors(dark)["text"], size=12),
            buttons=[dict(label="? Replay", method="animate", args=[["start", "final"], {"frame": {"duration": 600, "redraw": True}, "transition": {"duration": 500, "easing": "cubic-in-out"}, "fromcurrent": True}])],
        )])
    return fig


def make_severity_chart(findings, dark: bool):
    order = ["high", "medium", "low"]
    counts = {k: 0 for k in order}
    for f in findings:
        for r in f.rule_matches:
            if r.matches > 0:
                counts[r.severity] = counts.get(r.severity, 0) + r.matches
    df = pd.DataFrame({"Rule Severity": ["High", "Medium", "Low"],
                       "Matches": [counts["high"], counts["medium"], counts["low"]]})
    mapping = {"High": "#EF4444", "Medium": "#F59E0B", "Low": "#3B82F6"}
    fig = px.bar(df, x="Rule Severity", y="Matches", color="Rule Severity", text="Matches",
                 color_discrete_map=mapping)
    fig.update_traces(textposition="outside", cliponaxis=False)
    fig = _apply_layout(fig, dark, title="Rule Matches by Sensitivity", height=320)
    _style_axes(fig, dark, y_title="Value matches")
    return fig


def make_rule_trigger_chart(findings, dark: bool):
    counts: Dict[str, int] = {}
    for f in findings:
        for r in f.rule_matches:
            if r.matches > 0:
                counts[r.label] = counts.get(r.label, 0) + r.matches
    if not counts:
        return None
    df = pd.DataFrame({"Rule": list(counts.keys()), "Matches": list(counts.values())}).sort_values("Matches").tail(12)
    fig = px.bar(df, x="Matches", y="Rule", orientation="h", text="Matches",
                 color="Matches", color_continuous_scale="Blues")
    fig.update_traces(textposition="outside", cliponaxis=False)
    fig = _apply_layout(fig, dark, title="Top Triggered Detection Rules", height=max(300, 34 * len(df) + 75))
    _style_axes(fig, dark, x_title="Matching values")
    return fig


def make_action_plan_chart(findings, dark: bool):
    def bucket(rec: str) -> str:
        low = rec.lower()
        if "redact" in low or "drop" in low:
            return "Redact / Drop"
        if "mask or hash" in low:
            return "Mask / Hash"
        if "review" in low:
            return "Manual review"
        return "No action"

    order = ["Redact / Drop", "Mask / Hash", "Manual review", "No action"]
    counts = {k: 0 for k in order}
    for f in findings:
        counts[bucket(f.recommendation)] += 1
    df = pd.DataFrame({"Action": order, "Columns": [counts[o] for o in order]})
    mapping = {"Redact / Drop": "#EF4444", "Mask / Hash": "#F59E0B",
               "Manual review": "#3B82F6", "No action": "#10B981"}
    fig = px.bar(df, x="Action", y="Columns", color="Action", text="Columns", color_discrete_map=mapping)
    fig.update_traces(textposition="outside", cliponaxis=False)
    fig = _apply_layout(fig, dark, title="Recommended Action Plan", height=320)
    _style_axes(fig, dark, y_title="Columns")
    return fig


def make_type_risk_heatmap(findings, dark: bool):
    levels = ["High", "Medium", "Low", "Safe"]
    counts: Dict[str, Dict[str, int]] = {}
    for f in findings:
        for t in (f.pii_types if f.pii_types else ["possible_pii"]):
            row = counts.setdefault(t, {k: 0 for k in levels})
            row[f.risk_level] = row.get(f.risk_level, 0) + 1
    if not counts:
        return None
    types = sorted(counts.keys(), key=lambda t: -sum(counts[t].values()))[:12]
    z = [[counts[t][lv] for lv in levels] for t in types]
    c = get_colors(dark)
    fig = go.Figure(go.Heatmap(
        z=z,
        x=levels,
        y=types,
        colorscale="Blues",
        showscale=False,
        text=z,
        texttemplate="%{text}",
        textfont=dict(color=c["text"] if dark else "#0F172A"),
        hovertemplate="%{y} / %{x}: %{z} columns<extra></extra>",
    ))
    fig = _apply_layout(fig, dark, title="PII Type × Risk Level Matrix", height=max(280, 34 * len(types) + 90))
    _style_axes(fig, dark)
    return fig


def make_column_profile_scatter(findings, dark: bool):
    if not findings:
        return None
    rows = []
    for f in findings:
        s = f.stats or {}
        rows.append({
            "Column": f.column,
            "Unique ratio (%)": round(float(s.get("unique_ratio", 0)) * 100, 1),
            "Avg length": round(float(s.get("avg_length", 0)), 1),
            "Confidence (%)": round(f.confidence * 100, 1),
            "Risk": f.risk_level,
        })
    df = pd.DataFrame(rows)
    fig = px.scatter(df, x="Unique ratio (%)", y="Avg length", color="Risk",
                     size="Confidence (%)", hover_name="Column", text="Column",
                     color_discrete_map=RISK_COLORS, size_max=22)
    fig.update_traces(textposition="top center", textfont=dict(size=9))
    fig = _apply_layout(fig, dark, title="Column Shape: Uniqueness vs Average Length", height=340, showlegend=True)
    _style_axes(fig, dark, x_title="Unique values / total (%)", y_title="Average text length")
    return fig


def make_risk_contribution(findings, dark: bool):
    risky = [f for f in findings if f.is_pii]
    if not risky:
        return None
    risky = sorted(risky, key=lambda x: x.confidence, reverse=True)[:12]
    df = pd.DataFrame({
        "Column": [f.column for f in risky],
        "Score contribution": [round(f.confidence * 100, 1) for f in risky],
        "Risk": [f.risk_level for f in risky],
    })
    fig = px.bar(df, x="Score contribution", y="Column", color="Risk", orientation="h",
                 color_discrete_map=RISK_COLORS, text="Score contribution")
    fig.update_traces(texttemplate="%{text:.0f}", textposition="outside", cliponaxis=False)
    fig = _apply_layout(fig, dark, title="What Drives the Risk Score (top columns)",
                        height=max(300, 36 * len(df) + 80))
    _style_axes(fig, dark, x_title="Column severity (0-100)", x_range=[0, 115], y_autorange="reversed")
    return fig


def make_completeness_chart(findings, dark: bool):
    if not findings:
        return None
    rows = []
    for f in findings:
        s = f.stats or {}
        total = max(1, int(s.get("total", 0)))
        non_null = int(s.get("non_null", 0))
        rows.append({
            "Column": f.column,
            "Filled (%)": round(non_null / total * 100, 1),
            "Risk": f.risk_level,
        })
    df = pd.DataFrame(rows).sort_values("Filled (%)", ascending=True).tail(12)
    fig = px.bar(df, x="Filled (%)", y="Column", color="Risk", orientation="h",
                 color_discrete_map=RISK_COLORS, text="Filled (%)")
    fig.update_traces(texttemplate="%{text:.0f}%", textposition="outside", cliponaxis=False)
    fig = _apply_layout(fig, dark, title="Data Completeness by Column (sampled)",
                        height=max(280, 34 * len(df) + 75))
    _style_axes(fig, dark, x_title="Non-empty values (%)", x_range=[0, 115])
    return fig


def make_tables_comparison(results, dark: bool):
    if len(results) < 2:
        return None
    df = pd.DataFrame({
        "Table": [r.table_name for r in results],
        "Risk score": [r.risk_score for r in results],
        "PII columns": [len(r.pii_columns) for r in results],
    })
    fig = px.bar(df, x="Table", y="Risk score", color="Risk score", text="Risk score",
                 color_continuous_scale="Reds", hover_data={"PII columns": True})
    fig.update_traces(textposition="outside", cliponaxis=False)
    fig = _apply_layout(fig, dark, title="Risk Score by Table / Sheet", height=320)
    _style_axes(fig, dark, y_title="Risk score (0-100)", y_range=[0, 110])
    return fig


# -----------------------------------------------------------------------------
# Demo results (so Overview / Visual Analytics work even before an upload)
# -----------------------------------------------------------------------------

def _demo_findings():
    def mk(col, is_pii, conf, risk, types, ml, rules_hit, sigs, rec, examples, uniq, length):
        rm = [RuleMatch(rule=t, label=t.replace("_", " ").title(), severity="high",
                        matches=int(conf * 100), total=100, ratio=conf, examples_masked=examples[:2])
              for t in types] if rules_hit else []
        return ColumnFinding(
            column=col, is_pii=is_pii, confidence=conf, risk_level=risk, pii_types=types,
            rule_matches=rm, model_probability=ml, model_signals=sigs, recommendation=rec,
            examples_masked=examples,
            stats={"dtype": "object", "non_null": 98, "total": 100,
                   "unique_ratio": uniq, "avg_length": length},
        )

    return [
        mk("email", True, 0.98, "High", ["email"], 0.94, True,
           ["column name matches email", "high value match ratio"],
           "Mask or hash before sharing. Consider keeping only domain/last digits if needed.",
           ["a***@gmail.com", "m***@company.com"], 0.95, 22.4),
        mk("phone_number", True, 0.96, "High", ["phone"], 0.90, True,
           ["column name matches phone", "phone pattern ratio"],
           "Mask or hash before sharing. Consider keeping only domain/last digits if needed.",
           ["+20 1*******45", "01*******21"], 0.92, 13.1),
        mk("national_id", True, 0.93, "High", ["egyptian_national_id"], 0.82, True,
           ["national id pattern", "high uniqueness"],
           "REDACT or DROP before sharing. High-sensitivity data.",
           ["2***********17"], 0.98, 14.0),
        mk("card_number", True, 0.91, "High", ["credit_card"], 0.78, True,
           ["luhn valid card pattern"],
           "REDACT or DROP before sharing. High-sensitivity data.",
           ["4111********1111"], 0.88, 16.0),
        mk("api_key", True, 0.89, "High", ["secret"], 0.76, True,
           ["secret token pattern", "high entropy"],
           "REDACT or DROP before sharing. High-sensitivity data.",
           ["sk_live_********"], 0.97, 32.0),
        mk("iban", True, 0.87, "High", ["iban"], 0.72, True,
           ["iban pattern"],
           "REDACT or DROP before sharing. High-sensitivity data.",
           ["EG***************"], 0.94, 24.0),
        mk("full_name", True, 0.62, "Medium", ["possible_pii"], 0.73, False,
           ["column name matches name", "medium uniqueness"],
           "Review and mask before sharing.",
           [], 0.86, 15.2),
        mk("city", False, 0.14, "Safe", [], 0.16, False,
           ["low risk category"],
           "No action needed.", [], 0.12, 7.5),
        mk("product", False, 0.10, "Safe", [], 0.12, False,
           ["low risk category"],
           "No action needed.", [], 0.18, 9.1),
        mk("notes", False, 0.07, "Safe", [], 0.08, False,
           ["low risk category"],
           "No action needed.", [], 0.44, 36.2),
    ]


def _demo_results():
    findings = _demo_findings()
    res = TableScanResult(
        table_name="demo_sample.csv",
        source_file="demo_sample.csv",
        sheet_name=None,
        row_count=100,
        column_count=len(findings),
        risk_score=92,
        risk_level="High",
        findings=findings,
        pii_columns=[f.column for f in findings if f.is_pii],
        safe_columns=[f.column for f in findings if not f.is_pii],
    )
    return [res]


# -----------------------------------------------------------------------------
# Reusable visual sections
# -----------------------------------------------------------------------------

def render_explanation_guide(dark: bool):
    c = get_colors(dark)
    st.markdown(
        f"""<div class="card">
        <h4 style="margin:0 0 0.5rem 0;">📖 How to read the results (simple guide)</h4>
        <div class="muted" style="line-height:1.7;">
        <b>Risk Score (0–100):</b> higher = more dangerous to share.
        <span class="badge badge-red">70–100 High</span>
        <span class="badge badge-orange">35–69 Medium</span>
        <span class="badge badge-blue">1–34 Low</span>
        <span class="badge badge-green">0 Safe</span><br><br>
        <b>PII?</b> = the column likely contains personal/sensitive data.<br>
        <b>Confidence</b> = how sure the scanner is (95% = very likely PII).<br>
        <b>ML probability</b> = what the trained column classifier thinks, without regex rules.<br>
        <b>Detected Types</b> = what kind of data was found (email, phone, national_id, secret...).<br>
        <b>Masked Examples</b> = hidden on purpose (e.g. <code>a***@gmail.com</code>) so you can
        verify without exposing real data.
        </div></div>""",
        unsafe_allow_html=True,
    )


def render_all_visuals(results, dark: bool, prefix: str = ""):
    """Every chart, grouped logically with plain-English notes."""
    res = results[0]
    findings = res.findings
    c = get_colors(dark)

    # ---- Group 1: headline risk ----
    page_header("1. Risk Overview", "High-level picture of the file before you share it.", icon="🎯")
    g1, g2 = st.columns([1.05, 1])
    with g1:
        _chart(make_risk_gauge(res.risk_score, res.risk_level, dark),
               "The dial shows the overall danger level. Red/orange means do not share without cleaning.", dark)
    with g2:
        _chart(make_pii_donut(len(res.pii_columns), len(res.safe_columns), dark),
               "How many columns were flagged as sensitive compared with safe columns.", dark)

    r1, r2 = st.columns(2)
    with r1:
        _chart(make_risk_distribution(findings, dark),
               "Counts each column by severity: High needs action first, Safe needs none.", dark)
    with r2:
        _chart(make_action_plan_chart(findings, dark),
               "Turns each finding into a concrete action: Redact/Drop, Mask/Hash, or Review.", dark)

    st.write("")
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        kpi_card("Risk score", f"{res.risk_score}/100", res.risk_level)
    with k2:
        kpi_card("PII columns", str(len(res.pii_columns)), f"of {res.column_count} columns")
    with k3:
        kpi_card("High severity", str(sum(1 for f in findings if f.risk_level == "High")), "columns needing urgent action")
    with k4:
        kpi_card("Rules triggered", str(sum(1 for f in findings for r in f.rule_matches if r.matches > 0)), "detector hits")

    # ---- Group 2: what was found ----
    st.write("")
    page_header("2. What Kind of Data Was Found", "Breakdown by PII type, severity and specific rules.", icon="🔎")
    t1, t2 = st.columns(2)
    with t1:
        _chart(make_type_chart(findings, dark),
               "Each bar = how many columns contain that type of personal data or secret.", dark)
    with t2:
        _chart(make_type_risk_heatmap(findings, dark),
               "Cross-table: which PII type appears in which risk level (darker blue = more columns).", dark)

    t3, t4 = st.columns(2)
    with t3:
        _chart(make_severity_chart(findings, dark),
               "Counts raw matching values by rule severity (high-severity rules = critical data).", dark)
    with t4:
        _chart(make_rule_trigger_chart(findings, dark),
               "The exact detection rules that fired most often on this file.", dark)

    # ---- Group 3: confidence & detection method ----
    st.write("")
    page_header("3. Confidence & Detection Method", "How sure the scanner is, and whether rules or ML flagged each column.", icon="⚙️")
    m1, m2 = st.columns(2)
    with m1:
        _chart(make_detection_mix(findings, dark),
               "Rules + ML = both agreed; Rules only = clear pattern; ML only = suspected from column shape.", dark)
    with m2:
        _chart(make_confidence_histogram(findings, dark),
               "Distribution of confidence across all columns (bars near 100% = strong detections).", dark)

    m3, m4 = st.columns(2)
    with m3:
        _chart(make_model_vs_rules_scatter(findings, dark),
               "Points in the top-right were flagged by BOTH the regex rules and the ML model — highest certainty.", dark)
    with m4:
        _chart(make_risk_contribution(findings, dark),
               "Shows which specific columns push the overall risk score up the most.", dark)

    # ---- Group 4: column-level detail charts ----
    st.write("")
    page_header("4. Column-Level Visuals", "Detailed views of every column's confidence and data shape.", icon="📊")
    _chart(make_top_risky(findings, dark),
           "Quick shortlist: start cleaning with the columns at the top of this chart.", dark)
    d1, d2 = st.columns(2)
    with d1:
        _chart(make_confidence_bar(findings, dark),
               "Every column sorted by confidence. Hover to see model probability and PII status.", dark)
    with d2:
        _chart(make_column_profile_scatter(findings, dark),
               "Columns with high uniqueness and long text are more likely to hold IDs, tokens or personal data.", dark)

    with st.expander("Data completeness (sampled)", expanded=False):
        _chart(make_completeness_chart(findings, dark),
               "Percentage of non-empty values in each column — useful for spotting sparse ID/secret columns.", dark)

    if len(results) > 1:
        st.write("")
        page_header("5. Multi-Table Comparison", "Risk score for each sheet/file in the upload.", icon="📑")
        _chart(make_tables_comparison(results, dark),
               "If one sheet is riskier than another, redact that sheet first.", dark)


def render_signature_footer():
    render_signature(in_sidebar=False)


# -----------------------------------------------------------------------------
# Page: Overview
# -----------------------------------------------------------------------------

def render_home():
    dark = st.session_state.get("dark_mode", False)
    c = get_colors(dark)

    left, right = st.columns([1.15, 1])
    with left:
        st.markdown(
            """
            <div class="hero-frame">
                <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:0.6rem;">
                    <span class="badge">Data Privacy</span>
                    <span class="badge">PII Detection</span>
                    <span class="badge">Rules + ML</span>
                    <span class="badge">Redacted Export</span>
                </div>
                <div class="hero-title">PII Leak Scanner</div>
                <div class="hero-sub">
                    Scan CSV/Excel files for personal and sensitive data before you share them.
                    Get a clear risk score, 15+ visual insights, plain-English explanations,
                    and a safe redacted export.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.write("")
        b1, b2, b3 = st.columns([1, 1, 1])
        with b1:
            if st.button("🚀 Scan a file now", **_full_width()):
                st.session_state["nav_request"] = "Scan & Report"
                st.rerun()
        with b2:
            if st.button("📊 Visual Analytics", **_full_width()):
                st.session_state["nav_request"] = "Visual Analytics"
                st.rerun()
        with b3:
            if st.button("ℹ️ How it works", **_full_width()):
                st.session_state["nav_request"] = "About the Project"
                st.rerun()

    with right:
        _chart(make_risk_gauge(92, "High", dark, animate=True),
               "Example gauge: critical files score above 70/100. Click the gauge or use buttons to sweep it to 100.",
               dark, animate=True, height=310)

    st.write("")
    a, b, cc, d = st.columns(4)
    with a:
        kpi_card("Detection", "Rules + ML", "Regex + trained column model")
    with b:
        kpi_card("File types", "CSV / Excel", "CSV, TSV, XLSX, XLS")
    with cc:
        kpi_card("Charts", "15+", "Risk, type, confidence, rules, profiling")
    with d:
        kpi_card("Privacy", "Masked only", "Raw values never shown")

    st.write("")
    page_header("What it detects", "Common personal data and secrets that should not be shared.", icon="🔎")
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(
            """<div class="card">
            <h4>Personal identifiers</h4>
            <p class="muted">Email addresses, phone numbers (incl. Egyptian formats), names/addresses (ML), Egyptian national IDs, US SSN.</p>
            </div>""",
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            """<div class="card">
            <h4>Financial &amp; sensitive IDs</h4>
            <p class="muted">Credit/debit card numbers (Luhn validated), IBANs, and other sensitive identifiers.</p>
            </div>""",
            unsafe_allow_html=True,
        )
    with c3:
        st.markdown(
            """<div class="card">
            <h4>Secrets &amp; technical data</h4>
            <p class="muted">API keys/tokens, private keys, JWT-like secrets, credential fields, and IPv4 addresses.</p>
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
        st.markdown('<div class="card"><span class="step-num">3</span><b>Understand</b><p class="muted">15+ charts and plain-English notes.</p></div>', unsafe_allow_html=True)
    with s4:
        st.markdown('<div class="card"><span class="step-num">4</span><b>Export</b><p class="muted">Download a masked/hashed redacted copy.</p></div>', unsafe_allow_html=True)

    st.write("")
    page_header("Visual preview", "Example insights using a built-in demo file (upload your own for real results).", icon="📊")
    demo = _demo_findings()
    p1, p2 = st.columns(2)
    with p1:
        _chart(make_pii_donut(7, 3, dark, animate=True), "7 flagged vs 3 safe columns in the demo. Hover to highlight slices; replay to re-animate.", dark, animate=True, height=300)
    with p2:
        _chart(make_risk_distribution(demo, dark, animate=True), "Severity breakdown in the demo. Bars animate in; hover for details.", dark, animate=True, height=320)
    p3, p4 = st.columns(2)
    with p3:
        _chart(make_type_chart(demo, dark, animate=True), "PII types found in the demo. Bars animate in; hover each type for count.", dark, animate=True, height=330)
    with p4:
        _chart(make_detection_mix(demo, dark, animate=True), "Rules + ML agreement in the demo. Bars animate in; hover to see counts.", dark, animate=True, height=320)

    st.write("")
    st.markdown(
        """<div class="result-panel result-good">
        <h4 style="margin:0 0 0.4rem 0;">🔒 Privacy note</h4>
        <div class="muted">This scanner shows <b>masked examples only</b> (like <code>a***@gmail.com</code>).
        For sensitive files, run it locally instead of uploading to a public host.</div>
        </div>""",
        unsafe_allow_html=True,
    )
    render_signature_footer()


# -----------------------------------------------------------------------------
# Page: Scan & Report
# -----------------------------------------------------------------------------

def _build_redacted_export(uploaded, res, redact_mode: str, salt: str):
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
    page_header("Scan & Report", "Upload a file, understand every finding through charts, and export a redacted copy.", icon="🛡️")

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
    uploaded = st.file_uploader("Upload a CSV or Excel file", type=["csv", "tsv", "xlsx", "xls"],
                                accept_multiple_files=False, label_visibility="collapsed")
    st.caption("Supported: CSV, TSV, XLSX, XLS. Tip: for sensitive files, run locally.")
    st.markdown('</div>', unsafe_allow_html=True)

    if not uploaded:
        st.write("")
        st.markdown(
            """<div class="result-panel result-good">
            <h4 style="margin:0 0 0.4rem 0;">🧪 Try the included sample</h4>
            <div class="muted">A test file is included in the project folder: <code>sample_test_data.csv</code>.
            Upload it to see the full dashboard, charts and redaction export.</div>
            </div>""",
            unsafe_allow_html=True,
        )
        st.write("")
        if st.button("Open Visual Analytics with demo data", width="content"):
            st.session_state["nav_request"] = "Visual Analytics"
            st.rerun()
        render_signature_footer()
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

    st.session_state["last_scan"] = {
        "name": uploaded.name,
        "score": report["overall_risk_score"],
        "level": report["overall_risk_level"],
        "pii_cols": report["total_pii_columns"],
        "columns": report["total_columns"],
        "rows": main_res.row_count,
    }
    st.session_state["last_results"] = results

    # Plain-English summary
    st.write("")
    page_header("2) Scan Summary", "What we found and how risky it is to share this file.", icon="📋")
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        kpi_card("Overall risk", f"{report['overall_risk_score']}/100", report["overall_risk_level"])
    with m2:
        kpi_card("Tables scanned", str(report["tables_scanned"]), "sheets/files detected")
    with m3:
        kpi_card("Columns scanned", str(report["total_columns"]), "total columns checked")
    with m4:
        kpi_card("PII columns flagged", str(report["total_pii_columns"]),
                 "needs review" if report["total_pii_columns"] > 0 else "no PII detected")

    st.markdown(
        f"""<div class="result-panel {_summary_class(main_res.risk_level)}">
        <h4 style="margin:0 0 0.4rem 0;">Plain-English summary</h4>
        <div class="muted">{_human_summary(main_res)}</div>
        </div>""",
        unsafe_allow_html=True,
    )
    render_explanation_guide(dark)

    if st.button("📊 Open full Visual Analytics page for this scan", width="content"):
        st.session_state["nav_request"] = "Visual Analytics"
        st.rerun()

    # Visuals
    st.write("")
    render_all_visuals(results, dark)

    # Detailed table & explanations
    for res in results:
        st.write("")
        page_header(f"Column Findings — {res.table_name}",
                    "Detailed per-column results (masked examples only).", icon="📄")
        t1, t2, t3 = st.columns(3)
        with t1:
            kpi_card("Table risk", f"{res.risk_score}/100", res.risk_level)
        with t2:
            kpi_card("Rows scanned", str(res.row_count), "sampled/capped for performance")
        with t3:
            kpi_card("Flagged columns", f"{len(res.pii_columns)}/{res.column_count}", "PII / total")

        df_display = pd.DataFrame(summarize_findings_for_display(res))

        def style_risk(val):
            return {
                "High": "background-color: rgba(239,68,68,0.15); color: #DC2626; font-weight: 700;",
                "Medium": "background-color: rgba(245,158,11,0.15); color: #D97706; font-weight: 700;",
                "Low": "background-color: rgba(59,130,246,0.15); color: #2563EB; font-weight: 700;",
                "Safe": "background-color: rgba(16,185,129,0.15); color: #059669; font-weight: 700;",
            }.get(val, "")

        def style_pii(val):
            if str(val).strip().lower() == "yes":
                return "background-color: rgba(239,68,68,0.12); color: #DC2626; font-weight: 700;"
            return "color: #059669; font-weight: 600;"

        try:
            styled = df_display.style.map(style_risk, subset=["Risk"]).map(style_pii, subset=["PII?"])
            st.dataframe(styled, **_full_width(), hide_index=True,
                         height=min(440, 45 * len(df_display) + 60))
        except Exception:
            st.dataframe(df_display, **_full_width(), hide_index=True)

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
            st.markdown('<div class="result-panel result-good"><h4 style="margin:0">No PII columns detected</h4>'
                        '<div class="muted">No obvious sensitive columns were found in this table based on current rules and model.</div></div>',
                        unsafe_allow_html=True)

        st.write("")
        page_header("Export & Redaction", "Download reports or a cleaned (redacted) copy.", icon="⬇️")
        e1, e2, e3, e4 = st.columns(4)
        with e1:
            st.download_button(
                label="Download findings (CSV)",
                data=findings_to_csv_bytes(res),
                file_name=f"{_safe_name(res.table_name)}_findings.csv",
                mime="text/csv",
                key=f"findings_{res.table_name}",
                **_full_width(),
            )
        with e2:
            st.download_button(
                label="Download report (JSON)",
                data=report_to_json(report),
                file_name=f"{_safe_name(uploaded.name)}_report.json",
                mime="application/json",
                key=f"report_{res.table_name}",
                **_full_width(),
            )
        with e3:
            if st.button("Prepare redacted file", key=f"prep_{res.table_name}", **_full_width()):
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
                        **_full_width(),
                    )

    st.write("")
    with st.expander("How detection works (technical)"):
        st.markdown(
            """
- **Rules layer (deterministic):** emails, phone numbers (including Egyptian formats), Egyptian national IDs,
  credit cards (Luhn-validated), IBANs, SSNs, IPv4s, and common API keys/tokens/secrets.
- **ML layer (column-level):** column name patterns + value statistics (match ratios, length, uniqueness,
  entropy, character composition) to flag likely PII even when column names are generic.
- **Risk score (0-100):** highest-risk column + breadth (how many PII columns). High-sensitivity types
  (secrets/cards/national IDs/IBAN/SSN) floor the score to High.
- **Safety:** the UI shows masked examples only; raw values are not displayed.
            """
        )
    with st.expander("Notes / limitations"):
        st.markdown(
            """
- This tool reduces leak risk but **cannot guarantee 100% detection**.
- Names/addresses without clear patterns may be missed by rules and rely on the ML/heuristic layer; review results manually.
- For very large files, the scanner reads a capped sample (configurable in settings) for performance.
- For maximum privacy, run locally instead of uploading sensitive files to a hosted app.
            """
        )

    render_signature_footer()


# -----------------------------------------------------------------------------
# Page: Visual Analytics (all charts in one place)
# -----------------------------------------------------------------------------

def render_analytics():
    dark = st.session_state.get("dark_mode", False)
    page_header("Visual Analytics", "A full dashboard of charts and explanations — from your last scan or a built-in demo.", icon="📊")

    results = st.session_state.get("last_results")
    is_demo = False
    if not results:
        st.info("No file scanned in this session yet — showing a built-in demo dataset. Upload a file in Scan & Report to see your own data.")
        results = _demo_results()
        is_demo = True
    else:
        st.success(f"Showing real results from: **{results[0].source_file}**")

    c1, c2, c3 = st.columns(3)
    with c1:
        if st.button("🔄 Use demo data", **_full_width()):
            st.session_state["last_results"] = None
            st.rerun()
    with c2:
        if st.button("🚀 Go to Scan & Report", **_full_width()):
            st.session_state["nav_request"] = "Scan & Report"
            st.rerun()
    with c3:
        st.markdown(
            f'<div class="kpi-card"><div class="kpi-label">Dataset mode</div>'
            f'<div class="kpi-value" style="font-size:1.25rem;">{"Demo sample" if is_demo else "Your uploaded file"}</div>'
            f'<div class="kpi-sub">Toggle Dark mode in the sidebar</div></div>',
            unsafe_allow_html=True,
        )

    st.write("")
    render_explanation_guide(dark)
    st.write("")
    render_all_visuals(results, dark, prefix="analytics")
    render_signature_footer()


# -----------------------------------------------------------------------------
# Page: About
# -----------------------------------------------------------------------------

def render_about():
    page_header("About the Project", "What this tool is, how it detects PII, and how to use it safely.", icon="ℹ️")

    st.markdown('<div class="card">', unsafe_allow_html=True)
    st.markdown(
        """
### PII Leak Scanner
A privacy tool that scans CSV/Excel files for **personally identifiable information (PII)** and **secrets**
before you share them.

**What it can detect**
- Emails, phone numbers (including Egyptian formats), Egyptian national IDs
- Credit card numbers (Luhn-validated), IBANs, US SSNs
- API keys / tokens / secrets / private-key blocks / JWT-like tokens
- IPv4 addresses
- Possible names/addresses using an ML column classifier (with a heuristic fallback)

**How it works**
1. **Rules (regex + validation):** fast, precise detection for structured patterns.
2. **ML (column-level):** uses column name + value statistics to flag likely PII even with generic column names.
3. **Risk scoring:** combines severity and how many columns are affected (0-100).

**Visualizations (15+)**
Overall risk gauge, PII vs safe donut, risk distribution, PII types, type × risk heatmap,
rule severity, top triggered rules, detection mix, confidence histogram, ML vs rule scatter,
risk contribution, top risky columns, confidence by column, column profile scatter,
data completeness, and multi-table comparison.

**Privacy**
- The app shows **masked examples only**.
- Redaction export supports **masking** or **SHA-256 + salt hashing**.
- For maximum privacy, run locally (don't upload sensitive files to public hosts).
        """
    )
    st.markdown('</div>', unsafe_allow_html=True)

    st.write("")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown('<div class="card"><h4>Run locally</h4>'
                    '<p class="muted"><code>pip install -r requirements.txt</code><br>'
                    '<code>python train.py</code> (optional)<br>'
                    '<code>python -m streamlit run app.py</code></p></div>', unsafe_allow_html=True)
    with c2:
        st.markdown('<div class="card"><h4>Outputs</h4>'
                    '<p class="muted">Risk score, 15+ interactive charts, per-column explanations, '
                    'findings CSV / JSON report, and a redacted CSV (mask or SHA-256+salt).</p></div>',
                    unsafe_allow_html=True)

    render_signature_footer()
