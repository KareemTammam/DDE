"""Theme and shared CSS for the PII Leak Scanner app."""

import streamlit as st


def get_theme(mode: str) -> dict:
    if mode == "Dark":
        return {
            "mode": "Dark",
            "bg": "#14181D",
            "surface": "#1D232B",
            "surface2": "#232B35",
            "sidebar_bg": "#181D23",
            "text": "#E6EAEE",
            "muted": "#A7B2BC",
            "border": "#313B46",
            "hero_a": "#2E5D63",
            "hero_b": "#3B727B",
            "hero_c": "#5E7F72",
            "accent": "#7FB0B8",
            "accent2": "#D9A06A",
            "shadow": "rgba(0,0,0,0.22)",
            "plot_paper": "rgba(0,0,0,0)",
            "plot_plot": "rgba(0,0,0,0)",
            "grid": "#313B46",
            "gauge_bg": "#192028",
            "input_bg": "#1A2027",
            "input_text": "#E6EAEE",
            "btn_bg": "#3B727B",
            "btn_bg_hover": "#2F5D63",
            "btn_text": "#F7FAF9",
            "risk": {"High": "#D46A5E", "Medium": "#D2A24A", "Low": "#5C93B8", "Safe": "#6AA37F"},
            "risk_soft": {
                "High": "background-color:#3A2525;color:#F0B0A8;font-weight:700;",
                "Medium": "background-color:#3A321F;color:#F0D48A;font-weight:700;",
                "Low": "background-color:#1F2E3A;color:#A9D0EA;font-weight:700;",
                "Safe": "background-color:#1F3328;color:#A8D8BA;font-weight:700;",
            },
            "pii_yes": "background-color:#3A2525;color:#F0B0A8;font-weight:700;",
            "pii_no": "color:#A8D8BA;font-weight:600;",
            "summary_good_bg": "#1B2923",
            "summary_warn_bg": "#2B271B",
            "summary_bad_bg": "#2D211F",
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
        "sidebar_bg": "#FBFCFC",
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
        "input_bg": "#FFFFFF",
        "input_text": "#24323D",
        "btn_bg": "#3E7C86",
        "btn_bg_hover": "#2F5D62",
        "btn_text": "#F8FAF9",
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


def apply_theme_css(t: dict):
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
    hover_bg = "#26303A" if is_dark else "#EDF4F5"
    table_header_bg = "#232B35" if is_dark else "#F3F6F7"
    code_bg = "#1A2027" if is_dark else "#F3F6F7"

    st.markdown(
        f"""
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700;800&display=swap');
        html, body, [class*="css"] {{
            font-family: 'Manrope', -apple-system, BlinkMacSystemFont, sans-serif;
        }}
        .stApp {{
            background: {t['bg']};
            color: {t['text']};
        }}
        [data-testid="stAppViewContainer"] {{
            background: {t['bg']};
            color: {t['text']};
        }}
        [data-testid="stHeader"] {{
            background: rgba(0,0,0,0);
        }}
        .block-container {{padding-top: 1.1rem; padding-bottom: 2rem; max-width: 1400px;}}

        /* Sidebar */
        section[data-testid="stSidebar"] {{
            background-color: {t['sidebar_bg']};
            border-right: 1px solid {t['border']};
        }}
        section[data-testid="stSidebar"] .block-container {{
            padding-top: 1.2rem;
        }}
        section[data-testid="stSidebar"] p,
        section[data-testid="stSidebar"] li,
        section[data-testid="stSidebar"] label,
        section[data-testid="stSidebar"] span,
        section[data-testid="stSidebar"] div,
        section[data-testid="stSidebar"] small {{
            color: {t['text']};
        }}

        /* General text */
        p, li, label, span, .stMarkdown, .stCaption, [data-testid="stMarkdownContainer"] p,
        [data-testid="stMarkdownContainer"] li, [data-testid="stMarkdownContainer"] span {{
            color: {t['text']};
        }}
        .stCaption, [data-testid="stCaptionContainer"] * {{
            color: {t['muted']} !important;
        }}

        /* Inputs */
        .stTextInput input, .stNumberInput input, .stTextArea textarea {{
            background-color: {t['input_bg']} !important;
            color: {t['input_text']} !important;
            border-color: {t['border']} !important;
        }}
        div[data-baseweb="select"] > div {{
            background-color: {t['input_bg']} !important;
            color: {t['input_text']} !important;
            border-color: {t['border']} !important;
        }}
        div[data-baseweb="select"] * {{
            color: {t['input_text']} !important;
        }}
        div[data-baseweb="base-input"] {{
            background-color: {t['input_bg']} !important;
            border-color: {t['border']} !important;
        }}
        div[data-testid="stFileUploader"] section {{
            background-color: {t['surface2']} !important;
            border: 1px dashed {t['border']} !important;
        }}
        div[data-testid="stFileUploader"] * {{
            color: {t['text']} !important;
        }}

        /* Buttons */
        .stButton > button, .stDownloadButton > button {{
            background-color: {t['btn_bg']} !important;
            color: {t['btn_text']} !important;
            border: 1px solid {t['btn_bg']} !important;
            border-radius: 8px !important;
            font-weight: 600 !important;
        }}
        .stButton > button:hover, .stDownloadButton > button:hover {{
            background-color: {t['btn_bg_hover']} !important;
            border-color: {t['btn_bg_hover']} !important;
            color: {t['btn_text']} !important;
        }}
        .stButton > button p, .stDownloadButton > button p {{
            color: {t['btn_text']} !important;
        }}

        /* Radio / slider / checkbox */
        .stRadio label, .stCheckbox label, .stSlider label {{
            color: {t['text']} !important;
        }}

        /* Expander */
        details {{
            background-color: {t['surface']} !important;
            border: 1px solid {t['border']} !important;
            border-radius: 10px !important;
        }}
        details summary, details summary span, details summary p {{
            color: {t['text']} !important;
        }}

        /* Dataframe */
        [data-testid="stDataFrame"] {{
            border: 1px solid {t['border']};
            border-radius: 10px;
            overflow: hidden;
        }}

        hr {{ border-color: {t['border']}; }}

        /* Hero */
        .hero {{
            background: linear-gradient(120deg, {t['hero_a']} 0%, {t['hero_b']} 55%, {t['hero_c']} 100%);
            padding: 26px 26px 22px 26px;
            border-radius: 14px;
            color: #F8FAF9;
            box-shadow: 0 8px 24px {t['shadow']};
            margin-bottom: 18px;
            border: 1px solid rgba(255,255,255,0.10);
        }}
        .hero h1 {{margin: 0; font-size: 2.05rem; font-weight: 800; color: #F8FAF9; letter-spacing: -0.02em;}}
        .hero p {{margin: 8px 0 0 0; font-size: 1.0rem; color: rgba(248,250,249,0.92); max-width: 900px;}}
        .hero .chips {{margin-top: 14px; display: flex; flex-wrap: wrap; gap: 8px;}}
        .chip {{
            background: rgba(255,255,255,0.13);
            border: 1px solid rgba(255,255,255,0.20);
            padding: 6px 10px;
            border-radius: 8px;
            font-size: 0.8rem;
            color: #F8FAF9;
        }}

        /* Section title boxes */
        .section-box {{
            background: {t['surface2']};
            border: 1px solid {t['border']};
            border-top: 4px solid {t['hero_b']};
            padding: 13px 16px;
            border-radius: 10px;
            margin: 10px 0 14px 0;
            box-shadow: 0 2px 8px {t['shadow']};
        }}
        .section-box h3 {{margin: 0; color: {t['text']}; font-size: 1.12rem; font-weight: 700;}}
        .section-box .sub {{color: {t['muted']}; font-size: 0.92rem; margin-top: 4px;}}

        /* Metric cards */
        .metric-card {{
            background: {t['surface']};
            border: 1px solid {t['border']};
            border-radius: 12px;
            padding: 16px 16px 14px 16px;
            box-shadow: 0 2px 10px {t['shadow']};
            min-height: 110px;
        }}
        .metric-label {{color: {t['muted']}; font-size: 0.8rem; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700;}}
        .metric-value {{color: {t['text']}; font-size: 1.85rem; font-weight: 800; line-height: 1.1;}}
        .metric-delta {{margin-top: 8px; font-size: 0.9rem; font-weight: 600;}}

        /* Badges */
        .badge {{padding: 5px 12px; border-radius: 999px; font-weight: 700; display: inline-block; font-size: 0.84rem;}}
        .risk-high {{background: {badge_high_bg}; color: {badge_high_fg}; border: 1px solid {badge_high_bd};}}
        .risk-medium {{background: {badge_med_bg}; color: {badge_med_fg}; border: 1px solid {badge_med_bd};}}
        .risk-low {{background: {badge_low_bg}; color: {badge_low_fg}; border: 1px solid {badge_low_bd};}}
        .risk-safe {{background: {badge_safe_bg}; color: {badge_safe_fg}; border: 1px solid {badge_safe_bd};}}

        /* Info panels */
        .info-panel {{
            background: {t['surface']};
            border: 1px solid {t['border']};
            border-radius: 10px;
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
        code {{
            background: {code_bg} !important;
            color: {t['text']} !important;
            padding: 1px 5px;
            border-radius: 4px;
        }}

        /* Signature */
        .signature-wrap {{
            margin-top: 18px;
            padding: 14px 16px;
            border-radius: 10px;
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
        </style>
        """,
        unsafe_allow_html=True,
    )
