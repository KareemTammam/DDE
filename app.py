import streamlit as st

from style import inject_css, render_signature
import pages_content as pc

st.set_page_config(
    page_title="PII Leak Scanner",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

if "dark_mode" not in st.session_state:
    st.session_state.dark_mode = False

# CSS is injected using whatever dark_mode value survived from the previous
# run; the toggle widget created later in the sidebar just updates that
# value and triggers a rerun — no ordering problem, since Streamlit reruns
# the whole script top to bottom on every interaction.
inject_css(dark=st.session_state.dark_mode)

PAGES = {
    "Overview": "home",
    "Scan & Report": "scan",
    "Visual Analytics": "analytics",
    "About the Project": "about",
}

if "nav" not in st.session_state:
    st.session_state.nav = "Overview"

# Apply any pending navigation request (set by in-page buttons) BEFORE the
# sidebar radio widget below is instantiated — Streamlit forbids mutating a
# widget-bound session_state key after that widget has been created.
if "nav_request" in st.session_state:
    st.session_state.nav = st.session_state.pop("nav_request")

with st.sidebar:
    top_l, top_r = st.columns([2.4, 1])
    with top_l:
        st.markdown(
            "<div style='font-size:0.72rem; color:#94A3B8; padding-top:0.4rem;'>"
            "🌙 Dark mode (whole app)</div>",
            unsafe_allow_html=True,
        )
    with top_r:
        st.toggle("Dark", key="dark_mode", label_visibility="collapsed")

    st.markdown(
        """
        <div class="brand-frame">
            <div style="font-size:1.7rem;">🛡️</div>
            <div>
                <div class="brand-title">PII Leak<br>Scanner</div>
                <div class="brand-sub">Data Privacy Detector</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    selection = st.radio(
        "Navigate",
        list(PAGES.keys()),
        label_visibility="collapsed",
        key="nav",
    )

    st.markdown("<hr class='sidebar-divider'>", unsafe_allow_html=True)
    st.markdown(
        """
        <div class="sidebar-muted" style="font-size:0.72rem; line-height:1.45;">
        Built with scikit-learn &amp; Streamlit — detects emails, phones, national IDs,
        credit cards, IBANs, SSNs, API keys and secrets in CSV/Excel files using
        deterministic rules plus a column-level ML model. Masked examples only.
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("<hr class='sidebar-divider'>", unsafe_allow_html=True)
    st.markdown("###### 📋 Last scan")
    last = st.session_state.get("last_scan")
    if last:
        st.markdown(
            f"""
            <div class="sidebar-stat-row">
                <span class="sidebar-stat-label">File</span>
                <span class="sidebar-stat-value">{last['name'][:18]}</span>
            </div>
            <div class="sidebar-stat-row">
                <span class="sidebar-stat-label">Risk score</span>
                <span class="sidebar-stat-value">{last['score']}/100 ({last['level']})</span>
            </div>
            <div class="sidebar-stat-row">
                <span class="sidebar-stat-label">PII columns</span>
                <span class="sidebar-stat-value">{last['pii_cols']} / {last['columns']}</span>
            </div>
            <div class="sidebar-stat-row">
                <span class="sidebar-stat-label">Rows scanned</span>
                <span class="sidebar-stat-value">{last['rows']:,}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            """
            <div class="sidebar-stat-row">
                <span class="sidebar-stat-label">Status</span>
                <span class="sidebar-stat-value">No scan yet</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

    render_signature(in_sidebar=True)

page_key = PAGES[selection]

if page_key == "home":
    pc.render_home()
elif page_key == "scan":
    pc.render_scan()
elif page_key == "analytics":
    pc.render_analytics()
elif page_key == "about":
    pc.render_about()
