import streamlit as st

from style import inject_css
import pages_content as pc

st.set_page_config(
    page_title="PII Leak Scanner",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

if "dark_mode" not in st.session_state:
    st.session_state.dark_mode = False

# CSS is injected using the current dark_mode value. The toggle updates it
# and Streamlit reruns the whole script, so the whole app updates.
inject_css(dark=st.session_state.dark_mode)

PAGES = {
    "Overview": "home",
    "Scan & Report": "scan",
    "About the Project": "about",
}

if "nav" not in st.session_state:
    st.session_state.nav = "Overview"

# Apply pending navigation request BEFORE the radio is instantiated.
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
                <div class="brand-sub">Scan files before sharing</div>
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
        Detects emails, phones, IDs, cards, secrets and more using rules + ML.
        Masked examples only.
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("<hr class='sidebar-divider'>", unsafe_allow_html=True)
    st.markdown("###### 📄 Scan status")
    last = st.session_state.get("last_scan")
    if last:
        st.markdown(
            f"""
            <div class="sidebar-stat-row">
                <span class="sidebar-stat-label">File</span>
                <span class="sidebar-stat-value">{last['name'][:18]}</span>
            </div>
            <div class="sidebar-stat-row">
                <span class="sidebar-stat-label">Risk</span>
                <span class="sidebar-stat-value">{last['score']}/100</span>
            </div>
            <div class="sidebar-stat-row">
                <span class="sidebar-stat-label">PII columns</span>
                <span class="sidebar-stat-value">{last['pii_cols']}</span>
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

    st.markdown(
        """
        <div class="dev-signature-wrap">
            <a class="dev-signature" href="https://github.com/" target="_blank" title="Kareem Tammam">Kareem Tammam</a>
            <div class="dev-signature-sub">Crafted with passion</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

page_key = PAGES[selection]

if page_key == "home":
    pc.render_home()
elif page_key == "scan":
    pc.render_scan()
elif page_key == "about":
    pc.render_about()
