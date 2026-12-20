"""PackageGuard — Offline Python Package Security Scanner Dashboard."""

from __future__ import annotations

import html
import io
import zipfile
from collections import Counter
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st

from packageguard import __app_name__, __version__
from packageguard.config import (
    ALL_CATEGORIES,
    MAX_PY_FILE_BYTES,
    MAX_ZIP_BYTES,
    SEVERITY_COLORS,
    SEVERITY_WEIGHTS,
)
from packageguard.history import append_history, clear_history, load_history
from packageguard.models import ScanResult, UploadedTextFile
from packageguard.report_generator import generate_pdf_report
from packageguard.scanner_service import run_scan
from packageguard.upload_handler import (
    extract_zip_safely,
    validate_requirements_upload,
    validate_single_python_upload,
)


SAMPLES_DIR = Path(__file__).resolve().parent / "samples"

st.set_page_config(
    page_title="PackageGuard — Python Security Scanner",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ---------------------------------------------------------------------------
# Dark Navy + Blue/Cyan Cybersecurity Styling
# ---------------------------------------------------------------------------
CUSTOM_CSS = """
<style>
/* Global canvas */
.stApp {
    background: radial-gradient(circle at 12% 0%, #0d2240 0%, #071120 46%, #050b16 100%);
    color: #e2e8f0;
}

/* Sidebar */
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #091427 0%, #07101f 100%);
    border-right: 1px solid rgba(56, 189, 248, 0.16);
}

/* Typography tweaks */
h1, h2, h3, h4 {
    color: #f1f5f9 !important;
    letter-spacing: -0.015em;
}

/* Brand header inside sidebar */
.pg-brand {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 6px 4px 16px 4px;
    border-bottom: 1px solid rgba(56, 189, 248, 0.18);
    margin-bottom: 14px;
}
.pg-logo-badge {
    width: 40px;
    height: 40px;
    border-radius: 10px;
    background: linear-gradient(135deg, #2563eb, #06b6d4);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 20px;
    box-shadow: 0 0 20px rgba(34, 211, 238, 0.25);
}
.pg-brand-title {
    font-size: 1.25rem;
    font-weight: 700;
    color: #f8fafc;
    line-height: 1.1;
}
.pg-brand-sub {
    font-size: 0.72rem;
    color: #38bdf8;
    text-transform: uppercase;
    letter-spacing: 0.08em;
}

/* Hero banner */
.pg-hero {
    background: linear-gradient(125deg, rgba(16, 36, 68, 0.92), rgba(8, 22, 42, 0.95));
    border: 1px solid rgba(34, 211, 238, 0.22);
    border-radius: 16px;
    padding: 22px 26px;
    margin-bottom: 20px;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.28);
}
.pg-hero-kicker {
    font-size: 0.74rem;
    color: #22d3ee;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    font-weight: 600;
    margin-bottom: 4px;
}
.pg-hero-title {
    font-size: 1.75rem;
    font-weight: 700;
    color: #f8fafc;
    margin: 0 0 6px 0;
}
.pg-hero-desc {
    color: #94a3b8;
    font-size: 0.94rem;
    margin: 0;
    line-height: 1.5;
}

/* KPI metric cards */
.pg-card {
    background: linear-gradient(180deg, rgba(13, 28, 51, 0.95) 0%, rgba(10, 22, 40, 0.95) 100%);
    border: 1px solid rgba(56, 189, 248, 0.18);
    border-radius: 14px;
    padding: 18px 20px;
    height: 100%;
    box-shadow: 0 8px 22px rgba(0, 0, 0, 0.22);
}
.pg-card-label {
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #94a3b8;
    margin-bottom: 8px;
}
.pg-card-value {
    font-size: 2rem;
    font-weight: 700;
    color: #f8fafc;
    line-height: 1.1;
}
.pg-card-sub {
    font-size: 0.8rem;
    color: #64748b;
    margin-top: 6px;
}

/* Accent border utilities */
.pg-accent-cyan { border-top: 3px solid #22d3ee; }
.pg-accent-blue { border-top: 3px solid #3b82f6; }
.pg-accent-high { border-top: 3px solid #f87171; }
.pg-accent-med  { border-top: 3px solid #fbbf24; }
.pg-accent-low  { border-top: 3px solid #10b981; }

/* Severity pills */
.pg-pill {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
}
.pg-pill-high {
    background: rgba(248, 113, 113, 0.16);
    color: #fca5a5;
    border: 1px solid rgba(248, 113, 113, 0.45);
}
.pg-pill-medium {
    background: rgba(251, 191, 36, 0.14);
    color: #fcd34d;
    border: 1px solid rgba(251, 191, 36, 0.4);
}
.pg-pill-low {
    background: rgba(34, 211, 238, 0.14);
    color: #67e8f9;
    border: 1px solid rgba(34, 211, 238, 0.4);
}
.pg-pill-safe {
    background: rgba(16, 185, 129, 0.16);
    color: #6ee7b7;
    border: 1px solid rgba(16, 185, 129, 0.42);
}

/* Finding detail card */
.pg-finding {
    background: rgba(13, 28, 51, 0.85);
    border: 1px solid rgba(56, 189, 248, 0.16);
    border-radius: 12px;
    padding: 14px 16px;
    margin-bottom: 10px;
}
.pg-code {
    font-family: "Cascadia Code", "Fira Code", Consolas, monospace;
    background: #060f1d;
    border: 1px solid rgba(148, 163, 184, 0.22);
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 0.82rem;
    color: #bae6fd;
    margin: 8px 0;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
}

/* Notice box */
.pg-notice {
    background: rgba(14, 116, 144, 0.14);
    border-left: 3px solid #22d3ee;
    border-radius: 8px;
    padding: 12px 16px;
    color: #cbd5e1;
    font-size: 0.88rem;
    margin: 10px 0 16px 0;
}
.pg-warn {
    background: rgba(217, 119, 6, 0.14);
    border-left: 3px solid #fbbf24;
    border-radius: 8px;
    padding: 12px 16px;
    color: #fef3c7;
    font-size: 0.88rem;
    margin: 10px 0 16px 0;
}

/* Primary button styling */
div.stButton > button[kind="primary"],
div.stDownloadButton > button[kind="primary"] {
    background: linear-gradient(90deg, #2563eb 0%, #0891b2 100%);
    border: none;
    color: #ffffff;
    font-weight: 600;
    border-radius: 10px;
    padding: 0.55rem 1.2rem;
}
div.stButton > button[kind="primary"]:hover,
div.stDownloadButton > button[kind="primary"]:hover {
    background: linear-gradient(90deg, #1d4ed8 0%, #06b6d4 100%);
}

/* Subtle divider */
hr {
    border-color: rgba(56, 189, 248, 0.14) !important;
}
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _esc(text: object) -> str:
    """HTML-escape all dynamic text before embedding in styled HTML cards."""
    return html.escape(str(text))


def _pill_html(severity: str) -> str:
    low = severity.lower()
    if "high" in low or low == "suspicious":
        cls = "pg-pill-high"
    elif "med" in low or low == "review" or "incomplete" in low or "unscanned" in low:
        cls = "pg-pill-medium"
    elif "safe" in low or low == "normal":
        cls = "pg-pill-safe"
    else:
        cls = "pg-pill-low"
    return f'<span class="pg-pill {cls}">{_esc(severity)}</span>'


def _load_sample_file(name: str) -> UploadedTextFile:
    data = (SAMPLES_DIR / name).read_bytes()
    return UploadedTextFile(filename=name, content_bytes=data, size_bytes=len(data), source="sample")


def _execute_and_store_scan(result: ScanResult) -> None:
    st.session_state["active_scan"] = result
    st.session_state["pdf_cache_id"] = None
    st.session_state["pdf_cache_bytes"] = None
    append_history(result.to_summary_dict())


def _get_pdf_bytes(result: ScanResult) -> bytes:
    if (
        st.session_state.get("pdf_cache_id") == result.scan_id
        and st.session_state.get("pdf_cache_bytes")
    ):
        return st.session_state["pdf_cache_bytes"]
    pdf = generate_pdf_report(result)
    st.session_state["pdf_cache_id"] = result.scan_id
    st.session_state["pdf_cache_bytes"] = pdf
    return pdf


def _risk_color_hex(level: str) -> str:
    if "High" in level:
        return "#f87171"
    if "Medium" in level or "Incomplete" in level or "Unscanned" in level:
        return "#fbbf24"
    return "#10b981"


def _risk_accent_class(level: str) -> str:
    if "High" in level:
        return "pg-accent-high"
    if "Medium" in level or "Incomplete" in level or "Unscanned" in level:
        return "pg-accent-med"
    return "pg-accent-low"


def _chart_layout(height: int = 290, title: str = "") -> dict:
    return {
        "title": {"text": title, "font": {"color": "#e2e8f0", "size": 15}},
        "height": height,
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(0,0,0,0)",
        "font": {"color": "#cbd5e1", "size": 12},
        "margin": {"l": 20, "r": 20, "t": 46 if title else 22, "b": 24},
    }


def _build_sample_zip_bytes() -> bytes:
    """Create a downloadable sample ZIP project on the fly (never executed)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in ("safe_calculator.py", "suspicious_demo.py", "malformed_sample.py"):
            path = SAMPLES_DIR / fname
            if path.exists():
                zf.writestr(f"demo_project/{fname}", path.read_bytes())
        req_path = SAMPLES_DIR / "requirements_sample.txt"
        if req_path.exists():
            zf.writestr("demo_project/requirements.txt", req_path.read_bytes())
    return buf.getvalue()


def _init_session_state() -> None:
    if "active_scan" not in st.session_state:
        st.session_state["active_scan"] = None
    if "nav_page" not in st.session_state:
        st.session_state["nav_page"] = "Dashboard"
        
        
    


def _render_no_scan_prompt() -> None:
    st.markdown(
        """
        <div class="pg-notice">
            <b>No active scan loaded yet.</b> Go to <b>Upload &amp; Scan</b> to upload your own Python
            files or ZIP archive, or load a built-in demo sample below to explore PackageGuard right away.
        </div>
        """,
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns(3)
    with c1:
        if st.button("Scan Safe Sample", width="stretch"):
            res = run_scan("Safe Calculator Sample", [_load_sample_file("safe_calculator.py")])
            _execute_and_store_scan(res)
            st.rerun()
    with c2:
        if st.button("Scan Suspicious Demo", type="primary", width="stretch"):
            res = run_scan(
                "Suspicious Demo (Static Only)",
                [_load_sample_file("suspicious_demo.py")],
                [_load_sample_file("requirements_sample.txt")],
            )
            _execute_and_store_scan(res)
            st.rerun()
    with c3:
        if st.button("Scan Mixed Sample Project", width="stretch"):
            res = run_scan(
                "Mixed Sample Project",
                [
                    _load_sample_file("safe_calculator.py"),
                    _load_sample_file("suspicious_demo.py"),
                    _load_sample_file("malformed_sample.py"),
                ],
                [_load_sample_file("requirements_sample.txt")],
            )
            _execute_and_store_scan(res)
            st.rerun()


# ---------------------------------------------------------------------------
# Sidebar Navigation
# ---------------------------------------------------------------------------
_init_session_state()

PAGES = [
    "Dashboard",
    "Upload & Scan",
    "Findings & Permissions",
    "Risk Score Breakdown",
    "Dependency Analysis",
    "PDF Report",
    "About & Safety",
]

with st.sidebar:
    st.markdown(
        f"""
        <div class="pg-brand">
            <div class="pg-logo-badge">🛡️</div>
            <div>
                <div class="pg-brand-title">{_esc(__app_name__)}</div>
                <div class="pg-brand-sub">Static Security Scanner</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    selected_page = st.radio(
        "Navigation",
        PAGES,
        key="nav_page",
        label_visibility="collapsed",
    )

    st.markdown("---")
    active: ScanResult | None = st.session_state.get("active_scan")
    if active is not None:
        st.caption("ACTIVE SCAN")
        st.markdown(f"**{active.project_name}**")
        sidebar_score = "N/A" if "Incomplete" in active.risk.level else f"{active.risk.score}/100"
        st.markdown(
            f"{_pill_html(active.risk.level)} &nbsp; `{sidebar_score}`",
            unsafe_allow_html=True,
        )
        st.caption(f"{active.total_files} file(s) · {active.total_findings} finding(s)")
        st.caption(f"ID: `{active.scan_id}`")
    else:
        st.caption("ACTIVE SCAN")
        st.caption("None loaded yet.")

    st.markdown("---")
    st.markdown(
        """
        <div style="font-size:0.78rem;color:#94a3b8;line-height:1.45;">
            <b style="color:#22d3ee;">Offline &amp; Safe</b><br/>
            • Never executes uploaded code<br/>
            • Never installs dependencies<br/>
            • Zero external API calls
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.caption(f"Version {__version__}")


# ---------------------------------------------------------------------------
# Page 1: Dashboard
# ---------------------------------------------------------------------------
def page_dashboard() -> None:
    st.markdown(
        """
        <div class="pg-hero">
            <div class="pg-hero-kicker">Python Static Security Overview</div>
            <div class="pg-hero-title">PackageGuard Security Dashboard</div>
            <p class="pg-hero-desc">
                Inspect Python source files and ZIP projects using Python AST static analysis —
                detecting suspicious capabilities, calculating an explainable risk score, checking
                dependency names, and exporting PDF reports safely offline.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    result: ScanResult | None = st.session_state.get("active_scan")
    if result is None:
        _render_no_scan_prompt()
    else:
        risk_accent = _risk_accent_class(result.risk.level)
        risk_hex = _risk_color_hex(result.risk.level)

        # KPI Cards
        k1, k2, k3, k4 = st.columns(4)
        with k1:
            st.markdown(
                f"""
                <div class="pg-card pg-accent-blue">
                    <div class="pg-card-label">Files Scanned</div>
                    <div class="pg-card-value">{result.total_files}</div>
                    <div class="pg-card-sub">{len(result.dependency_files)} dependency file(s)</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with k2:
            st.markdown(
                f"""
                <div class="pg-card pg-accent-cyan">
                    <div class="pg-card-label">Security Findings</div>
                    <div class="pg-card-value">{result.total_findings}</div>
                    <div class="pg-card-sub">Static AST review items</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        is_incomplete = result.risk.level == "Incomplete / Unscanned"
        risk_val_html = (
            "N/A"
            if is_incomplete
            else f"{result.risk.score}<span style=\"font-size:1.1rem;color:#94a3b8;\">/100</span>"
        )
        with k3:
            st.markdown(
                f"""
                <div class="pg-card {risk_accent}">
                    <div class="pg-card-label">Overall Risk Score</div>
                    <div class="pg-card-value" style="color:{risk_hex};">{risk_val_html}</div>
                    <div class="pg-card-sub">{_pill_html(result.risk.level)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with k4:
            st.markdown(
                f"""
                <div class="pg-card pg-accent-high">
                    <div class="pg-card-label">High / Medium / Low</div>
                    <div class="pg-card-value" style="font-size:1.65rem;">
                        <span style="color:#f87171;">{result.risk.high_count}</span>
                        <span style="color:#475569;"> / </span>
                        <span style="color:#fbbf24;">{result.risk.medium_count}</span>
                        <span style="color:#475569;"> / </span>
                        <span style="color:#22d3ee;">{result.risk.low_count}</span>
                    </div>
                    <div class="pg-card-sub">Severity indicators</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)

        # Charts Row
        ch1, ch2 = st.columns([1.05, 1.0])
        with ch1:
            gauge = go.Figure(
                go.Indicator(
                    mode="gauge+number",
                    value=result.risk.score,
                    number={"suffix": "/100", "font": {"color": "#f8fafc", "size": 36}},
                    gauge={
                        "axis": {"range": [0, 100], "tickcolor": "#64748b"},
                        "bar": {"color": risk_hex},
                        "bgcolor": "rgba(15, 23, 42, 0.7)",
                        "borderwidth": 1,
                        "bordercolor": "rgba(56, 189, 248, 0.25)",
                        "steps": [
                            {"range": [0, 29], "color": "rgba(16, 185, 129, 0.22)"},
                            {"range": [29, 64], "color": "rgba(251, 191, 36, 0.22)"},
                            {"range": [64, 100], "color": "rgba(248, 113, 113, 0.24)"},
                        ],
                    },
                )
            )
            gauge.update_layout(**_chart_layout(height=285, title="Overall Risk Gauge"))
            st.plotly_chart(gauge, width="stretch")

        with ch2:
            if result.total_findings > 0:
                donut = go.Figure(
                    data=[
                        go.Pie(
                            labels=["High", "Medium", "Low"],
                            values=[
                                result.risk.high_count,
                                result.risk.medium_count,
                                result.risk.low_count,
                            ],
                            hole=0.58,
                            marker={
                                "colors": [
                                    SEVERITY_COLORS["High"],
                                    SEVERITY_COLORS["Medium"],
                                    SEVERITY_COLORS["Low"],
                                ],
                                "line": {"color": "#071120", "width": 2},
                            },
                            textinfo="label+value",
                            textfont={"color": "#f8fafc"},
                        )
                    ]
                )
                donut.update_layout(
                    **_chart_layout(height=285, title="Findings by Severity"),
                    legend={"orientation": "h", "y": -0.08, "font": {"color": "#cbd5e1"}},
                )
                st.plotly_chart(donut, width="stretch")
            elif result.risk.level == "Incomplete / Unscanned":
                st.markdown(
                    """
                    <div class="pg-card pg-accent-med" style="display:flex;flex-direction:column;justify-content:center;align-items:center;min-height:260px;">
                        <div style="font-size:2.4rem;">⚠️</div>
                        <div style="font-size:1.15rem;font-weight:700;color:#fcd34d;margin-top:8px;">Incomplete / Unscanned</div>
                        <div style="font-size:0.88rem;color:#94a3b8;text-align:center;margin-top:6px;">
                            One or more Python files could not be parsed safely, so this scan cannot be classified as Low Risk.
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    """
                    <div class="pg-card pg-accent-low" style="display:flex;flex-direction:column;justify-content:center;align-items:center;min-height:260px;">
                        <div style="font-size:2.4rem;">✅</div>
                        <div style="font-size:1.15rem;font-weight:700;color:#6ee7b7;margin-top:8px;">Clean Static Scan</div>
                        <div style="font-size:0.88rem;color:#94a3b8;text-align:center;margin-top:6px;">
                            No suspicious AST operations were flagged in the scanned files.
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        # Category Breakdown Chart
        if result.total_findings > 0:
            cat_counts = Counter(f.category for f in result.findings)
            ordered_cats = [c for c in reversed(ALL_CATEGORIES) if cat_counts.get(c, 0) > 0]
            ordered_vals = [cat_counts[c] for c in ordered_cats]

            bar = go.Figure(
                go.Bar(
                    x=ordered_vals,
                    y=ordered_cats,
                    orientation="h",
                    marker={
                        "color": ordered_vals,
                        "colorscale": [[0, "#0284c7"], [1, "#22d3ee"]],
                    },
                    text=ordered_vals,
                    textposition="outside",
                )
            )
            bar.update_layout(
                **_chart_layout(height=290, title="Findings by Security Category"),
                xaxis={"gridcolor": "rgba(148,163,184,0.14)", "dtick": 1},
                yaxis={"automargin": True},
            )
            st.plotly_chart(bar, width="stretch")

        # Warnings banner if malformed Python or blocked ZIP paths happened
        if result.warnings:
            warn_items = "".join(f"<li>{_esc(w)}</li>" for w in result.warnings)
            st.markdown(
                f"""
                <div class="pg-warn">
                    <b>Scan Notes &amp; Safety Warnings</b>
                    <ul style="margin:6px 0 0 18px;padding:0;">{warn_items}</ul>
                </div>
                """,
                unsafe_allow_html=True,
            )

        # Quick action strip
        a1, a2, a3 = st.columns(3)
        with a1:
            if st.button("Inspect Detailed Findings →", width="stretch"):
                st.session_state["nav_page"] = "Findings & Permissions"
                st.rerun()
        with a2:
            if st.button("View Risk Score Breakdown →", width="stretch"):
                st.session_state["nav_page"] = "Risk Score Breakdown"
                st.rerun()
        with a3:
            pdf_bytes = _get_pdf_bytes(result)
            st.download_button(
                "Download PDF Security Report",
                data=pdf_bytes,
                file_name=f"PackageGuard_{result.scan_id}.pdf",
                mime="application/pdf",
                type="primary",
                width="stretch",
            )

    # Recent Scan Summary Table (always visible if history exists)
    st.markdown("---")
    h_col1, h_col2 = st.columns([4, 1])
    with h_col1:
        st.subheader("Recent Scan Summary")
    with h_col2:
        if st.button("Clear History", width="stretch"):
            clear_history()
            st.rerun()

    history = load_history()
    if not history:
        st.caption("No past scans recorded yet. History stores summary counts only — never uploaded source code.")
    else:
        rows = [
            {
                "Scan ID": h.get("scan_id", ""),
                "Project": h.get("project_name", ""),
                "Date": h.get("scanned_at", ""),
                "Files": h.get("total_files", 0),
                "Findings": h.get("total_findings", 0),
                "Risk Score": f"{h.get('risk_score', 0)}/100",
                "Risk Level": h.get("risk_level", ""),
                "High / Med / Low": f"{h.get('high_count', 0)} / {h.get('medium_count', 0)} / {h.get('low_count', 0)}",
            }
            for h in history
        ]
        st.dataframe(rows, width="stretch", hide_index=True)


# ---------------------------------------------------------------------------
# Page 2: Upload & Scan
# ---------------------------------------------------------------------------
def page_upload() -> None:
    st.markdown(
        """
        <div class="pg-hero">
            <div class="pg-hero-kicker">Safe Untrusted Intake</div>
            <div class="pg-hero-title">Upload &amp; Scan Files</div>
            <p class="pg-hero-desc">
                Upload individual <code>.py</code> files (plus an optional <code>requirements.txt</code>)
                or a <code>.zip</code> Python project. All files are read in memory and parsed strictly
                with <code>ast.parse()</code> — never executed or installed.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    py_mb = MAX_PY_FILE_BYTES // (1024 * 1024)
    zip_mb = MAX_ZIP_BYTES // (1024 * 1024)
    st.markdown(
        f"""
        <div class="pg-notice">
            <b>Active Upload Protections:</b>
            Individual <code>.py</code> max {py_mb} MB · ZIP archive max {zip_mb} MB ·
            ZIP path traversal (<code>..</code>, absolute paths, drive letters, symlinks) blocked ·
            Zip-bomb compression ratio checks enabled.
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_files, tab_zip, tab_samples = st.tabs(
        ["Upload Python Files", "Upload ZIP Project", "Try Built-In Samples"]
    )

    with tab_files:
        proj_name = st.text_input(
            "Project / Scan Name",
            value="Python File Scan",
            key="py_proj_name",
        )
        uploaded_pys = st.file_uploader(
            "Choose one or more Python source files (.py)",
            type=["py"],
            accept_multiple_files=True,
            key="py_uploader",
        )
        uploaded_req = st.file_uploader(
            "Optional: upload requirements.txt for dependency analysis",
            type=["txt"],
            accept_multiple_files=False,
            key="req_uploader",
        )

        if st.button("Scan Uploaded Files", type="primary", key="btn_scan_py"):
            if not uploaded_pys and not uploaded_req:
                st.warning("Please upload at least one `.py` file (or a `requirements.txt` file).")
            else:
                valid_pys: list[UploadedTextFile] = []
                valid_reqs: list[UploadedTextFile] = []
                intake_warnings: list[str] = []

                for uf in uploaded_pys or []:
                    validated, err = validate_single_python_upload(uf.name, uf.getvalue())
                    if validated:
                        valid_pys.append(validated)
                    if err:
                        intake_warnings.append(err)

                if uploaded_req is not None:
                    req_obj, req_err = validate_requirements_upload(
                        uploaded_req.name, uploaded_req.getvalue()
                    )
                    if req_obj:
                        valid_reqs.append(req_obj)
                    if req_err:
                        intake_warnings.append(req_err)

                if not valid_pys and not valid_reqs:
                    st.error(" ".join(intake_warnings) or "No valid files could be scanned.")
                else:
                    res = run_scan(proj_name, valid_pys, valid_reqs, initial_warnings=intake_warnings)
                    _execute_and_store_scan(res)
                    st.session_state["nav_page"] = "Dashboard"
                    st.rerun()

    with tab_zip:
        zip_proj_name = st.text_input(
            "Project / Scan Name",
            value="ZIP Project Scan",
            key="zip_proj_name",
        )
        uploaded_zip = st.file_uploader(
            "Choose a ZIP archive containing Python files (.zip)",
            type=["zip"],
            accept_multiple_files=False,
            key="zip_uploader",
        )

        if st.button("Safely Inspect & Scan ZIP", type="primary", key="btn_scan_zip"):
            if uploaded_zip is None:
                st.warning("Please upload a `.zip` archive first.")
            else:
                py_files, req_files, zip_warnings = extract_zip_safely(
                    uploaded_zip.name, uploaded_zip.getvalue()
                )
                if not py_files and not req_files:
                    for w in zip_warnings:
                        st.error(w)
                else:
                    res = run_scan(
                        zip_proj_name or uploaded_zip.name,
                        py_files,
                        req_files,
                        initial_warnings=zip_warnings,
                    )
                    _execute_and_store_scan(res)
                    st.rerun()

    with tab_samples:
        st.write(
            "Use these built-in samples to verify PackageGuard immediately without preparing your own files. "
            "The suspicious sample is **never executed** — it is parsed statically using `ast.parse()`."
        )
        sc1, sc2, sc3 = st.columns(3)
        with sc1:
            st.markdown(
                """
                <div class="pg-card pg-accent-low">
                    <div class="pg-card-label">Benign Sample</div>
                    <h4 style="margin:4px 0 8px 0;">safe_calculator.py</h4>
                    <p style="color:#94a3b8;font-size:0.86rem;">
                        Pure math and formatting functions. Expected: <b>0 findings</b>, Risk Score <b>0/100</b>.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Run Safe Sample Scan", width="stretch", key="sample_safe"):
                res = run_scan("Safe Calculator Sample", [_load_sample_file("safe_calculator.py")])
                _execute_and_store_scan(res)
                st.session_state["nav_page"] = "Dashboard"
                st.rerun()

        with sc2:
            st.markdown(
                """
                <div class="pg-card pg-accent-high">
                    <div class="pg-card-label">Suspicious Demo (Static Only)</div>
                    <h4 style="margin:4px 0 8px 0;">suspicious_demo.py</h4>
                    <p style="color:#94a3b8;font-size:0.86rem;">
                        Contains examples of <code>.env</code>, env vars, file I/O, network,
                        <code>os.system</code>, <code>subprocess</code>, <code>eval/exec</code>, and encoded execution.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Run Suspicious Demo Scan", type="primary", width="stretch", key="sample_sus"):
                res = run_scan(
                    "Suspicious Demo Project",
                    [_load_sample_file("suspicious_demo.py")],
                    [_load_sample_file("requirements_sample.txt")],
                )
                _execute_and_store_scan(res)
                st.session_state["nav_page"] = "Dashboard"
                st.rerun()

        with sc3:
            st.markdown(
                """
                <div class="pg-card pg-accent-med">
                    <div class="pg-card-label">Full Mixed Project</div>
                    <h4 style="margin:4px 0 8px 0;">Safe + Suspicious + Broken</h4>
                    <p style="color:#94a3b8;font-size:0.86rem;">
                        Scans safe code, suspicious demo, malformed syntax file, and sample
                        <code>requirements.txt</code> together.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Run Mixed Project Scan", width="stretch", key="sample_mix"):
                res = run_scan(
                    "Mixed Sample Project",
                    [
                        _load_sample_file("safe_calculator.py"),
                        _load_sample_file("suspicious_demo.py"),
                        _load_sample_file("malformed_sample.py"),
                    ],
                    [_load_sample_file("requirements_sample.txt")],
                )
                _execute_and_store_scan(res)
                st.session_state["nav_page"] = "Dashboard"
                st.rerun()

        st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
        st.download_button(
            "Download Sample Project as ZIP (to test ZIP upload)",
            data=_build_sample_zip_bytes(),
            file_name="packageguard_sample_project.zip",
            mime="application/zip",
        )


# ---------------------------------------------------------------------------
# Page 3: Findings & Permissions
# ---------------------------------------------------------------------------
def page_findings() -> None:
    st.markdown(
        """
        <div class="pg-hero">
            <div class="pg-hero-kicker">Permission &amp; Capability Analysis</div>
            <div class="pg-hero-title">Security Findings</div>
            <p class="pg-hero-desc">
                Review every potentially suspicious operation with exact filename, line number,
                pattern snippet, severity, and a plain-English explanation of why it deserves attention.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    result: ScanResult | None = st.session_state.get("active_scan")
    if result is None:
        _render_no_scan_prompt()
        return

    st.markdown(
        """
        <div class="pg-notice">
            <b>Important context:</b> Not every detected operation is malicious. Legitimate programs
            often read files, check environment variables, or call APIs. PackageGuard highlights where
            those capabilities occur so you can review them quickly.
        </div>
        """,
        unsafe_allow_html=True,
    )

    # File Capability Matrix
    with st.expander("File Permission / Capability Matrix", expanded=True):
        matrix_rows = []
        for f_res in result.files:
            cats = {item.category for item in f_res.findings}
            row = {
                "File": f_res.filename,
                "Status": f_res.status,
                "Findings": f_res.finding_count,
                "Highest": "Unscanned" if f_res.status != "ok" else f_res.highest_severity,
            }
            for cat in ALL_CATEGORIES:
                short_name = (
                    cat.replace("File Access & Modification", "Files")
                    .replace(".env File Access", ".env")
                    .replace("Environment Variables", "Env Vars")
                    .replace("Network Requests", "Network")
                    .replace("System Command Execution", "Shell/OS")
                    .replace("Dynamic Code Execution", "eval/exec")
                    .replace("Encoded Code & Deserialization", "Encoded")
                )
                row[short_name] = "YES" if cat in cats else "—"
            matrix_rows.append(row)
        st.dataframe(matrix_rows, width="stretch", hide_index=True)

    if not result.findings:
        if result.risk.level == "Incomplete / Unscanned":
            st.warning(
                "Incomplete / Unscanned: one or more files could not be parsed safely, "
                "so PackageGuard cannot confirm the absence of suspicious operations."
            )
        else:
            st.success("No suspicious operations were found in the active scan.")
        return

    # Filters
    f1, f2, f3, f4 = st.columns([1.0, 1.3, 1.2, 1.4])
    with f1:
        sev_filter = st.multiselect(
            "Severity",
            ["High", "Medium", "Low"],
            default=["High", "Medium", "Low"],
        )
    with f2:
        available_cats = sorted({f.category for f in result.findings})
        cat_filter = st.multiselect("Category", available_cats, default=available_cats)
    with f3:
        available_files = sorted({f.filename for f in result.findings})
        file_filter = st.multiselect("File", available_files, default=available_files)
    with f4:
        search_q = st.text_input("Keyword filter", placeholder="e.g. .env, subprocess, eval").strip().lower()

    filtered = [
        f
        for f in result.findings
        if f.severity in sev_filter
        and f.category in cat_filter
        and f.filename in file_filter
        and (
            not search_q
            or search_q in f.operation.lower()
            or search_q in f.pattern.lower()
            or search_q in f.explanation.lower()
            or search_q in f.filename.lower()
        )
    ]

    st.caption(f"Showing **{len(filtered)}** of **{len(result.findings)}** findings.")

    view_mode = st.radio("View mode", ["Detailed Cards", "Compact Table"], horizontal=True)
    if view_mode == "Compact Table":
        st.dataframe(
            [
                {
                    "File": f.filename,
                    "Line": f.line,
                    "Severity": f.severity,
                    "Category": f.category,
                    "Detected Operation": f.operation,
                    "Code Pattern": f.pattern,
                    "Explanation": f.explanation,
                }
                for f in filtered
            ],
            width="stretch",
            hide_index=True,
        )
    else:
        for item in filtered:
            linked_badge = (
                f'<div style="font-size:0.78rem;color:#38bdf8;margin-top:6px;">🔗 {_esc(item.linked_to)}</div>'
                if item.linked_to
                else ""
            )
            st.markdown(
                f"""
                <div class="pg-finding">
                    <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
                        <div>
                            {_pill_html(item.severity)}
                            <strong style="color:#f8fafc;margin-left:8px;">{_esc(item.operation)}</strong>
                        </div>
                        <span style="font-size:0.82rem;color:#38bdf8;">
                            {_esc(item.filename)} : Line {item.line}
                        </span>
                    </div>
                    <div style="font-size:0.78rem;color:#94a3b8;margin-top:4px;">
                        Category: {_esc(item.category)}
                    </div>
                    <div class="pg-code">{_esc(item.pattern)}</div>
                    <div style="font-size:0.88rem;color:#cbd5e1;line-height:1.45;">
                        <b>Why this deserves attention:</b> {_esc(item.explanation)}
                    </div>
                    {linked_badge}
                </div>
                """,
                unsafe_allow_html=True,
            )


# ---------------------------------------------------------------------------
# Page 4: Risk Score Breakdown
# ---------------------------------------------------------------------------
def page_risk() -> None:
    st.markdown(
        """
        <div class="pg-hero">
            <div class="pg-hero-kicker">Transparent Methodology</div>
            <div class="pg-hero-title">Explainable Risk Score</div>
            <p class="pg-hero-desc">
                Understand exactly how PackageGuard computes the 0–100 score from finding severities
                and risky capability combinations.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    result: ScanResult | None = st.session_state.get("active_scan")
    if result is None:
        _render_no_scan_prompt()
        return

    risk = result.risk
    risk_hex = _risk_color_hex(risk.level)

    c1, c2 = st.columns([1, 1.4])
    is_incomplete = risk.level == "Incomplete / Unscanned"
    score_display = (
        "N/A"
        if is_incomplete
        else f'{risk.score}<span style="font-size:1.3rem;color:#94a3b8;"> / 100</span>'
    )
    with c1:
        st.markdown(
            f"""
            <div class="pg-card {_risk_accent_class(risk.level)}">
                <div class="pg-card-label">Final Risk Score</div>
                <div class="pg-card-value" style="color:{risk_hex};font-size:3rem;">{score_display}</div>
                <div style="margin:8px 0;">{_pill_html(risk.level)}</div>
                <p style="color:#cbd5e1;font-size:0.9rem;line-height:1.5;margin-top:8px;">
                    {_esc(risk.summary)}
                </p>
                <div style="font-size:0.8rem;color:#94a3b8;margin-top:8px;">
                    Raw accumulated points: <b>{risk.raw_score}</b> (clamped to 0–100)
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            f"""
            <div class="pg-card pg-accent-blue">
                <div class="pg-card-label">How the Score Is Calculated</div>
                <ul style="color:#cbd5e1;font-size:0.9rem;line-height:1.7;margin:4px 0 0 18px;">
                    <li><b>Low severity finding:</b> +{SEVERITY_WEIGHTS['Low']} pts</li>
                    <li><b>Medium severity finding:</b> +{SEVERITY_WEIGHTS['Medium']} pts</li>
                    <li><b>High severity finding:</b> +{SEVERITY_WEIGHTS['High']} pts</li>
                    <li><b>Repetition cap:</b> The same rule in the same file counts at most 3 times (all matches remain visible in Findings).</li>
                    <li><b>Combination bonuses:</b>
                        <ul>
                            <li><b>+10 pts</b> if the same file accesses <code>.env</code>/secrets AND makes network requests</li>
                            <li><b>+10 pts</b> for encoded/compressed dynamic execution (<code>exec/eval</code> + decoder)</li>
                            <li><b>+5 pts</b> for shell-mode subprocess execution (<code>shell=True</code>)</li>
                        </ul>
                    </li>
                    <li><b>Thresholds:</b> 0–29 Low Risk · 30–64 Medium Risk · 65–100 High Risk</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)

    if not risk.components:
        if is_incomplete:
            st.warning(
                "Incomplete / Unscanned: no score could be calculated safely for unparseable Python files."
            )
        else:
            st.success("Zero points contributed because no suspicious findings were detected.")
        return

    # Contribution chart by type
    finding_pts = sum(c.points for c in risk.components if c.kind == "finding")
    combo_pts = sum(c.points for c in risk.components if c.kind == "combo")
    fig = go.Figure(
        go.Bar(
            x=["Individual Findings", "Combination Bonuses", "Raw Total", "Final Score (0–100)"],
            y=[finding_pts, combo_pts, risk.raw_score, risk.score],
            marker={
                "color": ["#22d3ee", "#fbbf24", "#3b82f6", risk_hex],
            },
            text=[finding_pts, combo_pts, risk.raw_score, risk.score],
            textposition="outside",
        )
    )
    fig.update_layout(
        **_chart_layout(height=280, title="Point Contributions to Risk Score"),
        yaxis={"gridcolor": "rgba(148,163,184,0.14)"},
    )
    st.plotly_chart(fig, width="stretch")

    st.subheader("Itemized Score Breakdown")
    st.dataframe(
        [
            {
                "Component": c.label,
                "Type": c.kind.title(),
                "Points": f"+{c.points}" if c.points > 0 else "0",
                "Explanation": c.reason,
            }
            for c in risk.components
        ],
        width="stretch",
        hide_index=True,
    )


# ---------------------------------------------------------------------------
# Page 5: Dependency Analysis
# ---------------------------------------------------------------------------
def page_dependencies() -> None:
    st.markdown(
        """
        <div class="pg-hero">
            <div class="pg-hero-kicker">Offline Requirements Inspection</div>
            <div class="pg-hero-title">Dependency Analysis</div>
            <p class="pg-hero-desc">
                Inspect <code>requirements.txt</code> entries, version constraints, direct URL installs,
                and lookalike/typosquatted package names — without installing anything.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    result: ScanResult | None = st.session_state.get("active_scan")
    if result is None:
        _render_no_scan_prompt()
        return

    st.markdown(
        """
        <div class="pg-warn">
            <b>Important distinction:</b> PackageGuard performs <b>offline listing and heuristic name checks</b>
            only. It does <b>not</b> query online CVE/OSV vulnerability databases and does <b>not</b>
            certify packages as vulnerability-free. Uploaded dependencies are never installed.
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not result.dependencies:
        st.info(
            "No `requirements.txt` entries were included in the active scan. "
            "Upload a `requirements.txt` file (or include one in your ZIP project) in **Upload & Scan**."
        )
        return

    total_deps = len(result.dependencies)
    sus_deps = sum(1 for d in result.dependencies if d.status == "suspicious")
    rev_deps = sum(1 for d in result.dependencies if d.status == "review")
    norm_deps = sum(1 for d in result.dependencies if d.status == "normal")

    d1, d2, d3, d4 = st.columns(4)
    for col, label, val, accent in (
        (d1, "Listed Packages", total_deps, "pg-accent-blue"),
        (d2, "Suspicious Names / URLs", sus_deps, "pg-accent-high"),
        (d3, "Review / Unpinned", rev_deps, "pg-accent-med"),
        (d4, "Normal Listed", norm_deps, "pg-accent-low"),
    ):
        with col:
            st.markdown(
                f"""
                <div class="pg-card {accent}">
                    <div class="pg-card-label">{label}</div>
                    <div class="pg-card-value">{val}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)

    st.dataframe(
        [
            {
                "Source": d.source_file,
                "Line": d.line,
                "Package": d.package_name,
                "Version Constraint": d.constraint,
                "Status": d.status.title(),
                "Notes (Heuristic Check — Not CVE)": d.notes,
            }
            for d in result.dependencies
        ],
        width="stretch",
        hide_index=True,
    )


# ---------------------------------------------------------------------------
# Page 6: PDF Report
# ---------------------------------------------------------------------------
def page_report() -> None:
    st.markdown(
        """
        <div class="pg-hero">
            <div class="pg-hero-kicker">Exportable Documentation</div>
            <div class="pg-hero-title">PDF Security Report</div>
            <p class="pg-hero-desc">
                Generate a structured, shareable ReportLab PDF report containing project metadata,
                files scanned, findings with line numbers, risk score breakdown, dependencies,
                and actionable security recommendations.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    result: ScanResult | None = st.session_state.get("active_scan")
    if result is None:
        _render_no_scan_prompt()
        return

    pdf_bytes = _get_pdf_bytes(result)
    size_kb = max(1, round(len(pdf_bytes) / 1024))

    c1, c2 = st.columns([1.4, 1])
    with c1:
        st.markdown(
            f"""
            <div class="pg-card pg-accent-cyan">
                <div class="pg-card-label">Report Preview Metadata</div>
                <div style="color:#e2e8f0;font-size:0.92rem;line-height:1.8;">
                    <b>Project Name:</b> {_esc(result.project_name)}<br/>
                    <b>Scan ID:</b> <code>{_esc(result.scan_id)}</code><br/>
                    <b>Scan Date:</b> {_esc(result.scanned_at)}<br/>
                    <b>Files Included:</b> {result.total_files}<br/>
                    <b>Findings Included:</b> {result.total_findings}<br/>
                    <b>Risk Score:</b> {result.risk.score}/100 ({_esc(result.risk.level)})<br/>
                    <b>Dependencies Listed:</b> {len(result.dependencies)}<br/>
                    <b>PDF File Size:</b> ~{size_kb} KB
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            """
            <div class="pg-card pg-accent-blue">
                <div class="pg-card-label">Included Sections</div>
                <ul style="color:#cbd5e1;font-size:0.88rem;line-height:1.65;margin:4px 0 0 18px;">
                    <li>Executive Risk Summary &amp; KPI Strip</li>
                    <li>Files Scanned &amp; Parse Status Table</li>
                    <li>Detailed Findings (File, Line, Severity, Explanation)</li>
                    <li>Risk Score Calculation Breakdown</li>
                    <li>Dependency Analysis &amp; Offline Disclaimer</li>
                    <li>Tailored Security Recommendations</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)
    st.download_button(
        "Download PDF Security Report",
        data=pdf_bytes,
        file_name=f"PackageGuard_{result.scan_id}.pdf",
        mime="application/pdf",
        type="primary",
    )

    st.subheader("Security Recommendations Included")
    for rec in result.recommendations:
        st.markdown(f"- {rec}")


# ---------------------------------------------------------------------------
# Page 7: About & Safety
# ---------------------------------------------------------------------------
def page_about() -> None:
    st.markdown(
        """
        <div class="pg-hero">
            <div class="pg-hero-kicker">Architecture &amp; Safeguards</div>
            <div class="pg-hero-title">About PackageGuard</div>
            <p class="pg-hero-desc">
                Built as a free, beginner-friendly, offline-first static security scanner for Python code.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    c1, c2 = st.columns(2)
    with c1:
        st.markdown(
            """
            <div class="pg-card pg-accent-cyan">
                <div class="pg-card-label">Security Guarantees</div>
                <ul style="color:#cbd5e1;font-size:0.9rem;line-height:1.7;margin:4px 0 0 18px;">
                    <li><b>Never executes uploaded code:</b> uses Python's <code>ast.parse()</code> only.</li>
                    <li><b>Never installs uploaded packages:</b> parses <code>requirements.txt</code> as plain text.</li>
                    <li><b>ZIP safety:</b> reads eligible files strictly in memory, blocking path traversal, symlinks, encrypted members, and zip bombs.</li>
                    <li><b>100% local &amp; offline:</b> uploaded code and secrets are never sent to external AI services or APIs.</li>
                    <li><b>Safe error handling:</b> malformed Python files are caught without echoing source code in warnings.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            """
            <div class="pg-card pg-accent-blue">
                <div class="pg-card-label">Limitations to Keep in Mind</div>
                <ul style="color:#cbd5e1;font-size:0.9rem;line-height:1.7;margin:4px 0 0 18px;">
                    <li>Static analysis highlights <i>potential</i> risks, not definitive proof of malware.</li>
                    <li>Heavily obfuscated dynamic code constructed at runtime may require manual review.</li>
                    <li>Dependency analysis checks spelling similarity and URL sources offline — it does not replace a live CVE database check (such as <code>pip-audit</code>).</li>
                    <li>Always review flagged lines in context before trusting an unfamiliar package.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)
    st.markdown(
        """
        <div class="pg-card pg-accent-low">
            <div class="pg-card-label">Free Open-Source Stack</div>
            <p style="color:#cbd5e1;font-size:0.9rem;margin:0;">
                <b>Python</b> · <b>Streamlit</b> (Web UI) · <b>Python AST</b> (Static Scanner) ·
                <b>Plotly</b> (Interactive Charts) · <b>ReportLab</b> (PDF Reports) · <b>pytest</b> (Automated Tests)
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------
ROUTER = {
    "Dashboard": page_dashboard,
    "Upload & Scan": page_upload,
    "Findings & Permissions": page_findings,
    "Risk Score Breakdown": page_risk,
    "Dependency Analysis": page_dependencies,
    "PDF Report": page_report,
    "About & Safety": page_about,
}
ROUTER[selected_page]()
