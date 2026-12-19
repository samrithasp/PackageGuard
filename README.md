# PackageGuard

**PackageGuard** is a beginner-friendly, offline Python package security scanner built with **Python**, **Streamlit**, **Python AST**, **Plotly**, and **ReportLab**.

Upload individual `.py` files or a `.zip` Python project to inspect potentially suspicious operations, review an explainable 0–100 risk score, check `requirements.txt` dependency names, and download a formatted PDF security report — **without ever executing uploaded code or installing uploaded packages.**

## Quick Start (Windows)

**Easiest way:** Double-click `run_packageguard.bat` inside the `PackageGuard` folder.

**Or from a terminal inside the `PackageGuard` folder:**
```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

Your browser will open PackageGuard at `http://localhost:8501`.

If you ever need to reinstall dependencies from scratch:
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Running Automated Tests

```powershell
.\.venv\Scripts\pytest.exe -v
```

## Features

- **Dashboard**: Overall risk score gauge, severity indicators (Low / Medium / High), charts, and recent scan history.
- **Safe File Upload**: Supports `.py` files, `.zip` projects, and optional `requirements.txt` with strict size, entry-count, compression-ratio, and anti-zip-slip path validation.
- **Static AST Scanner**: Detects file access/modification, `.env` file access, environment variable reads/writes, network requests, `subprocess`/`os.system` commands, `eval`/`exec` dynamic execution, and encoded/obfuscated execution or unsafe deserialization.
- **Permission Analysis**: Filterable table & detail cards with filename, line number, pattern, explanation, and severity.
- **Explainable Risk Score (0–100)**: Transparent per-finding points and combination risk bonuses.
- **Dependency Analysis**: Offline `requirements.txt` parser with heuristic typosquatting/suspicious-name detection (clearly distinguished from verified CVE vulnerability databases).
- **PDF Security Reports**: Downloadable ReportLab report with executive metrics, files scanned, findings, risk breakdown, dependencies, and recommendations.

## Built-In Samples

Try the built-in samples in the **Upload & Scan** page:
- `samples/safe_calculator.py` — Clean Python code (0 findings, Risk Score 0).
- `samples/suspicious_demo.py` — Intentionally suspicious demo (**static analysis only — never execute**).
- `samples/malformed_sample.py` — Broken syntax file verifying safe error handling.
- `samples/requirements_sample.txt` — Mix of normal, unpinned, typosquatted, and direct-VCS entries.

## Privacy & Safety

- All analysis runs 100% locally and offline.
- Uploaded source code is never executed, never uploaded to external APIs, and never saved in scan history.
- Malformed Python files are handled safely without echoing uploaded source code in error messages.
