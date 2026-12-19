"""Central configuration, security limits, and detection rules for PackageGuard."""

from __future__ import annotations

# Upload and extraction safety limits
MAX_PY_FILE_BYTES = 5 * 1024 * 1024          # 5 MB per individual Python file
MAX_REQ_FILE_BYTES = 1 * 1024 * 1024         # 1 MB per requirements.txt
MAX_ZIP_BYTES = 25 * 1024 * 1024             # 25 MB uploaded ZIP size
MAX_ZIP_ENTRIES = 250                        # Max total entries inside a ZIP
MAX_EXTRACTED_TOTAL_BYTES = 50 * 1024 * 1024 # 50 MB total uncompressed content scanned
MAX_COMPRESSION_RATIO = 100                  # Guard against zip bombs
ALLOWED_PY_EXTENSIONS = {".py"}
ALLOWED_ARCHIVE_EXTENSIONS = {".zip"}
MAX_SNIPPET_LENGTH = 120                     # Safe snippet truncation length
MAX_HISTORY_ENTRIES = 15                     # Recent scan summaries retained locally

# Risk scoring configuration (explainable 0-100 model)
SEVERITY_WEIGHTS: dict[str, int] = {
    "Low": 4,
    "Medium": 12,
    "High": 25,
}

# Max times the same (filename, rule_id) counts toward the risk score so
# repetitive benign operations do not artificially drown out other signals.
MAX_COUNTED_REPEATS_PER_RULE_FILE = 3

# Risk level thresholds
RISK_LOW_MAX = 29
RISK_MEDIUM_MAX = 64

# Combination bonus points (transparently reported in risk breakdown)
COMBO_SECRET_AND_NETWORK_BONUS = 10
COMBO_ENCODED_EXEC_BONUS = 10
COMBO_SHELL_TRUE_BONUS = 5

# Severity display order & colors
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
SEVERITY_COLORS = {
    "High": "#f87171",
    "Medium": "#fbbf24",
    "Low": "#22d3ee",
}

# Category names
CAT_FILE_ACCESS = "File Access & Modification"
CAT_ENV_FILE = ".env File Access"
CAT_ENV_VAR = "Environment Variables"
CAT_NETWORK = "Network Requests"
CAT_COMMAND = "System Command Execution"
CAT_DYNAMIC_EXEC = "Dynamic Code Execution"
CAT_ENCODED_EXEC = "Encoded Code & Deserialization"

ALL_CATEGORIES = [
    CAT_ENV_FILE,
    CAT_COMMAND,
    CAT_DYNAMIC_EXEC,
    CAT_ENCODED_EXEC,
    CAT_NETWORK,
    CAT_ENV_VAR,
    CAT_FILE_ACCESS,
]

# Sensitive environment variable keywords
SENSITIVE_ENV_KEYWORDS = (
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PWD",
    "CREDENTIAL",
    "AUTH",
    "PRIVATE",
    "AWS_",
    "AZURE_",
    "GCP_",
    "OPENAI_",
    "STRIPE_",
    "DATABASE_URL",
    "DB_PASS",
    "GITHUB_",
    "SLACK_",
    "JWT",
    "COOKIE",
    "SESSION",
)

# Known network libraries
NETWORK_MODULES = {
    "requests",
    "urllib",
    "urllib3",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "telnetlib",
    "paramiko",
    "websocket",
    "websockets",
    "http",
    "ssl",
}

# High-risk raw/legacy network modules
RAW_NETWORK_MODULES = {"socket", "ftplib", "telnetlib", "paramiko"}

# Popular PyPI packages for offline heuristic typosquatting checks.
# NOTE: Heuristic similarity checks are NOT verified CVE/vulnerability databases.
POPULAR_PACKAGES = (
    "requests",
    "numpy",
    "pandas",
    "flask",
    "django",
    "fastapi",
    "urllib3",
    "boto3",
    "scipy",
    "matplotlib",
    "pillow",
    "cryptography",
    "pyyaml",
    "pydantic",
    "sqlalchemy",
    "pytest",
    "colorama",
    "click",
    "httpx",
    "aiohttp",
    "beautifulsoup4",
    "scikit-learn",
    "tensorflow",
    "torch",
    "setuptools",
    "certifi",
    "idna",
    "charset-normalizer",
    "python-dotenv",
    "paramiko",
    "selenium",
    "plotly",
    "streamlit",
    "reportlab",
    "jinja2",
    "werkzeug",
    "redis",
    "celery",
    "psycopg2-binary",
    "pyjwt",
    "rich",
    "tqdm",
    "psutil",
    "packaging",
    "virtualenv",
    "six",
)

# Known suspicious/confused dependency names (educational examples & common traps)
KNOWN_SUSPICIOUS_NAMES: dict[str, str] = {
    "reqeusts": "Likely misspelling of 'requests'.",
    "requsts": "Likely misspelling of 'requests'.",
    "request": "Often confused with the popular 'requests' HTTP library.",
    "urlib3": "Likely misspelling of 'urllib3'.",
    "colourama": "Lookalike spelling of 'colorama' (British vs US spelling).",
    "beautifulsoup": "Legacy/ambiguous name; standard modern package is 'beautifulsoup4'.",
    "bs4-tools": "Lookalike package name resembling 'bs4' / 'beautifulsoup4'.",
    "dotenv": "Ambiguous wrapper name; the widely used package is 'python-dotenv'.",
    "pycrypto": "Unmaintained cryptographic library; review or prefer 'pycryptodome' / 'cryptography'.",
    "python-requests": "Often confused with the official 'requests' package.",
    "numppy": "Likely misspelling of 'numpy'.",
    "djagno": "Likely misspelling of 'django'.",
    "pandsa": "Likely misspelling of 'pandas'.",
    "python3-dateutil": "Lookalike name; the standard package is 'python-dateutil'.",
    "jeIlyfish": "Homoglyph lookalike name resembling 'jellyfish'.",
    "crossenv": "Historically associated with malicious PyPI typosquatting alerts.",
    "nmap-python": "Often confused with 'python-nmap'; verify exact package origin.",
}

SUSPICIOUS_DEP_KEYWORDS = (
    "stealer",
    "keylog",
    "exfil",
    "grabber",
    "backdoor",
    "rat-",
    "-rat",
    "trojan",
    "malware",
    "token-grab",
    "discord-steal",
)

# Tailored recommendations keyed by finding category
CATEGORY_RECOMMENDATIONS: dict[str, str] = {
    CAT_ENV_FILE: (
        "Avoid hardcoding or directly reading .env files inside reusable packages. "
        "Keep .env files out of version control and document required configuration variables clearly."
    ),
    CAT_ENV_VAR: (
        "Verify that only explicitly required environment variables are read. "
        "Never dump, log, or transmit the full os.environ dictionary."
    ),
    CAT_NETWORK: (
        "Review all outbound network destinations, enforce HTTPS with certificate verification, "
        "and confirm no local files or secrets are included in request payloads."
    ),
    CAT_COMMAND: (
        "Prefer pure-Python standard library functions over shell commands. "
        "When subprocess is genuinely needed, pass arguments as a list and avoid shell=True."
    ),
    CAT_DYNAMIC_EXEC: (
        "Replace eval/exec/compile with safe alternatives such as ast.literal_eval, "
        "explicit dispatch dictionaries, or structured parsers (json, tomllib)."
    ),
    CAT_ENCODED_EXEC: (
        "Inspect why encoded, compressed, or serialized data is being decoded or loaded. "
        "Avoid pickle/marshal on untrusted input and never pass decoded strings into eval/exec."
    ),
    CAT_FILE_ACCESS: (
        "Confirm all file reads, writes, and deletions stay within expected application directories "
        "and validate user-supplied paths to prevent unintended file modification or traversal."
    ),
}
