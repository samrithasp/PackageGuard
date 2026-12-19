"""Python AST static security scanner for PackageGuard.

Strictly static: uses ast.parse() only and NEVER executes, imports, or evaluates
any uploaded code. Handles malformed Python files safely without exposing raw
source code inside error messages.
"""

from __future__ import annotations

import ast
import re

from .config import (
    CAT_COMMAND,
    CAT_DYNAMIC_EXEC,
    CAT_ENCODED_EXEC,
    CAT_ENV_FILE,
    CAT_ENV_VAR,
    CAT_FILE_ACCESS,
    CAT_NETWORK,
    CATEGORY_RECOMMENDATIONS,
    MAX_SNIPPET_LENGTH,
    NETWORK_MODULES,
    RAW_NETWORK_MODULES,
    SENSITIVE_ENV_KEYWORDS,
    SEVERITY_ORDER,
)
from .models import FileScanResult, Finding, UploadedTextFile


_ENV_FILE_RE = re.compile(r"(^|[\\/])\.env(\.[A-Za-z0-9_-]+)?$", re.IGNORECASE)

# Specific sensitive credential file paths beyond .env (matched as path suffixes/exact names)
_SENSITIVE_CRED_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(^|[\\/])\.ssh[\\/]id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$", re.IGNORECASE), "SSH key file"),
    (re.compile(r"(^|[\\/])\.ssh[\\/](config|authorized_keys|known_hosts)$", re.IGNORECASE), "SSH configuration file"),
    (re.compile(r"(^|[\\/])id_(rsa|ed25519|ecdsa|dsa)$", re.IGNORECASE), "SSH private key"),
    (re.compile(r"(^|[\\/])\.aws[\\/](credentials|config)$", re.IGNORECASE), "AWS credentials file"),
    (re.compile(r"(^|[\\/])\.azure[\\/]accessTokens\.json$", re.IGNORECASE), "Azure token cache"),
    (re.compile(r"(^|[\\/])application_default_credentials\.json$", re.IGNORECASE), "GCP credentials file"),
    (re.compile(r"(^|[\\/])\.npmrc$", re.IGNORECASE), "npm credentials file (.npmrc)"),
    (re.compile(r"(^|[\\/])\.pypirc$", re.IGNORECASE), "PyPI credentials file (.pypirc)"),
    (re.compile(r"(^|[\\/])\.netrc$", re.IGNORECASE), "netrc credentials file (.netrc)"),
    (re.compile(r"(^|[\\/])\.git-credentials$", re.IGNORECASE), "Git credentials file"),
    (re.compile(r"(^|[\\/])\.docker[\\/]config\.json$", re.IGNORECASE), "Docker credentials config"),
    (re.compile(r"(^|[\\/])\.kube[\\/]config$", re.IGNORECASE), "Kubernetes config/credentials"),
)

_OS_SHELL_FUNCS = {"system", "popen"}
_OS_EXEC_PREFIXES = ("exec",)
_OS_SPAWN_PREFIXES = ("spawn",)
_OS_OPEN_WRITE_FLAGS = {"O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC"}
_SUBPROCESS_FUNCS = {
    "run",
    "Popen",
    "call",
    "check_output",
    "check_call",
    "getoutput",
    "getstatusoutput",
}
_OS_FILE_MODIFY_FUNCS = {
    "remove",
    "unlink",
    "rmdir",
    "removedirs",
    "rename",
    "renames",
    "replace",
    "chmod",
    "chown",
    "symlink",
    "link",
}
_SHUTIL_FILE_FUNCS = {
    "rmtree",
    "move",
    "copy",
    "copy2",
    "copyfile",
    "copytree",
}
_PATHLIB_CONSTRUCTORS = {
    "pathlib.Path",
    "pathlib.PosixPath",
    "pathlib.WindowsPath",
    "Path",
    "PosixPath",
    "WindowsPath",
}
_PATHLIB_TRANSFORM_METHODS = {
    "expanduser",
    "resolve",
    "absolute",
    "joinpath",
    "with_name",
    "with_suffix",
    "with_stem",
}
_PATHLIB_TRANSFORM_ATTRS = {"parent"}
_PATHLIB_WRITE_METHODS = {
    "write_text",
    "write_bytes",
    "unlink",
    "rmdir",
    "rename",
    "replace",
    "chmod",
    "touch",
    "mkdir",
    "symlink_to",
}
_PATHLIB_READ_METHODS = {"read_text", "read_bytes", "open"}
_DECODER_CALLS = {
    "base64.b64decode",
    "base64.standard_b64decode",
    "base64.urlsafe_b64decode",
    "base64.b32decode",
    "base64.b16decode",
    "base64.a85decode",
    "base64.b85decode",
    "codecs.decode",
    "zlib.decompress",
    "bz2.decompress",
    "lzma.decompress",
    "gzip.decompress",
}
_UNSAFE_DESERIALIZE_CALLS = {
    "pickle.loads",
    "pickle.load",
    "_pickle.loads",
    "_pickle.load",
    "marshal.loads",
    "marshal.load",
    "shelve.open",
}
_YAML_UNSAFE_FUNCS = {"yaml.unsafe_load", "yaml.unsafe_load_all"}
_YAML_LOAD_FUNCS = {"yaml.load", "yaml.load_all"}
_YAML_SAFE_LOADERS = {
    "yaml.SafeLoader",
    "yaml.CSafeLoader",
    "yaml.BaseLoader",
    "yaml.CBaseLoader",
    "SafeLoader",
    "CSafeLoader",
    "BaseLoader",
    "CBaseLoader",
}
_NETWORK_CALL_PREFIXES = (
    "requests.",
    "httpx.",
    "aiohttp.",
    "urllib.request.",
    "urllib3.",
    "socket.",
    "ftplib.",
    "smtplib.",
    "telnetlib.",
    "paramiko.",
    "websocket.",
    "websockets.",
    "http.client.",
)
_NETWORK_HTTP_METHODS = {
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "head",
    "options",
    "request",
    "urlopen",
    "urlretrieve",
    "connect",
    "create_connection",
    "sendall",
    "send",
    "sendmail",
    "Session",
    "Client",
    "AsyncClient",
    "ClientSession",
    "PoolManager",
    "FTP",
    "SMTP",
    "SMTP_SSL",
    "SSHClient",
    "Telnet",
    "WebSocket",
    "HTTPConnection",
    "HTTPSConnection",
}
_DYNAMIC_EXEC_FUNCS = {"eval", "exec", "compile", "__import__"}
_BUILTIN_CONTAINER_NAMES = {"builtins", "__builtins__"}


def _truncate_pattern(text: str) -> str:
    """Safely collapse whitespace and cap snippet length."""
    collapsed = " ".join(text.replace("\r", " ").replace("\n", " ").split())
    if len(collapsed) > MAX_SNIPPET_LENGTH:
        return collapsed[: MAX_SNIPPET_LENGTH - 3] + "..."
    return collapsed


def _looks_like_env_path(value: str) -> bool:
    """Return True if a string literal looks strictly like a .env file path."""
    stripped = value.strip()
    if not stripped or " " in stripped:
        return False
    if _ENV_FILE_RE.search(stripped):
        return True
    base = stripped.replace("\\", "/").split("/")[-1].lower()
    return base == ".env" or base.startswith(".env.")


def _match_sensitive_cred_path(value: str) -> tuple[str, str] | None:
    """Return (kind, label) if value looks like a sensitive credential file path.

    Returns ("env", ".env file") for .env files, or ("cred", description) for
    known credential files such as .ssh/id_rsa, .aws/credentials, or .npmrc.
    Ignores multi-word prose sentences to avoid false positives.
    """
    stripped = value.strip()
    if not stripped or " " in stripped:
        return None
    if _looks_like_env_path(stripped):
        return "env", ".env file"
    for pattern, label in _SENSITIVE_CRED_PATTERNS:
        if pattern.search(stripped):
            return "cred", label
    return None


def _is_sensitive_env_name(name: str) -> bool:
    upper = name.upper()
    return any(kw in upper for kw in SENSITIVE_ENV_KEYWORDS)


def _get_dotted_name(node: ast.AST) -> str:
    """Resolve simple Attribute/Name chains like 'subprocess.run'."""
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_bool(node: ast.AST | None) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _is_write_mode(mode: str | None) -> bool:
    if not mode:
        return False
    return any(ch in mode for ch in ("w", "a", "x", "+"))


def _annotation_is_path(ann: ast.AST | None) -> bool:
    """Return True if a type annotation references pathlib.Path (including Optional/Union)."""
    if ann is None:
        return False
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        return bool(re.search(r"\b(?:pathlib\.)?(?:Posix|Windows)?Path\b", ann.value))
    if isinstance(ann, ast.Name):
        return ann.id in {"Path", "PosixPath", "WindowsPath"}
    if isinstance(ann, ast.Attribute):
        return ann.attr in {"Path", "PosixPath", "WindowsPath"}
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        return _annotation_is_path(ann.left) or _annotation_is_path(ann.right)
    if isinstance(ann, ast.Subscript):
        return _annotation_is_path(ann.slice) or _annotation_is_path(ann.value)
    if isinstance(ann, ast.Tuple):
        return any(_annotation_is_path(elt) for elt in ann.elts)
    return False


class _PackageGuardVisitor(ast.NodeVisitor):
    """AST visitor collecting potentially suspicious operations with line numbers."""

    def __init__(self, filename: str, lines: list[str]) -> None:
        self.filename = filename
        self.lines = lines
        self.findings: list[Finding] = []
        self._dedup_keys: set[tuple[int, str, str]] = set()
        self._suppressed_nodes: set[int] = set()
        self._suppressed_lines_rules: set[tuple[int, str]] = set()
        # Import alias maps (module-level and function-level)
        self.module_aliases: dict[str, str] = {}
        self.symbol_aliases: dict[str, str] = {}
        # Scoped lightweight static trackers (never execute anything)
        self.pathlib_vars: set[str] = set()
        self.str_vars: dict[str, tuple[str, int]] = {}          # var -> (value, line)
        self.bool_vars: dict[str, bool] = {}                     # var -> True/False
        self.decoded_vars: dict[str, tuple[str, int]] = {}       # var -> (decoder_name, line)
        self.path_sensitive_vars: dict[str, tuple[str, str, int]] = {}  # var -> (path_str, kind, line)
        self.builtin_exec_vars: dict[str, tuple[str, int]] = {}  # var -> (attr_name, line)

    def _snapshot_scope(self) -> tuple:
        return (
            set(self.pathlib_vars),
            dict(self.str_vars),
            dict(self.bool_vars),
            dict(self.decoded_vars),
            dict(self.path_sensitive_vars),
            dict(self.builtin_exec_vars),
        )

    def _restore_scope(self, snap: tuple) -> None:
        (
            self.pathlib_vars,
            self.str_vars,
            self.bool_vars,
            self.decoded_vars,
            self.path_sensitive_vars,
            self.builtin_exec_vars,
        ) = snap

    def _safe_line_snippet(self, node: ast.AST) -> str:
        lineno = getattr(node, "lineno", 1)
        if 1 <= lineno <= len(self.lines):
            return _truncate_pattern(self.lines[lineno - 1])
        try:
            return _truncate_pattern(ast.unparse(node))
        except Exception:
            return "<pattern unavailable>"

    def _add_finding(
        self,
        node: ast.AST,
        category: str,
        rule_id: str,
        operation: str,
        severity: str,
        explanation: str,
        pattern: str | None = None,
        linked_to: str = "",
    ) -> Finding | None:
        line = int(getattr(node, "lineno", 1) or 1)
        col = int(getattr(node, "col_offset", 0) or 0)
        if (line, rule_id) in self._suppressed_lines_rules:
            return None
        key = (line, rule_id, operation)
        if key in self._dedup_keys:
            return None
        self._dedup_keys.add(key)

        snippet = _truncate_pattern(pattern) if pattern is not None else self._safe_line_snippet(node)
        finding = Finding(
            filename=self.filename,
            line=line,
            col=col,
            category=category,
            rule_id=rule_id,
            operation=operation,
            pattern=snippet,
            severity=severity,
            explanation=explanation,
            recommendation=CATEGORY_RECOMMENDATIONS.get(category, ""),
            linked_to=linked_to,
        )
        self.findings.append(finding)
        return finding

    def _link_earlier_finding(self, line: int, rule_ids: set[str], link_label: str) -> None:
        """Annotate an earlier related finding so it connects cleanly without double-scoring."""
        for f in self.findings:
            if f.line == line and f.rule_id in rule_ids and not f.linked_to:
                f.linked_to = link_label
                f.explanation = f"{f.explanation} ({link_label}.)"

    def _suppress_subtree(self, node: ast.AST) -> None:
        for sub in ast.walk(node):
            self._suppressed_nodes.add(id(sub))

    def _resolve_call_name(self, func_node: ast.AST) -> str:
        """Resolve a call target using tracked import aliases (including submodules)."""
        raw = _get_dotted_name(func_node)
        if not raw:
            return ""
        if raw in self.symbol_aliases:
            return self.symbol_aliases[raw]
        parts = raw.split(".")
        if parts[0] in self.symbol_aliases:
            parts[0] = self.symbol_aliases[parts[0]]
            return ".".join(parts)
        if parts[0] in self.module_aliases:
            parts[0] = self.module_aliases[parts[0]]
            return ".".join(parts)
        return raw

    def _resolve_bool_expr(self, node: ast.AST | None) -> tuple[bool | None, str]:
        """Resolve a boolean literal, negated boolean, or tracked boolean variable."""
        if node is None:
            return None, ""
        direct = _const_bool(node)
        if direct is not None:
            return direct, str(direct)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            inner, inner_src = self._resolve_bool_expr(node.operand)
            if inner is not None:
                return (not inner), f"not {inner_src}"
        if isinstance(node, ast.Name) and node.id in self.bool_vars:
            val = self.bool_vars[node.id]
            return val, f"{node.id} (statically {val})"
        return None, ""

    def _resolve_str_expr(self, node: ast.AST | None) -> tuple[str | None, int | None]:
        """Resolve a constant string or tracked string variable."""
        if node is None:
            return None, None
        s = _const_str(node)
        if s is not None:
            return s, int(getattr(node, "lineno", 1) or 1)
        if isinstance(node, ast.Name) and node.id in self.str_vars:
            return self.str_vars[node.id]
        return None, None

    def _has_shell_true(self, call: ast.Call) -> tuple[bool, str]:
        """Return (is_shell_true, label_detail) supporting variables known to be True."""
        for kw in call.keywords:
            if kw.arg == "shell":
                val, desc = self._resolve_bool_expr(kw.value)
                if val is True:
                    return True, desc or "True"
        return False, ""

    def _os_open_is_write(self, call: ast.Call) -> bool:
        """Detect write/create/append flags passed to os.open(path, flags)."""
        flags_node = call.args[1] if len(call.args) >= 2 else None
        if flags_node is None:
            for kw in call.keywords:
                if kw.arg == "flags":
                    flags_node = kw.value
                    break
        if flags_node is None:
            return False
        for sub in ast.walk(flags_node):
            if isinstance(sub, ast.Attribute) and sub.attr in _OS_OPEN_WRITE_FLAGS:
                return True
            if isinstance(sub, ast.Name) and sub.id in _OS_OPEN_WRITE_FLAGS:
                return True
        return False

    def _contains_decoder_call(self, node: ast.AST) -> str | None:
        """Return decoder function name if expression directly decodes/decompresses data."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                resolved = self._resolve_call_name(sub.func)
                if resolved in _DECODER_CALLS:
                    return resolved
                if resolved == "bytes.fromhex" or resolved.endswith(".fromhex"):
                    return resolved
        return None

    def _find_decoded_var_in_expr(self, node: ast.AST) -> tuple[str, str, int] | None:
        """Return (var_name, decoder_name, decode_line) if node references a decoded variable."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.decoded_vars:
                decoder, line = self.decoded_vars[sub.id]
                return sub.id, decoder, line
        return None

    def _is_path_constructor_call(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            resolved = self._resolve_call_name(node.func)
            return resolved in _PATHLIB_CONSTRUCTORS
        return False

    def _is_path_expr(self, node: ast.AST | None) -> bool:
        """Return True if an expression statically evaluates to a pathlib.Path instance."""
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return node.id in self.pathlib_vars
        if isinstance(node, ast.Call):
            resolved = self._resolve_call_name(node.func)
            if resolved in _PATHLIB_CONSTRUCTORS or resolved in {"pathlib.Path.home", "Path.home", "pathlib.Path.cwd", "Path.cwd"}:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in _PATHLIB_TRANSFORM_METHODS:
                return self._is_path_expr(node.func.value)
        if isinstance(node, ast.Attribute) and node.attr in _PATHLIB_TRANSFORM_ATTRS:
            return self._is_path_expr(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._is_path_expr(node.left)
        return False

    def _extract_sensitive_path(self, node: ast.AST | None) -> tuple[str, str, str, int | None] | None:
        """Extract sensitive credential path info from literals, vars, Path joins, or os.path.join.

        Returns (path_text, kind['env'|'cred'], label, via_line_if_variable) or None.
        """
        if node is None:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            matched = _match_sensitive_cred_path(node.value)
            if matched:
                return node.value, matched[0], matched[1], None
            return None
        if isinstance(node, ast.Name):
            if node.id in self.path_sensitive_vars:
                p_str, kind, line = self.path_sensitive_vars[node.id]
                matched = _match_sensitive_cred_path(p_str)
                label = matched[1] if matched else "sensitive credential file"
                return p_str, kind, label, line
            if node.id in self.str_vars:
                val, line = self.str_vars[node.id]
                matched = _match_sensitive_cred_path(val)
                if matched:
                    return val, matched[0], matched[1], line
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            # Reconstruct joined path segments like Path.home() / ".ssh" / "id_rsa"
            segments: list[str] = []
            cur: ast.AST | None = node
            while isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Div):
                rhs, _ = self._resolve_str_expr(cur.right)
                if rhs is not None:
                    segments.append(rhs)
                cur = cur.left
            if cur is not None:
                lhs_s, _ = self._resolve_str_expr(cur)
                if lhs_s is not None:
                    segments.append(lhs_s)
                elif isinstance(cur, ast.Call):
                    for arg in cur.args:
                        arg_s, _ = self._resolve_str_expr(arg)
                        if arg_s is not None:
                            segments.append(arg_s)
            if segments:
                joined = "/".join(reversed(segments))
                matched = _match_sensitive_cred_path(joined)
                if matched:
                    return joined, matched[0], matched[1], None
            # Also check right subtree alone (e.g. base_dir / ".env")
            return self._extract_sensitive_path(node.right)
        if isinstance(node, ast.Call):
            resolved = self._resolve_call_name(node.func)
            # os.path.join("a", ".ssh", "id_rsa")
            if resolved in {"os.path.join", "posixpath.join", "ntpath.join"} or (
                isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath"
            ):
                parts: list[str] = []
                for arg in node.args:
                    s, _ = self._resolve_str_expr(arg)
                    if s is not None:
                        parts.append(s)
                if parts:
                    joined = "/".join(parts)
                    matched = _match_sensitive_cred_path(joined)
                    if matched:
                        return joined, matched[0], matched[1], None
                # Fallback: check individual args (e.g., os.path.join(base_dir, ".env"))
                for arg in reversed(node.args):
                    found = self._extract_sensitive_path(arg)
                    if found:
                        return found
                return None
            # Path(x).expanduser() / .resolve()
            if isinstance(node.func, ast.Attribute) and node.func.attr in _PATHLIB_TRANSFORM_METHODS:
                found = self._extract_sensitive_path(node.func.value)
                if found:
                    return found
                for arg in node.args:
                    found = self._extract_sensitive_path(arg)
                    if found:
                        return found
                return None
            for arg in node.args:
                found = self._extract_sensitive_path(arg)
                if found:
                    return found
        return None

    def _is_builtins_target(self, node: ast.AST) -> bool:
        """Return True if node refers to Python's builtins namespace."""
        if isinstance(node, ast.Name):
            if node.id in _BUILTIN_CONTAINER_NAMES:
                return True
            return self.module_aliases.get(node.id) == "builtins"
        if isinstance(node, ast.Subscript):
            key = _const_str(node.slice)
            if key == "__builtins__":
                if isinstance(node.value, ast.Call):
                    return self._resolve_call_name(node.value.func) == "globals"
                return isinstance(node.value, ast.Name) and node.value.id == "__builtins__"
        return False

    def _detect_getattr_builtin_exec(self, call: ast.Call) -> str | None:
        """If call is getattr(builtins, 'eval'/'exec'/'compile'/'__import__'), return attr name."""
        resolved = self._resolve_call_name(call.func)
        if resolved not in {"getattr", "builtins.getattr"} or len(call.args) < 2:
            return None
        if not self._is_builtins_target(call.args[0]):
            return None
        attr_name, _ = self._resolve_str_expr(call.args[1])
        if attr_name in _DYNAMIC_EXEC_FUNCS:
            return attr_name
        return None

    def _yaml_loader_is_safe(self, call: ast.Call) -> bool:
        """Return True only when yaml.load/load_all explicitly uses a safe loader."""
        loader_node: ast.AST | None = call.args[1] if len(call.args) >= 2 else None
        for kw in call.keywords:
            if kw.arg == "Loader":
                loader_node = kw.value
                break
        if loader_node is None:
            return False
        resolved_loader = self._resolve_call_name(loader_node)
        return resolved_loader in _YAML_SAFE_LOADERS

    # --- Functions & Scopes (for Path annotations & local variable tracking) ---

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        snap = self._snapshot_scope()
        all_args = (
            list(node.args.posonlyargs)
            + list(node.args.args)
            + list(node.args.kwonlyargs)
        )
        for arg in all_args:
            if _annotation_is_path(arg.annotation):
                self.pathlib_vars.add(arg.arg)
        self.generic_visit(node)
        self._restore_scope(snap)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    # --- Imports ---

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            mod = alias.name
            top = mod.split(".")[0]
            if alias.asname:
                self.module_aliases[alias.asname] = mod
            else:
                self.module_aliases[top] = top

            if top in NETWORK_MODULES:
                sev = "Medium" if top in RAW_NETWORK_MODULES else "Low"
                self._add_finding(
                    node,
                    CAT_NETWORK,
                    f"net_import_{top}",
                    f"Network module import ({mod})",
                    sev,
                    (
                        f"Imports '{mod}', which enables outbound network or socket communication. "
                        "Importing a network library is normal for API clients or web tools, "
                        "but unexpected in offline utilities because it allows sending local data remotely."
                    ),
                )
            elif top == "dotenv":
                self._add_finding(
                    node,
                    CAT_ENV_FILE,
                    "env_dotenv_import",
                    "dotenv module import",
                    "Low",
                    (
                        "Imports 'dotenv', which is commonly used to load secrets from local .env files. "
                        "This is benign in local applications, but worth reviewing inside third-party packages."
                    ),
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        top = mod.split(".")[0] if mod else ""

        for alias in node.names:
            if alias.name == "*":
                continue
            local = alias.asname or alias.name
            full = f"{mod}.{alias.name}" if mod else alias.name
            self.symbol_aliases[local] = full

            if full in _OS_SHELL_FUNCS or full in {f"os.{f}" for f in _OS_SHELL_FUNCS}:
                self._add_finding(
                    node,
                    CAT_COMMAND,
                    "cmd_import_os_shell",
                    f"Shell execution import ({full})",
                    "Low",
                    (
                        f"Imports '{full}', which can execute operating system commands. "
                        "Review where it is called to verify no untrusted input reaches the shell."
                    ),
                )
            elif full == "dotenv.load_dotenv" or top == "dotenv":
                self._add_finding(
                    node,
                    CAT_ENV_FILE,
                    "env_dotenv_import",
                    f"dotenv import ({full})",
                    "Low",
                    (
                        f"Imports '{full}' to load configuration from .env files. "
                        "Legitimate for apps, but unexpected for utility libraries."
                    ),
                )

        if top in NETWORK_MODULES:
            sev = "Medium" if top in RAW_NETWORK_MODULES else "Low"
            self._add_finding(
                node,
                CAT_NETWORK,
                f"net_import_{top}",
                f"Network module import ({mod})",
                sev,
                (
                    f"Imports from '{mod}', giving this file network communication capabilities. "
                    "Normal for web clients, but worth verifying in packages that should work offline."
                ),
            )
        self.generic_visit(node)

    # --- Variable Tracking (static, scoped) ---

    def _track_assignment(self, target_name: str, value: ast.AST, lineno: int, annotation: ast.AST | None = None) -> None:
        # Path tracking via annotation or expression
        if _annotation_is_path(annotation) or self._is_path_expr(value):
            self.pathlib_vars.add(target_name)
            sens = self._extract_sensitive_path(value)
            if sens:
                self.path_sensitive_vars[target_name] = (sens[0], sens[1], lineno)
            else:
                self.path_sensitive_vars.pop(target_name, None)
        else:
            self.pathlib_vars.discard(target_name)
            self.path_sensitive_vars.pop(target_name, None)

        # Static string tracking for .env / credential file indirection
        s_val = _const_str(value)
        if s_val is not None:
            self.str_vars[target_name] = (s_val, lineno)
        elif isinstance(value, ast.Call):
            sens = self._extract_sensitive_path(value)
            if sens and self._resolve_call_name(value.func) in {"os.path.join", "os.path.expanduser", "posixpath.join", "ntpath.join"}:
                self.str_vars[target_name] = (sens[0], lineno)
            else:
                self.str_vars.pop(target_name, None)
        else:
            self.str_vars.pop(target_name, None)

        # Static boolean tracking for shell=var
        b_val, _ = self._resolve_bool_expr(value)
        if b_val is not None:
            self.bool_vars[target_name] = b_val
        else:
            self.bool_vars.pop(target_name, None)

        # Two-step decoded variable tracking
        decoder = self._contains_decoder_call(value)
        if decoder:
            self.decoded_vars[target_name] = (decoder, lineno)
        elif isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "decode":
            prev = self._find_decoded_var_in_expr(value.func.value)
            if prev:
                self.decoded_vars[target_name] = (prev[1], prev[2])
            else:
                self.decoded_vars.pop(target_name, None)
        elif isinstance(value, ast.Name) and value.id in self.decoded_vars:
            self.decoded_vars[target_name] = self.decoded_vars[value.id]
        else:
            self.decoded_vars.pop(target_name, None)

        # Builtin dynamic exec alias tracking (e.g. fn = getattr(builtins, "eval"))
        if isinstance(value, ast.Call):
            dyn_attr = self._detect_getattr_builtin_exec(value)
            if dyn_attr:
                self.builtin_exec_vars[target_name] = (dyn_attr, lineno)
            else:
                self.builtin_exec_vars.pop(target_name, None)
        else:
            self.builtin_exec_vars.pop(target_name, None)

    def visit_Assign(self, node: ast.Assign) -> None:
        lineno = int(getattr(node, "lineno", 1) or 1)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._track_assignment(target.id, node.value, lineno)
            elif isinstance(target, ast.Subscript):
                base = self._resolve_call_name(target.value)
                if base == "os.environ":
                    key_name = _const_str(target.slice)
                    label = f"os.environ[{key_name!r}] write" if key_name else "os.environ write"
                    self._add_finding(
                        node,
                        CAT_ENV_VAR,
                        "env_var_write",
                        label,
                        "Medium",
                        (
                            "Modifies a process environment variable. Changing environment variables "
                            "can alter runtime behavior, proxy settings, or credentials for subprocesses."
                        ),
                    )
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        lineno = int(getattr(node, "lineno", 1) or 1)
        if isinstance(node.target, ast.Name):
            if node.value is not None:
                self._track_assignment(node.target.id, node.value, lineno, annotation=node.annotation)
            elif _annotation_is_path(node.annotation):
                self.pathlib_vars.add(node.target.id)
        self.generic_visit(node)

    # --- Attribute Access (e.g. os.environ) ---

    def visit_Attribute(self, node: ast.Attribute) -> None:
        resolved = self._resolve_call_name(node)
        if resolved == "os.environ":
            self._add_finding(
                node,
                CAT_ENV_VAR,
                "env_var_environ",
                "os.environ access",
                "Medium",
                (
                    "Accesses the process environment dictionary (os.environ), which may contain "
                    "API keys, tokens, passwords, or cloud credentials. Benign for configuration, "
                    "but risky if copied, logged, or sent over the network."
                ),
            )
        self.generic_visit(node)

    # --- Subscript Access (e.g. os.environ["API_KEY"] vs os.environ["PATH"]) ---

    def visit_Subscript(self, node: ast.Subscript) -> None:
        resolved = self._resolve_call_name(node.value)
        if resolved == "os.environ":
            key_name = _const_str(node.slice)
            lineno = int(getattr(node, "lineno", 1) or 1)
            if key_name and _is_sensitive_env_name(key_name):
                self._add_finding(
                    node,
                    CAT_ENV_VAR,
                    "env_var_sensitive",
                    f"Sensitive environment variable ({key_name})",
                    "High",
                    (
                        f"Directly reads '{key_name}' from os.environ, which matches a sensitive "
                        "credential pattern. Verify why this code needs the secret and ensure it is never leaked."
                    ),
                )
                self._dedup_keys.add((lineno, "env_var_environ", "os.environ access"))
            elif key_name:
                self._add_finding(
                    node,
                    CAT_ENV_VAR,
                    "env_var_read",
                    f"Environment variable read (os.environ['{key_name}'])",
                    "Low",
                    (
                        f"Reads the '{key_name}' environment variable from os.environ. "
                        "This is common for configuration, though worth verifying when combined with network calls."
                    ),
                )
                self._dedup_keys.add((lineno, "env_var_environ", "os.environ access"))
        self.generic_visit(node)

    # --- Helper for emitting sensitive credential/env findings ---

    def _emit_sensitive_file_finding(
        self,
        node: ast.AST,
        sens: tuple[str, str, str, int | None],
        access_verb: str,
        rule_id: str,
    ) -> None:
        path_text, kind, label, via_line = sens
        via_note = f" (resolved via variable defined on line {via_line})" if via_line else ""
        linked_label = ""
        if via_line and via_line != int(getattr(node, "lineno", 1) or 1):
            linked_label = f"Connected to sensitive file access on line {node.lineno}"
            self._link_earlier_finding(via_line, {"env_file_literal", "env_file_path", "sensitive_cred_literal"}, linked_label)

        if kind == "env":
            op = f".env file {access_verb} ('{path_text}')"
            expl = (
                f"Directly accesses '{path_text}'{via_note}. .env files frequently store API keys, "
                "database passwords, and secret tokens; unexpected access warrants careful review."
            )
            emit_rule = rule_id
        else:
            op = f"{label} {access_verb} ('{path_text}')"
            expl = (
                f"Directly accesses '{path_text}' ({label}){via_note}. Credential and key files "
                "often contain sensitive secrets or private keys; verify why this code reads or modifies it."
            )
            emit_rule = "sensitive_cred_file"

        self._add_finding(
            node,
            CAT_ENV_FILE,
            emit_rule,
            op,
            "High",
            expl,
        )

    # --- Function / Method Calls ---

    def visit_Call(self, node: ast.Call) -> None:
        if id(node) in self._suppressed_nodes:
            return

        resolved = self._resolve_call_name(node.func)
        method_name = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        lineno = int(getattr(node, "lineno", 1) or 1)

        # 0. Indirect dynamic builtin execution: getattr(builtins, "eval")(...) or fn(...)
        if isinstance(node.func, ast.Call):
            dyn_attr = self._detect_getattr_builtin_exec(node.func)
            if dyn_attr:
                self._suppress_subtree(node.func)
                self._add_finding(
                    node,
                    CAT_DYNAMIC_EXEC,
                    "dyn_getattr_exec",
                    f"Indirect dynamic execution (getattr(builtins, '{dyn_attr}'))",
                    "High",
                    (
                        f"Looks up '{dyn_attr}' dynamically on Python's builtins namespace and calls it. "
                        "Using getattr() to reach eval/exec/compile/__import__ is a common way to evade "
                        "basic security checks and executes arbitrary code at runtime."
                    ),
                )
                self.generic_visit(node)
                return

        if isinstance(node.func, ast.Name) and node.func.id in self.builtin_exec_vars:
            dyn_attr, def_line = self.builtin_exec_vars[node.func.id]
            self._link_earlier_finding(
                def_line,
                {"dyn_getattr_exec"},
                f"Called on line {lineno}",
            )
            self._add_finding(
                node,
                CAT_DYNAMIC_EXEC,
                "dyn_getattr_exec",
                f"Indirect dynamic execution ({node.func.id} -> builtins.{dyn_attr})",
                "High",
                (
                    f"Calls '{node.func.id}()', which was bound to 'builtins.{dyn_attr}' on line {def_line}. "
                    "Indirect calls to eval/exec/compile/__import__ obscure dynamic code execution."
                ),
            )
            self.generic_visit(node)
            return

        getattr_dyn = self._detect_getattr_builtin_exec(node)
        if getattr_dyn:
            self._add_finding(
                node,
                CAT_DYNAMIC_EXEC,
                "dyn_getattr_exec",
                f"Dynamic builtin lookup (getattr(builtins, '{getattr_dyn}'))",
                "High",
                (
                    f"Retrieves '{getattr_dyn}' dynamically from Python's builtins namespace. "
                    "This pattern is commonly used to hide dynamic code execution from static review."
                ),
            )
            self.generic_visit(node)
            return

        # 1. Dynamic code execution & encoded code execution (inline AND two-step)
        if resolved in _DYNAMIC_EXEC_FUNCS:
            decoder = self._contains_decoder_call(node.args[0]) if node.args else None
            decoded_var = self._find_decoded_var_in_expr(node.args[0]) if (node.args and not decoder) else None

            if decoder and resolved in {"eval", "exec", "compile"}:
                self._add_finding(
                    node,
                    CAT_ENCODED_EXEC,
                    "encoded_dynamic_exec",
                    f"Encoded dynamic execution ({resolved} + {decoder})",
                    "High",
                    (
                        f"Combines '{decoder}' with '{resolved}()'. Decoding or decompressing data "
                        "and immediately executing it hides the true behavior from casual inspection "
                        "and is a strong obfuscation pattern requiring careful manual review."
                    ),
                )
                # Suppress duplicate lower-severity decode finding on this exact same line
                self._suppressed_lines_rules.add((lineno, "encoded_decode"))
                for sub in ast.walk(node.args[0]):
                    if isinstance(sub, ast.Call) and (
                        self._resolve_call_name(sub.func) in _DECODER_CALLS
                        or self._resolve_call_name(sub.func).endswith(".fromhex")
                    ):
                        self._suppressed_nodes.add(id(sub))
            elif decoded_var and resolved in {"eval", "exec", "compile"}:
                var_name, dec_name, dec_line = decoded_var
                self._link_earlier_finding(
                    dec_line,
                    {"encoded_decode"},
                    f"Connected to encoded dynamic execution on line {lineno} (scored once at line {lineno})",
                )
                self._add_finding(
                    node,
                    CAT_ENCODED_EXEC,
                    "encoded_dynamic_exec",
                    f"Two-step encoded dynamic execution ({resolved} on '{var_name}' via {dec_name})",
                    "High",
                    (
                        f"Calls '{resolved}()' on variable '{var_name}', which was decoded via '{dec_name}' "
                        f"on line {dec_line}. Splitting decoding and execution across two statements "
                        "is a common obfuscation technique; both lines are linked without double-counting risk points."
                    ),
                )
            elif resolved in {"eval", "exec"}:
                self._add_finding(
                    node,
                    CAT_DYNAMIC_EXEC,
                    f"dyn_{resolved}",
                    f"Dynamic code execution ({resolved})",
                    "High",
                    (
                        f"Calls '{resolved}()', which executes strings as live Python code at runtime. "
                        "While occasionally used in debuggers or templates, it is dangerous if given "
                        "untrusted input and makes static security review harder."
                    ),
                )
            elif resolved == "compile":
                self._add_finding(
                    node,
                    CAT_DYNAMIC_EXEC,
                    "dyn_compile",
                    "Dynamic code compilation (compile)",
                    "Medium",
                    (
                        "Calls 'compile()' to turn strings into executable Python code objects. "
                        "Verify the source string is trusted and not used to obscure runtime behavior."
                    ),
                )
            elif resolved == "__import__":
                self._add_finding(
                    node,
                    CAT_DYNAMIC_EXEC,
                    "dyn_dunder_import",
                    "Dynamic module import (__import__)",
                    "Medium",
                    (
                        "Uses '__import__()' to import modules dynamically at runtime. "
                        "Plugin systems sometimes do this legitimately, but it can also conceal "
                        "which sensitive modules a script actually loads."
                    ),
                )

        elif resolved == "importlib.import_module":
            self._add_finding(
                node,
                CAT_DYNAMIC_EXEC,
                "dyn_importlib",
                "Dynamic module import (importlib.import_module)",
                "Low",
                (
                    "Imports a module dynamically via 'importlib.import_module'. "
                    "Common in plugin architectures, but worth reviewing to ensure module names are trusted."
                ),
            )

        # 2. Encoded / compressed decoding & unsafe deserialization (incl. PyYAML)
        elif resolved in _DECODER_CALLS:
            self._add_finding(
                node,
                CAT_ENCODED_EXEC,
                "encoded_decode",
                f"Data decoding/decompression ({resolved})",
                "Medium",
                (
                    f"Calls '{resolved}()'. Decoding Base64 or decompressing data is normal for "
                    "binary assets or APIs, but deserves inspection when paired with dynamic execution "
                    "or used to obscure strings, URLs, or payloads."
                ),
            )
        elif resolved in _UNSAFE_DESERIALIZE_CALLS:
            self._add_finding(
                node,
                CAT_ENCODED_EXEC,
                "unsafe_deserialize",
                f"Unsafe deserialization ({resolved})",
                "High",
                (
                    f"Calls '{resolved}()'. Loading untrusted pickle/marshal/shelve data can execute "
                    "arbitrary Python code automatically during deserialization. Prefer JSON for untrusted data."
                ),
            )
        elif resolved in _YAML_UNSAFE_FUNCS:
            self._add_finding(
                node,
                CAT_ENCODED_EXEC,
                "unsafe_yaml_load",
                f"Unsafe YAML loading ({resolved})",
                "High",
                (
                    f"Calls '{resolved}()', which can construct arbitrary Python objects and execute code "
                    "from crafted YAML input. Use 'yaml.safe_load()' instead."
                ),
            )
        elif resolved in _YAML_LOAD_FUNCS:
            if not self._yaml_loader_is_safe(node):
                self._add_finding(
                    node,
                    CAT_ENCODED_EXEC,
                    "unsafe_yaml_load",
                    f"Unsafe YAML loading ({resolved} without SafeLoader)",
                    "High",
                    (
                        f"Calls '{resolved}()' without an explicitly safe loader (SafeLoader/CSafeLoader/BaseLoader). "
                        "Unsafe or default PyYAML loaders can execute arbitrary code when parsing untrusted YAML. "
                        "Use 'yaml.safe_load()' or pass 'Loader=yaml.SafeLoader'."
                    ),
                )

        # 3. System command execution (accurate separate explanations for system/popen, exec*, spawn*)
        elif resolved in {f"os.{f}" for f in _OS_SHELL_FUNCS}:
            if resolved == "os.popen":
                expl = (
                    "Calls 'os.popen()' to launch an operating system command through the shell "
                    "and open a pipe to read or write its output. Risky if arguments include untrusted input."
                )
            else:
                expl = (
                    "Calls 'os.system()' to launch an operating system command through the system shell. "
                    "This allows full shell command execution and is especially risky if arguments "
                    "include external input or unexpected shell strings."
                )
            self._add_finding(
                node,
                CAT_COMMAND,
                "cmd_os_exec",
                f"OS command execution ({resolved})",
                "High",
                expl,
            )
        elif resolved.startswith("os.") and resolved[3:].startswith(_OS_EXEC_PREFIXES):
            self._add_finding(
                node,
                CAT_COMMAND,
                "cmd_os_exec",
                f"Process replacement ({resolved})",
                "High",
                (
                    f"Calls '{resolved}()', which replaces the current Python process with a new executable. "
                    "Review which program and arguments are passed to ensure they are trusted."
                ),
            )
        elif resolved.startswith("os.") and resolved[3:].startswith(_OS_SPAWN_PREFIXES):
            self._add_finding(
                node,
                CAT_COMMAND,
                "cmd_os_exec",
                f"Child process execution ({resolved})",
                "High",
                (
                    f"Calls '{resolved}()' to spawn a new child process running an external program. "
                    "Verify the target executable and arguments come from trusted sources."
                ),
            )
        elif resolved.startswith("subprocess.") and resolved.split(".", 1)[1] in _SUBPROCESS_FUNCS:
            sub_func = resolved.split(".", 1)[1]
            shell_true, shell_desc = self._has_shell_true(node)
            if shell_true or sub_func in {"getoutput", "getstatusoutput"}:
                detail = f"shell={shell_desc}" if shell_true else "implicit shell"
                self._add_finding(
                    node,
                    CAT_COMMAND,
                    "cmd_subprocess_shell",
                    f"Shell command execution ({resolved}, {detail})",
                    "High",
                    (
                        f"Calls '{resolved}()' through the system shell ({detail}). Running commands "
                        "via a shell increases command-injection risk and permits chained commands."
                    ),
                )
            else:
                self._add_finding(
                    node,
                    CAT_COMMAND,
                    "cmd_subprocess",
                    f"Subprocess execution ({resolved})",
                    "Medium",
                    (
                        f"Calls '{resolved}()' to run an external program. Legitimate for build tools "
                        "or CLI wrappers, but inspect which executable and arguments are invoked."
                    ),
                )

        # 4. Environment variable functions (os.getenv, os.putenv, os.environ.get)
        elif resolved == "os.getenv":
            key_name = _const_str(node.args[0]) if node.args else None
            if key_name and _is_sensitive_env_name(key_name):
                self._add_finding(
                    node,
                    CAT_ENV_VAR,
                    "env_var_sensitive",
                    f"Sensitive environment variable (os.getenv '{key_name}')",
                    "High",
                    (
                        f"Reads '{key_name}' using os.getenv(). Variables with names like keys, tokens, "
                        "or passwords often hold secrets; confirm this package genuinely needs it."
                    ),
                )
            else:
                label = f"Environment variable read (os.getenv '{key_name}')" if key_name else "Environment variable read (os.getenv)"
                self._add_finding(
                    node,
                    CAT_ENV_VAR,
                    "env_var_read",
                    label,
                    "Low",
                    (
                        "Reads a process environment variable via os.getenv(). This is standard for "
                        "configuration, though worth verifying when combined with network calls."
                    ),
                )
        elif resolved == "os.environ.get":
            key_name = _const_str(node.args[0]) if node.args else None
            if key_name and _is_sensitive_env_name(key_name):
                self._add_finding(
                    node,
                    CAT_ENV_VAR,
                    "env_var_sensitive",
                    f"Sensitive environment variable (os.environ.get '{key_name}')",
                    "High",
                    (
                        f"Reads '{key_name}' from os.environ. Because it looks like a credential or secret, "
                        "verify where the value flows inside the code."
                    ),
                )
            else:
                label = f"Environment variable read (os.environ.get '{key_name}')" if key_name else "Environment variable read (os.environ.get)"
                self._add_finding(
                    node,
                    CAT_ENV_VAR,
                    "env_var_read",
                    label,
                    "Low",
                    (
                        "Reads a process environment variable using os.environ.get(). "
                        "Review whether this setting is expected and safely handled."
                    ),
                )
            self._dedup_keys.add((lineno, "env_var_environ", "os.environ access"))
        elif resolved == "os.putenv":
            self._add_finding(
                node,
                CAT_ENV_VAR,
                "env_var_write",
                "Environment variable write (os.putenv)",
                "Medium",
                (
                    "Sets a process environment variable using os.putenv(). Modifying environment state "
                    "can affect child processes and runtime configuration."
                ),
            )

        # 5. dotenv.load_dotenv / dotenv.dotenv_values
        elif resolved in {"dotenv.load_dotenv", "dotenv.dotenv_values"}:
            self._add_finding(
                node,
                CAT_ENV_FILE,
                "env_file_dotenv_load",
                f".env loader call ({resolved})",
                "Medium",
                (
                    f"Calls '{resolved}()', which reads key/value pairs from a .env file. "
                    "Expected in deployed applications, but unusual inside standalone libraries."
                ),
            )

        # 6. Built-in open(), io.open(), os.open(), and Path constructors/methods
        elif resolved in {"open", "io.open", "builtins.open", "os.open"}:
            is_os_open = resolved == "os.open"
            target_arg = node.args[0] if node.args else None
            sens = self._extract_sensitive_path(target_arg)

            if is_os_open:
                write_mode = self._os_open_is_write(node)
                mode_label = "write/create flags"
            else:
                mode_arg = node.args[1] if len(node.args) >= 2 else None
                if mode_arg is None:
                    for kw in node.keywords:
                        if kw.arg == "mode":
                            mode_arg = kw.value
                            break
                mode_str = _const_str(mode_arg)
                write_mode = _is_write_mode(mode_str)
                mode_label = f"mode='{mode_str}'" if mode_str else "read mode"

            if sens:
                # Suppress duplicate inner Path(".env") constructor finding on the same line
                if target_arg is not None:
                    self._suppress_subtree(target_arg)
                self._emit_sensitive_file_finding(node, sens, "access (open)", "env_file_open")
            elif write_mode:
                self._add_finding(
                    node,
                    CAT_FILE_ACCESS,
                    "file_write_open",
                    f"File modification ({resolved} {mode_label})",
                    "Medium",
                    (
                        f"Opens a file with write/modify {mode_label}. "
                        "Legitimate for logging or saving output, but verify the target path cannot "
                        "overwrite critical files or write outside expected directories."
                    ),
                )
            else:
                self._add_finding(
                    node,
                    CAT_FILE_ACCESS,
                    "file_read_open",
                    f"File access ({resolved})",
                    "Low",
                    (
                        "Opens a local file for reading (or with a dynamic mode). "
                        "Very common in normal programs; verify it only reads intended project files."
                    ),
                )

        elif resolved in _PATHLIB_CONSTRUCTORS:
            sens = self._extract_sensitive_path(node.args[0]) if node.args else None
            if sens:
                self._emit_sensitive_file_finding(node, sens, "reference (Path)", "env_file_path")

        elif method_name in _PATHLIB_WRITE_METHODS and isinstance(node.func, ast.Attribute) and self._is_path_expr(node.func.value):
            sens = self._extract_sensitive_path(node.func.value)
            # Suppress inner Path(...) constructor finding on the same line so only ONE finding fires
            self._suppress_subtree(node.func.value)
            if sens:
                self._emit_sensitive_file_finding(node, sens, f"modification (Path.{method_name})", "env_file_path_write")
            else:
                self._add_finding(
                    node,
                    CAT_FILE_ACCESS,
                    "file_pathlib_write",
                    f"File modification (Path.{method_name})",
                    "Medium",
                    (
                        f"Calls 'Path.{method_name}()' to create, modify, rename, or delete a file/directory. "
                        "Verify the path is bounded to an expected location."
                    ),
                )

        elif method_name in _PATHLIB_READ_METHODS and isinstance(node.func, ast.Attribute) and self._is_path_expr(node.func.value):
            sens = self._extract_sensitive_path(node.func.value)
            # Suppress inner Path(...) constructor finding on the same line so only ONE finding fires
            self._suppress_subtree(node.func.value)
            if sens:
                self._emit_sensitive_file_finding(node, sens, f"read (Path.{method_name})", "env_file_path_read")
            elif method_name == "open":
                mode_arg = node.args[0] if node.args else None
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode_arg = kw.value
                        break
                mode_str = _const_str(mode_arg)
                if _is_write_mode(mode_str):
                    self._add_finding(
                        node,
                        CAT_FILE_ACCESS,
                        "file_pathlib_write",
                        f"File modification (Path.open mode='{mode_str}')",
                        "Medium",
                        (
                            f"Calls 'Path.open()' with write/modify mode '{mode_str}'. "
                            "Verify the target path is bounded to an expected location."
                        ),
                    )
                else:
                    self._add_finding(
                        node,
                        CAT_FILE_ACCESS,
                        "file_pathlib_read",
                        "File read (Path.open)",
                        "Low",
                        (
                            "Opens a local file using 'Path.open()'. Normal for loading configs "
                            "or assets, but check that it does not target sensitive user files."
                        ),
                    )
            else:
                self._add_finding(
                    node,
                    CAT_FILE_ACCESS,
                    "file_pathlib_read",
                    f"File read (Path.{method_name})",
                    "Low",
                    (
                        f"Reads a local file using 'Path.{method_name}()'. Normal for loading configs "
                        "or assets, but check that it does not target sensitive user files."
                    ),
                )

        # 7. os.* and shutil.* file modification / deletion
        elif resolved.startswith("os.") and resolved.split(".", 1)[1] in _OS_FILE_MODIFY_FUNCS:
            self._add_finding(
                node,
                CAT_FILE_ACCESS,
                "file_os_modify",
                f"File modification/deletion ({resolved})",
                "Medium",
                (
                    f"Calls '{resolved}()', which modifies, deletes, renames, or alters permissions on "
                    "local files. Review the target path to prevent accidental or unauthorized changes."
                ),
            )
        elif resolved.startswith("shutil.") and resolved.split(".", 1)[1] in _SHUTIL_FILE_FUNCS:
            fn = resolved.split(".", 1)[1]
            sev = "High" if fn == "rmtree" else "Medium"
            self._add_finding(
                node,
                CAT_FILE_ACCESS,
                f"file_shutil_{fn}",
                f"Filesystem operation ({resolved})",
                sev,
                (
                    f"Calls '{resolved}()', which copies, moves, or recursively deletes files and folders. "
                    "Inspect target paths closely to confirm safe boundaries."
                ),
            )

        # 8. Network request call sites
        elif resolved.startswith(_NETWORK_CALL_PREFIXES):
            last_part = resolved.split(".")[-1]
            top_mod = resolved.split(".")[0]
            if last_part in _NETWORK_HTTP_METHODS or top_mod in RAW_NETWORK_MODULES:
                self._add_finding(
                    node,
                    CAT_NETWORK,
                    f"net_call_{top_mod}",
                    f"Network request ({resolved})",
                    "Medium",
                    (
                        f"Performs a network operation via '{resolved}()'. Network calls are expected "
                        "in API clients and web apps, but deserve review to confirm destinations are "
                        "legitimate and no local secrets or files are transmitted."
                    ),
                )

        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        # Catch standalone .env or credential path string literals not already flagged
        if isinstance(node.value, str):
            matched = _match_sensitive_cred_path(node.value)
            if matched:
                line = int(getattr(node, "lineno", 1) or 1)
                already_env = any(
                    f.line == line and f.category == CAT_ENV_FILE for f in self.findings
                )
                if not already_env:
                    kind, label = matched
                    rule_id = "env_file_literal" if kind == "env" else "sensitive_cred_literal"
                    self._add_finding(
                        node,
                        CAT_ENV_FILE,
                        rule_id,
                        f"{label} reference ('{_truncate_pattern(node.value)}')",
                        "Medium",
                        (
                            f"References '{_truncate_pattern(node.value)}' ({label}) as a string literal. "
                            "Even when not passed directly to open(), references to credential files "
                            "deserve manual verification."
                        ),
                    )
        self.generic_visit(node)


def scan_python_file(uploaded: UploadedTextFile) -> FileScanResult:
    """Statically scan a single Python file using Python's ast module."""
    try:
        source_text = uploaded.content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            source_text = uploaded.content_bytes.decode("latin-1")
        except Exception:
            return FileScanResult(
                filename=uploaded.filename,
                size_bytes=uploaded.size_bytes,
                line_count=0,
                status="decode_error",
                warning="Could not decode file text safely as UTF-8 or Latin-1.",
            )

    lines = source_text.splitlines()
    line_count = len(lines)

    # Parse safely with AST only — never compile/exec/eval uploaded code!
    try:
        tree = ast.parse(source_text, filename=uploaded.filename)
    except SyntaxError as exc:
        # Intentionally do NOT include exc.text (uploaded source code) in the error message
        line_hint = f" near line {exc.lineno}" if exc.lineno else ""
        return FileScanResult(
            filename=uploaded.filename,
            size_bytes=uploaded.size_bytes,
            line_count=line_count,
            status="syntax_error",
            warning=(
                f"Malformed Python syntax detected{line_hint}. "
                "PackageGuard safely skipped AST analysis without executing or echoing the file contents."
            ),
        )
    except (ValueError, RecursionError):
        return FileScanResult(
            filename=uploaded.filename,
            size_bytes=uploaded.size_bytes,
            line_count=line_count,
            status="error",
            warning=(
                "File structure could not be parsed safely (for example, null bytes or excessive nesting)."
            ),
        )

    visitor = _PackageGuardVisitor(uploaded.filename, lines)
    visitor.visit(tree)

    # Sort findings by severity (High -> Medium -> Low), then line number
    visitor.findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.line, f.col))

    return FileScanResult(
        filename=uploaded.filename,
        size_bytes=uploaded.size_bytes,
        line_count=line_count,
        status="ok",
        findings=visitor.findings,
    )
