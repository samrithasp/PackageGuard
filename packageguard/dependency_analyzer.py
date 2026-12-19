"""Offline requirements.txt analyzer for PackageGuard.

Strictly read-only: NEVER installs packages and NEVER queries external APIs.
Clearly distinguishes listed package metadata & heuristic typosquatting checks
from verified vulnerability database advisories (CVE/OSV).
"""

from __future__ import annotations

import re

from .config import (
    KNOWN_SUSPICIOUS_NAMES,
    POPULAR_PACKAGES,
    SUSPICIOUS_DEP_KEYWORDS,
)
from .models import DependencyFinding, UploadedTextFile


_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*?)\s*$"
)
_URL_SCHEME_RE = re.compile(r"^(git\+|hg\+|svn\+|bzr\+|https?://|file://)", re.IGNORECASE)
_DIRECT_REF_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*@\s*(\S+)")


def _normalize_pkg(name: str) -> str:
    """PEP 503-style normalization for name comparison."""
    return re.sub(r"[-_.]+", "-", name).lower().strip()


def _levenshtein(a: str, b: str) -> int:
    """Compute simple Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _check_typosquat(raw_name: str) -> tuple[str | None, str | None]:
    """Compare a dependency name against popular packages for close lookalikes.

    Returns (status, note) or (None, None) if nothing unusual is found.
    """
    norm = _normalize_pkg(raw_name)
    lower_raw = raw_name.lower()

    if lower_raw in KNOWN_SUSPICIOUS_NAMES:
        return "suspicious", KNOWN_SUSPICIOUS_NAMES[lower_raw]
    if norm in KNOWN_SUSPICIOUS_NAMES:
        return "suspicious", KNOWN_SUSPICIOUS_NAMES[norm]

    # Non-ASCII homoglyph check (e.g. Cyrillic 'е' or Greek letters in package name)
    if any(ord(ch) > 127 for ch in raw_name):
        return (
            "suspicious",
            "Contains non-ASCII characters (possible homoglyph lookalike package name).",
        )

    for kw in SUSPICIOUS_DEP_KEYWORDS:
        if kw in norm:
            return (
                "suspicious",
                f"Name contains suspicious keyword '{kw}'. Verify publisher identity before trusting.",
            )

    popular_norm = {_normalize_pkg(p): p for p in POPULAR_PACKAGES}
    if norm in popular_norm:
        return None, None

    # Check edit distance 1 (or 2 for longer names) against well-known packages
    for p_norm, p_orig in popular_norm.items():
        if abs(len(norm) - len(p_norm)) > 2:
            continue
        dist = _levenshtein(norm, p_norm)
        if dist == 1 and len(p_norm) >= 4:
            return (
                "suspicious",
                f"Very similar to popular package '{p_orig}' (possible typosquatting).",
            )
        if dist == 2 and len(p_norm) >= 8:
            return (
                "review",
                f"Closely resembles popular package '{p_orig}'. Double-check the spelling.",
            )

    return None, None


def analyze_requirements_file(uploaded: UploadedTextFile) -> tuple[list[DependencyFinding], list[str]]:
    """Parse a requirements.txt file without installing anything or following includes."""
    warnings: list[str] = []
    results: list[DependencyFinding] = []

    try:
        text = uploaded.content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = uploaded.content_bytes.decode("latin-1")
        except Exception:
            warnings.append(f"Could not safely decode dependency file '{uploaded.filename}'.")
            return results, warnings

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        # Strip inline comments safely (avoid splitting URL fragments blindly)
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Handle pip option flags safely without following local paths or URLs
        if stripped.startswith("-"):
            flag_token = stripped.split()[0]
            if flag_token in {"-i", "--index-url", "--extra-index-url", "--find-links", "-f"}:
                results.append(
                    DependencyFinding(
                        source_file=uploaded.filename,
                        line=lineno,
                        raw_entry=stripped[:120],
                        package_name="(pip option)",
                        constraint=flag_token,
                        status="review",
                        notes=(
                            "Custom package index or link source configured. "
                            "Verify the URL belongs to a trusted registry."
                        ),
                    )
                )
            elif flag_token in {"-r", "--requirement", "-c", "--constraint"}:
                warnings.append(
                    f"'{uploaded.filename}' line {lineno} references another file via '{flag_token}'; "
                    "PackageGuard does not follow external includes."
                )
            continue

        # Strip trailing comment if preceded by whitespace
        no_comment = re.split(r"\s+#", stripped, maxsplit=1)[0].strip()
        # Separate environment marker (e.g. ; python_version >= "3.10")
        spec_part, _, marker = no_comment.partition(";")
        spec_part = spec_part.strip()
        marker_note = f" (marker: {marker.strip()})" if marker.strip() else ""

        # Direct URL or VCS requirement
        if _URL_SCHEME_RE.match(spec_part):
            results.append(
                DependencyFinding(
                    source_file=uploaded.filename,
                    line=lineno,
                    raw_entry=stripped[:120],
                    package_name="(direct URL/VCS)",
                    constraint=spec_part[:80],
                    status="suspicious",
                    notes=(
                        "Installs directly from a URL or repository instead of a versioned PyPI release. "
                        "Inspect the destination and commit pin before trusting."
                    ),
                )
            )
            continue

        direct_match = _DIRECT_REF_RE.match(spec_part)
        if direct_match:
            pkg_name = direct_match.group(1)
            ref_url = direct_match.group(2)
            results.append(
                DependencyFinding(
                    source_file=uploaded.filename,
                    line=lineno,
                    raw_entry=stripped[:120],
                    package_name=pkg_name,
                    constraint=f"@ {ref_url[:60]}",
                    status="suspicious",
                    notes=(
                        "Uses a PEP 508 direct URL reference. Verify the host and integrity hash."
                    ),
                )
            )
            continue

        match = _REQ_LINE_RE.match(spec_part)
        if not match:
            results.append(
                DependencyFinding(
                    source_file=uploaded.filename,
                    line=lineno,
                    raw_entry=stripped[:120],
                    package_name="(unparsed)",
                    constraint="",
                    status="review",
                    notes="Entry format could not be parsed cleanly; review manually.",
                )
            )
            continue

        pkg_name = match.group(1)
        constraint = match.group(2).strip() or "unpinned"
        notes_parts: list[str] = []
        status = "normal"

        typo_status, typo_note = _check_typosquat(pkg_name)
        if typo_status and typo_note:
            status = typo_status
            notes_parts.append(typo_note)

        if constraint == "unpinned":
            if status == "normal":
                status = "review"
            notes_parts.append(
                "No version constraint specified; pinning versions improves reproducibility."
            )
        elif "==" in constraint:
            if status == "normal":
                notes_parts.append("Version pinned cleanly. Not checked against an online CVE database.")
        else:
            if status == "normal":
                notes_parts.append("Range constraint specified. Not checked against an online CVE database.")

        if marker_note:
            notes_parts.append(marker_note.strip())

        results.append(
            DependencyFinding(
                source_file=uploaded.filename,
                line=lineno,
                raw_entry=stripped[:120],
                package_name=pkg_name,
                constraint=constraint,
                status=status,
                notes=" ".join(notes_parts),
            )
        )

    return results, warnings
