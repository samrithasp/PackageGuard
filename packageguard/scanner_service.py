"""High-level scan orchestrator combining upload validation, AST scanning, deps, and risk scoring."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Iterable

from .ast_scanner import scan_python_file
from .config import CATEGORY_RECOMMENDATIONS, SEVERITY_ORDER
from .dependency_analyzer import analyze_requirements_file
from .models import (
    DependencyFinding,
    FileScanResult,
    Finding,
    ScanResult,
    UploadedTextFile,
)
from .risk_engine import calculate_risk_score


def build_recommendations(
    findings: list[Finding],
    dependencies: list[DependencyFinding],
) -> list[str]:
    """Generate prioritized, human-friendly security recommendations."""
    recs: list[str] = []
    seen_cats: set[str] = set()

    for f in findings:
        if f.category not in seen_cats:
            seen_cats.add(f.category)
            rec = CATEGORY_RECOMMENDATIONS.get(f.category)
            if rec:
                recs.append(f"[{f.category}] {rec}")

    if any(d.status == "suspicious" for d in dependencies):
        recs.append(
            "[Dependencies] One or more requirements look suspicious, misspelled, or use direct URLs. "
            "Confirm exact package names on PyPI and verify publisher provenance before installing."
        )
    elif any(d.constraint == "unpinned" for d in dependencies):
        recs.append(
            "[Dependencies] Consider pinning exact versions (package==x.y.z) in requirements.txt "
            "for repeatable builds, and scan with a dedicated vulnerability database (e.g., pip-audit) when online."
        )

    if not recs:
        recs.append(
            "No immediate static risk patterns were found. Continue practicing safe hygiene: "
            "review third-party dependencies, pin versions, and never run untrusted scripts directly."
        )

    return recs


def run_scan(
    project_name: str,
    python_files: Iterable[UploadedTextFile],
    requirement_files: Iterable[UploadedTextFile] = (),
    initial_warnings: list[str] | None = None,
) -> ScanResult:
    """Execute a complete offline PackageGuard scan without executing uploaded code."""
    warnings: list[str] = list(initial_warnings or [])
    file_results: list[FileScanResult] = []
    all_findings: list[Finding] = []

    for py_file in python_files:
        res = scan_python_file(py_file)
        file_results.append(res)
        if res.warning:
            warnings.append(f"{res.filename}: {res.warning}")
        all_findings.extend(res.findings)

    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.filename, f.line, f.col))

    dep_findings: list[DependencyFinding] = []
    dep_file_names: list[str] = []
    for req_file in requirement_files:
        dep_file_names.append(req_file.filename)
        parsed, req_warnings = analyze_requirements_file(req_file)
        dep_findings.extend(parsed)
        warnings.extend(req_warnings)

    unscanned_files = [f.filename for f in file_results if f.status != "ok"]
    risk = calculate_risk_score(all_findings, unscanned_files=unscanned_files)
    recommendations = build_recommendations(all_findings, dep_findings)

    scan_id = f"PG-{uuid.uuid4().hex[:8].upper()}"
    scanned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_project = (project_name or "Untitled Scan").strip()[:80]

    return ScanResult(
        scan_id=scan_id,
        project_name=clean_project,
        scanned_at=scanned_at,
        files=file_results,
        findings=all_findings,
        dependencies=dep_findings,
        dependency_files=dep_file_names,
        risk=risk,
        warnings=warnings,
        recommendations=recommendations,
    )
