"""Typed data models for PackageGuard scan results."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class UploadedTextFile:
    """Validated file read into memory without ever executing it."""

    filename: str
    content_bytes: bytes
    size_bytes: int
    source: str = "upload"  # "upload", "zip", or "sample"


@dataclass
class Finding:
    """A single static security finding discovered via Python AST."""

    filename: str
    line: int
    col: int
    category: str
    rule_id: str
    operation: str
    pattern: str
    severity: str  # "Low", "Medium", "High"
    explanation: str
    recommendation: str
    linked_to: str = ""  # Optional reference to a primary finding sharing risk points

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileScanResult:
    """Outcome of scanning a single Python file."""

    filename: str
    size_bytes: int
    line_count: int
    status: str  # "ok", "syntax_error", "decode_error", "error"
    warning: str = ""
    findings: list[Finding] = field(default_factory=list)

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def highest_severity(self) -> str:
        if any(f.severity == "High" for f in self.findings):
            return "High"
        if any(f.severity == "Medium" for f in self.findings):
            return "Medium"
        if any(f.severity == "Low" for f in self.findings):
            return "Low"
        return "None"

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "size_bytes": self.size_bytes,
            "line_count": self.line_count,
            "status": self.status,
            "warning": self.warning,
            "finding_count": self.finding_count,
            "highest_severity": self.highest_severity,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class DependencyFinding:
    """Parsed entry from a requirements.txt file."""

    source_file: str
    line: int
    raw_entry: str
    package_name: str
    constraint: str
    status: str  # "normal", "review", "suspicious"
    notes: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScoreComponent:
    """One line item in the explainable risk score calculation."""

    label: str
    points: int
    reason: str
    kind: str  # "finding" or "combo" or "cap"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RiskAssessment:
    """Explainable 0–100 risk score and breakdown."""

    score: int
    raw_score: int
    level: str  # "Low Risk", "Medium Risk", "High Risk"
    summary: str
    components: list[ScoreComponent] = field(default_factory=list)
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "raw_score": self.raw_score,
            "level": self.level,
            "summary": self.summary,
            "components": [c.to_dict() for c in self.components],
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
        }


@dataclass
class ScanResult:
    """Complete result for one PackageGuard scan session."""

    scan_id: str
    project_name: str
    scanned_at: str
    files: list[FileScanResult]
    findings: list[Finding]
    dependencies: list[DependencyFinding]
    dependency_files: list[str]
    risk: RiskAssessment
    warnings: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    @property
    def total_files(self) -> int:
        return len(self.files)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    def to_summary_dict(self) -> dict[str, Any]:
        """Privacy-preserving summary stored in local scan history (no source code)."""
        return {
            "scan_id": self.scan_id,
            "project_name": self.project_name,
            "scanned_at": self.scanned_at,
            "total_files": self.total_files,
            "total_findings": self.total_findings,
            "risk_score": self.risk.score,
            "risk_level": self.risk.level,
            "high_count": self.risk.high_count,
            "medium_count": self.risk.medium_count,
            "low_count": self.risk.low_count,
            "dependency_count": len(self.dependencies),
        }
