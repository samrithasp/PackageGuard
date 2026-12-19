"""Explainable 0–100 risk scoring engine for PackageGuard."""

from __future__ import annotations

from collections import Counter, defaultdict

from .config import (
    CAT_ENV_FILE,
    CAT_NETWORK,
    COMBO_ENCODED_EXEC_BONUS,
    COMBO_SECRET_AND_NETWORK_BONUS,
    COMBO_SHELL_TRUE_BONUS,
    MAX_COUNTED_REPEATS_PER_RULE_FILE,
    RISK_LOW_MAX,
    RISK_MEDIUM_MAX,
    SEVERITY_WEIGHTS,
)
from .models import Finding, RiskAssessment, ScoreComponent


def classify_risk_level(score: int) -> str:
    """Map a 0–100 numeric risk score to Low, Medium, or High Risk."""
    if score <= RISK_LOW_MAX:
        return "Low Risk"
    if score <= RISK_MEDIUM_MAX:
        return "Medium Risk"
    return "High Risk"


def calculate_risk_score(
    findings: list[Finding],
    unscanned_files: list[str] | None = None,
) -> RiskAssessment:
    """Compute a transparent, explainable risk score from 0 to 100.

    Scoring formula:
      1. Each finding contributes points by severity:
         - Low: 4 pts | Medium: 12 pts | High: 25 pts
         (To keep scores meaningful, the same rule in the same file counts at most
         3 times toward the numeric score, while ALL occurrences remain listed.
         Findings explicitly linked to a higher-severity primary finding contribute
         0 pts so the same behavior is never double-counted.)
      2. Combination bonuses apply when risky operations appear together:
         - +10 pts if a file combines .env/secret/credential access with network requests
         - +10 pts if encoded/obfuscated dynamic execution is present
         - +5 pts if shell=True subprocess execution is present
      3. Final score is clamped to 0–100.
      4. If no findings were produced and at least one Python file could not be parsed,
         the assessment is marked "Incomplete / Unscanned" rather than "Low Risk".
    """
    unscanned = list(unscanned_files or [])
    high_count = sum(1 for f in findings if f.severity == "High")
    medium_count = sum(1 for f in findings if f.severity == "Medium")
    low_count = sum(1 for f in findings if f.severity == "Low")

    if not findings:
        if unscanned:
            joined = ", ".join(unscanned[:3])
            if len(unscanned) > 3:
                joined += f" (+{len(unscanned) - 3} more)"
            return RiskAssessment(
                score=0,
                raw_score=0,
                level="Incomplete / Unscanned",
                summary=(
                    f"Scan incomplete: {len(unscanned)} file(s) could not be parsed safely ({joined}). "
                    "Unparseable files cannot be classified as Low Risk."
                ),
                components=[],
                high_count=0,
                medium_count=0,
                low_count=0,
            )
        return RiskAssessment(
            score=0,
            raw_score=0,
            level="Low Risk",
            summary=(
                "No suspicious operations were detected during static AST analysis. "
                "The risk score is 0/100 (Low Risk)."
            ),
            components=[],
            high_count=0,
            medium_count=0,
            low_count=0,
        )

    components: list[ScoreComponent] = []
    seen_counts: Counter[tuple[str, str]] = Counter()
    raw_score = 0

    for f in findings:
        if f.linked_to:
            components.append(
                ScoreComponent(
                    label=f"{f.filename}:{f.line} — {f.operation}",
                    points=0,
                    reason=f"Linked finding ({f.linked_to}) — scored once at the primary finding to avoid double-counting.",
                    kind="linked",
                )
            )
            continue

        key = (f.filename, f.rule_id)
        seen_counts[key] += 1
        weight = SEVERITY_WEIGHTS.get(f.severity, 0)

        if seen_counts[key] <= MAX_COUNTED_REPEATS_PER_RULE_FILE:
            raw_score += weight
            components.append(
                ScoreComponent(
                    label=f"{f.filename}:{f.line} — {f.operation}",
                    points=weight,
                    reason=f"{f.severity} severity finding ({weight} pts).",
                    kind="finding",
                )
            )
        else:
            components.append(
                ScoreComponent(
                    label=f"{f.filename}:{f.line} — {f.operation}",
                    points=0,
                    reason=(
                        f"Repeat of '{f.rule_id}' in {f.filename} beyond "
                        f"the {MAX_COUNTED_REPEATS_PER_RULE_FILE}-occurrence scoring cap "
                        "(still shown in Findings)."
                    ),
                    kind="cap",
                )
            )

    # Track per-file capability combinations for bonus risk context
    file_cats: dict[str, set[str]] = defaultdict(set)
    file_sensitive_env: set[str] = set()
    for f in findings:
        file_cats[f.filename].add(f.category)
        if f.rule_id == "env_var_sensitive" or f.category == CAT_ENV_FILE:
            file_sensitive_env.add(f.filename)

    secret_and_net_files = sorted(
        fname
        for fname in file_sensitive_env
        if CAT_NETWORK in file_cats[fname]
    )
    if secret_and_net_files:
        raw_score += COMBO_SECRET_AND_NETWORK_BONUS
        joined = ", ".join(secret_and_net_files[:3])
        if len(secret_and_net_files) > 3:
            joined += f" (+{len(secret_and_net_files) - 3} more)"
        components.append(
            ScoreComponent(
                label="Combination: Secret/.env/credential access + Network requests",
                points=COMBO_SECRET_AND_NETWORK_BONUS,
                reason=(
                    f"Same file accesses .env/credentials/sensitive variables AND performs network activity ({joined}). "
                    "This does not prove exfiltration, but warrants priority review."
                ),
                kind="combo",
            )
        )

    if any(f.rule_id == "encoded_dynamic_exec" for f in findings):
        raw_score += COMBO_ENCODED_EXEC_BONUS
        components.append(
            ScoreComponent(
                label="Combination: Encoded/compressed dynamic execution",
                points=COMBO_ENCODED_EXEC_BONUS,
                reason=(
                    "Detected decode/decompress feeding eval/exec/compile "
                    "(inline or across two statements), which is a common obfuscation technique."
                ),
                kind="combo",
            )
        )

    if any(f.rule_id == "cmd_subprocess_shell" for f in findings):
        raw_score += COMBO_SHELL_TRUE_BONUS
        components.append(
            ScoreComponent(
                label="Combination: Shell-mode subprocess execution",
                points=COMBO_SHELL_TRUE_BONUS,
                reason=(
                    "Detected subprocess execution through the system shell (shell=True / getoutput), "
                    "increasing command-injection exposure."
                ),
                kind="combo",
            )
        )

    final_score = max(0, min(100, raw_score))
    level = classify_risk_level(final_score)

    cap_note = f" (capped from {raw_score} raw pts)" if raw_score > 100 else ""
    unscanned_note = (
        f" Note: {len(unscanned)} file(s) could not be parsed and are marked incomplete."
        if unscanned
        else ""
    )
    summary = (
        f"Score {final_score}/100 ({level}){cap_note}, based on "
        f"{high_count} High, {medium_count} Medium, and {low_count} Low severity findings"
        + (" plus combination risk bonuses." if any(c.kind == "combo" for c in components) else ".")
        + unscanned_note
    )

    return RiskAssessment(
        score=final_score,
        raw_score=raw_score,
        level=level,
        summary=summary,
        components=components,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
    )
