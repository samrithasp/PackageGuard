"""Benign sample module for PackageGuard testing.

This file contains only pure calculations and data formatting.
Expected PackageGuard result: 0 suspicious findings, Risk Score 0 (Low Risk).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BudgetSummary:
    income: float
    expenses: float

    @property
    def balance(self) -> float:
        return round(self.income - self.expenses, 2)

    @property
    def savings_rate(self) -> float:
        if self.income <= 0:
            return 0.0
        return round((self.balance / self.income) * 100, 1)


def moving_average(values: list[float], window: int = 3) -> list[float]:
    """Compute a simple moving average over a list of numbers."""
    if window <= 0:
        raise ValueError("window must be positive")
    if len(values) < window:
        return []
    return [
        round(sum(values[i : i + window]) / window, 2)
        for i in range(len(values) - window + 1)
    ]


def format_report_lines(summary: BudgetSummary) -> list[str]:
    """Format a human-readable budget report without touching the filesystem."""
    return [
        f"Income: ${summary.income:,.2f}",
        f"Expenses: ${summary.expenses:,.2f}",
        f"Balance: ${summary.balance:,.2f}",
        f"Savings Rate: {summary.savings_rate}%",
    ]
