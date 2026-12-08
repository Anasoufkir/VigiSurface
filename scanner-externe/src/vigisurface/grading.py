from __future__ import annotations

from collections import defaultdict

from .models import Finding, Severity, Status

PENALTY = {
    Severity.critique: 40,
    Severity.haute: 20,
    Severity.moyenne: 8,
    Severity.basse: 3,
    Severity.info: 0,
}
CATEGORY_CAP = 60
GRADES = [(90, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E"), (0, "F")]


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    per_cat: dict[str, float] = defaultdict(float)
    findings = [f for f in findings if f.status != Status.non_confirme]
    for f in findings:
        per_cat[f.category] += PENALTY[f.severity]
    total = sum(min(v, CATEGORY_CAP) for v in per_cat.values())
    score = max(0, round(100 - total))
    grade = next(g for limit, g in GRADES if score >= limit)
    confirmed_critical = any(f.severity == Severity.critique for f in findings)
    if any(f.kev and f.status == Status.vulnerable for f in findings):
        grade = max(grade, "E")
    elif confirmed_critical:
        grade = max(grade, "D")
    return score, grade
