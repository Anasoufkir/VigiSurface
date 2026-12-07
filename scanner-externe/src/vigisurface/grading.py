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
    for f in findings:
        p = PENALTY[f.severity]
        if f.status == Status.a_verifier:
            p *= 0.5
        per_cat[f.category] += p
    total = sum(min(v, CATEGORY_CAP) for v in per_cat.values())
    score = max(0, round(100 - total))
    grade = next(g for limit, g in GRADES if score >= limit)
    confirmed_critical = any(
        f.severity == Severity.critique and f.status != Status.a_verifier for f in findings
    )
    if any(f.kev and f.status == Status.vulnerable for f in findings):
        grade = max(grade, "E")
    elif confirmed_critical:
        grade = max(grade, "D")
    elif any(f.kev for f in findings):
        grade = max(grade, "C")
    return score, grade
