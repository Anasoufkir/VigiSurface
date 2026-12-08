from __future__ import annotations

import math
from collections import defaultdict
from html import escape

from .checks.ports import SENSITIVE_PORTS
from .grading import CATEGORY_CAP, PENALTY
from .models import SEVERITY_ORDER, Finding, ScanResult, Severity, Status

NAVY = "#13233A"
ORANGE = "#E8743B"
GRID = "#E3E7ED"
MUTED = "#6B7685"
SEV_COLOR = {
    Severity.critique: "#B3261E",
    Severity.haute: "#E8743B",
    Severity.moyenne: "#E8B53B",
    Severity.basse: "#7D8B9C",
    Severity.info: "#C9D2DE",
}
SEV_NAME = {
    Severity.critique: "Critique", Severity.haute: "Élevée", Severity.moyenne: "Moyenne",
    Severity.basse: "Faible", Severity.info: "Info",
}
CATEGORIES = ["Failles", "Ports", "TLS", "Site web", "E-mail", "DNS", "Serveurs"]
OPTIONAL = {"Serveurs"}  # affichée seulement si l'analyse interne fait partie du rapport
FONT = 'font-family="DejaVu Sans, sans-serif"'


def level_color(score: float) -> str:
    if score >= 90:
        return "#2E9E5B"
    if score >= 70:
        return "#7DB343"
    if score >= 50:
        return "#E8B53B"
    if score >= 30:
        return "#E8743B"
    return "#B3261E"


def gauge(score: int, grade: str, color: str, size: int = 170) -> str:
    r = 62
    c = 2 * math.pi * r
    arc = c * 0.75
    filled = arc * max(0, min(score, 100)) / 100
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 170 170" width="{size}" height="{size}">
<g transform="rotate(135 85 85)">
<circle cx="85" cy="85" r="{r}" fill="none" stroke="{GRID}" stroke-width="16" stroke-dasharray="{arc:.1f} {c:.1f}" stroke-linecap="round"/>
<circle cx="85" cy="85" r="{r}" fill="none" stroke="{color}" stroke-width="16" stroke-dasharray="{filled:.1f} {c:.1f}" stroke-linecap="round"/>
</g>
<text x="85" y="98" text-anchor="middle" {FONT} font-size="54" font-weight="bold" fill="{color}">{escape(grade)}</text>
<text x="85" y="126" text-anchor="middle" {FONT} font-size="13" fill="{MUTED}">{score} / 100</text>
<text x="38" y="160" text-anchor="middle" {FONT} font-size="10" fill="{MUTED}">F</text>
<text x="132" y="160" text-anchor="middle" {FONT} font-size="10" fill="{MUTED}">A</text>
</svg>'''


def _hbars(rows: list[tuple[str, float, str, str]], max_value: float, width: int = 330) -> str:
    label_w, value_w, bar_h, gap = 92, 40, 16, 9
    bar_w = width - label_w - value_w
    height = len(rows) * (bar_h + gap) + 4
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">']
    for i, (label, value, color, shown) in enumerate(rows):
        y = 2 + i * (bar_h + gap)
        w = 0 if max_value <= 0 else bar_w * value / max_value
        parts.append(f'<text x="0" y="{y + 12}" {FONT} font-size="10.5" fill="{NAVY}">{escape(label)}</text>')
        parts.append(f'<rect x="{label_w}" y="{y}" width="{bar_w}" height="{bar_h}" rx="3" fill="#F1F3F6"/>')
        if w > 0:
            parts.append(f'<rect x="{label_w}" y="{y}" width="{max(w, 4):.1f}" height="{bar_h}" rx="3" fill="{color}"/>')
        parts.append(f'<text x="{width - 2}" y="{y + 12}" text-anchor="end" {FONT} font-size="10.5" font-weight="bold" fill="{NAVY}">{escape(shown)}</text>')
    parts.append("</svg>")
    return "".join(parts)


def severity_chart(findings: list[Finding]) -> str:
    counts = defaultdict(int)
    for f in findings:
        if f.status != Status.non_confirme:
            counts[f.severity] += 1
    sevs = sorted(SEV_COLOR, key=lambda s: SEVERITY_ORDER[s])
    top = max([counts[s] for s in sevs] + [1])
    return _hbars([(SEV_NAME[s], counts[s], SEV_COLOR[s], str(counts[s])) for s in sevs], top)


def category_scores(findings: list[Finding]) -> dict[str, int]:
    pen: dict[str, float] = defaultdict(float)
    for f in findings:
        if f.status != Status.non_confirme:
            pen[f.category] += PENALTY[f.severity]
    return {c: round(100 - min(pen[c], CATEGORY_CAP) * 100 / CATEGORY_CAP) for c in CATEGORIES}


def category_chart(findings: list[Finding], tested: set[str]) -> str:
    scores = category_scores(findings)
    rows = []
    for c in CATEGORIES:
        if c in OPTIONAL and c not in tested:
            continue
        if c in tested:
            rows.append((c, scores[c], level_color(scores[c]), f"{scores[c]} %"))
        else:
            rows.append((c, 0, GRID, "non testé"))
    return _hbars(rows, 100)


def _port_risk(result: ScanResult) -> dict[tuple[str, int], Severity]:
    risk: dict[tuple[str, int], Severity] = {}
    for f in result.findings:
        if f.status == Status.non_confirme:
            continue
        if ":" in f.asset and f.category in ("Ports", "Failles"):
            ip, _, ports = f.asset.rpartition(":")
            for port in ports.split(","):
                if not port.isdigit():
                    continue
                key = (ip, int(port))
                if key not in risk or SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[risk[key]]:
                    risk[key] = f.severity
    return risk


def exposure_map(result: ScanResult, width: int = 680) -> str:
    risk = _port_risk(result)
    ips = (result.ips_scanned or result.ips)[:4]
    by_ip: dict[str, list] = defaultdict(list)
    for s in sorted(result.services, key=lambda s: s.port):
        if s.ip in ips and all(x.port != s.port for x in by_ip[s.ip]):
            by_ip[s.ip].append(s)
    row_h = 46
    rows = max(len(ips), 1)
    height = max(rows * row_h + 30, 120)
    mid = height / 2
    p = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">']
    p.append(f'<rect x="0" y="{mid - 26}" width="108" height="52" rx="8" fill="{NAVY}"/>')
    p.append(f'<text x="54" y="{mid - 5}" text-anchor="middle" {FONT} font-size="11" font-weight="bold" fill="#fff">Internet</text>')
    p.append(f'<text x="54" y="{mid + 11}" text-anchor="middle" {FONT} font-size="9" fill="#C9D2DE">vue d\'un attaquant</text>')
    p.append(f'<line x1="108" y1="{mid}" x2="138" y2="{mid}" stroke="{NAVY}" stroke-width="2"/>')
    p.append(f'<polygon points="138,{mid - 5} 146,{mid} 138,{mid + 5}" fill="{NAVY}"/>')
    p.append(f'<rect x="146" y="{mid - 26}" width="150" height="52" rx="8" fill="#fff" stroke="{ORANGE}" stroke-width="2"/>')
    target = result.target if len(result.target) <= 22 else result.target[:21] + "…"
    p.append(f'<text x="221" y="{mid - 4}" text-anchor="middle" {FONT} font-size="11" font-weight="bold" fill="{NAVY}">{escape(target)}</text>')
    sub = f"{len(result.ips)} IP · {len(result.subdomains)} sous-domaine(s)" if result.subdomains else f"{len(result.ips)} adresse(s) IP"
    p.append(f'<text x="221" y="{mid + 12}" text-anchor="middle" {FONT} font-size="9" fill="{MUTED}">{escape(sub)}</text>')
    if not ips:
        p.append(f'<text x="330" y="{mid + 4}" {FONT} font-size="10" fill="{MUTED}">Aucune adresse IP résolue</text>')
    for i, ip in enumerate(ips):
        y = 15 + i * row_h + (height - 30 - rows * row_h) / 2 + row_h / 2
        p.append(f'<path d="M296 {mid} C 316 {mid}, 312 {y}, 332 {y}" fill="none" stroke="#9AA5B3" stroke-width="1.5"/>')
        p.append(f'<rect x="332" y="{y - 14}" width="104" height="28" rx="6" fill="#F1F3F6" stroke="#C9D2DE"/>')
        p.append(f'<text x="384" y="{y + 4}" text-anchor="middle" {FONT} font-size="9.5" fill="{NAVY}">{escape(ip[:18])}</text>')
        services = by_ip.get(ip, [])
        x = 446
        if not services:
            label = "ports non testés (passif)" if result.mode.value == "passif" and not result.services else "aucun port ouvert"
            p.append(f'<text x="{x}" y="{y + 4}" {FONT} font-size="9" fill="{MUTED}">{label}</text>')
        for s in services[:7]:
            sev = risk.get((ip, s.port))
            if sev is None and s.port in SENSITIVE_PORTS:
                sev = SENSITIVE_PORTS[s.port][1]
            fill = SEV_COLOR[sev] if sev else "#2E9E5B"
            txt = "#13233A" if sev in (Severity.moyenne, Severity.info) else "#fff"
            p.append(f'<rect x="{x}" y="{y - 11}" width="30" height="22" rx="4" fill="{fill}"/>')
            p.append(f'<text x="{x + 15}" y="{y + 4}" text-anchor="middle" {FONT} font-size="8.5" font-weight="bold" fill="{txt}">{s.port}</text>')
            x += 33
        if len(services) > 7:
            p.append(f'<text x="{x + 2}" y="{y + 4}" {FONT} font-size="9" fill="{MUTED}">+{len(services) - 7}</text>')
    p.append("</svg>")
    return "".join(p)


def trend(points: list[tuple[str, int, str]], width: int = 560, height: int = 150) -> str:
    """Évolution du score : points = [(date jj/mm/aa, score, note)], du plus ancien au plus récent."""
    if not points:
        return ""
    left, right, top, bottom = 34, 12, 12, 26
    w, h = width - left - right, height - top - bottom
    n = len(points)
    xs = [left + (w * i / (n - 1) if n > 1 else w / 2) for i in range(n)]
    ys = [top + h * (1 - score / 100) for _, score, _ in points]
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="100%" {FONT} font-size="10">']
    for v in (0, 50, 100):
        y = top + h * (1 - v / 100)
        out.append(f'<line x1="{left}" x2="{width - right}" y1="{y:.1f}" y2="{y:.1f}" stroke="{GRID}"/>'
                   f'<text x="{left - 6}" y="{y + 3:.1f}" text-anchor="end" fill="{MUTED}">{v}</text>')
    if n > 1:
        path = " ".join(f"{x:.1f},{y:.1f}" for x, y in zip(xs, ys))
        out.append(f'<polyline points="{path}" fill="none" stroke="{NAVY}" stroke-width="2"/>')
    for (label, score, grade), x, y in zip(points, xs, ys):
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{level_color(score)}"/>'
                   f'<text x="{x:.1f}" y="{y - 8:.1f}" text-anchor="middle" fill="{NAVY}" font-weight="bold">{escape(grade)}</text>'
                   f'<text x="{x:.1f}" y="{height - 8}" text-anchor="middle" fill="{MUTED}">{escape(label)}</text>')
    out.append("</svg>")
    return "".join(out)
