from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from . import charts
from .authz import is_ip
from .models import Mode, ScanResult, Severity, Status

MAX_PRIORITIES = 5

GRADE_TEXT = {
    "A": "Votre exposition sur Internet est bien maîtrisée. Gardez ce niveau en suivant les mises à jour.",
    "B": "Bon niveau général. Quelques réglages simples renforceraient encore votre protection.",
    "C": "Niveau moyen. Plusieurs points exposent inutilement votre entreprise et méritent d'être corrigés ce mois-ci.",
    "D": "Niveau insuffisant. Des faiblesses importantes sont visibles depuis Internet ; une action rapide est recommandée.",
    "E": "Niveau préoccupant. Des failles connues et exploitées sont visibles ; à traiter en priorité cette semaine.",
    "F": "Niveau critique. Votre exposition actuelle présente un risque élevé d'intrusion ; à traiter immédiatement.",
}
GRADE_COLOR = {"A": "#2E9E5B", "B": "#7DB343", "C": "#E8B53B", "D": "#E8743B", "E": "#D9542B", "F": "#B3261E"}
SEV_LABEL = {
    Severity.critique: "Critique", Severity.haute: "Élevée", Severity.moyenne: "Moyenne",
    Severity.basse: "Faible", Severity.info: "Info",
}


def _env() -> Environment:
    env = Environment(loader=PackageLoader("vigisurface", "templates"),
                      autoescape=select_autoescape(["html", "j2"]))
    env.globals.update(SEV_LABEL=SEV_LABEL, Status=Status, Severity=Severity, Mode=Mode)
    return env


def tested_categories(result: ScanResult) -> set[str]:
    tested = set()
    if not is_ip(result.target):
        tested |= {"E-mail", "DNS", "Site web", "TLS"}
    if result.mode == Mode.actif or result.services:
        tested |= {"Ports", "Failles"}
    if result.internal_servers:
        tested.add("Serveurs")
    return tested


def render_html(result: ScanResult, brand: str = "VigiSurface", annexe: bool = True) -> str:
    confirmed = result.confirmed_findings()
    unconfirmed = result.unconfirmed_findings()
    actionable = [f for f in confirmed if f.severity != Severity.info]
    color = GRADE_COLOR[result.grade]
    return _env().get_template("rapport.html.j2").render(
        r=result, brand=brand, annexe=annexe,
        grade_text=GRADE_TEXT[result.grade], grade_color=color,
        priorities=actionable[:MAX_PRIORITIES], confirmed=confirmed, unconfirmed=unconfirmed,
        counts=result.counts(), kev_count=sum(1 for f in confirmed if f.kev),
        cve_count=len({c for f in confirmed if f.status == Status.vulnerable for c in f.cves}),
        open_ports=sorted({(s.ip, s.port) for s in result.services}),
        services=sorted(result.services, key=lambda s: (s.ip, s.port)),
        gauge=charts.gauge(result.score, result.grade, color),
        sev_chart=charts.severity_chart(result.findings),
        cat_chart=charts.category_chart(result.findings, tested_categories(result)),
        exposure=charts.exposure_map(result),
    )


def write_pdf(result: ScanResult, path: Path, brand: str = "VigiSurface", annexe: bool = True) -> Path:
    from weasyprint import HTML

    path.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=render_html(result, brand, annexe)).write_pdf(str(path))
    return path


