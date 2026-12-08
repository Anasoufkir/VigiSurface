from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from .models import Mode, ScanResult, Severity, Status

MAX_PRIORITIES = 5
MAX_TABLE = 12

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


def render_html(result: ScanResult, brand: str = "VigiSurface", annexe: bool = True) -> str:
    findings = result.sorted_findings()
    actionable = [f for f in findings if f.severity != Severity.info]
    table = findings[:MAX_TABLE]
    return _env().get_template("rapport.html.j2").render(
        r=result, brand=brand,
        grade_text=GRADE_TEXT[result.grade], grade_color=GRADE_COLOR[result.grade],
        priorities=actionable[:MAX_PRIORITIES], table=table,
        hidden=len(findings) - len(table), counts=result.counts(),
        open_ports=sorted({(s.ip, s.port) for s in result.services}),
        annexe=annexe, all_findings=findings,
        services=sorted(result.services, key=lambda s: (s.ip, s.port)),
    )


def write_pdf(result: ScanResult, path: Path, brand: str = "VigiSurface", annexe: bool = True) -> Path:
    from weasyprint import HTML

    path.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=render_html(result, brand, annexe)).write_pdf(str(path))
    return path


