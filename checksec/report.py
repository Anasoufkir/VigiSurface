"""Rapport HTML autonome (aucune ressource externe) + JSON.

Toutes les données issues du serveur sont échappées : un serveur compromis ne doit pas pouvoir
injecter du code dans le rapport lu par l'analyste.
"""
from __future__ import annotations

import json
from html import escape
from typing import Dict, List

from .privacy import NEVER_SENT, SENT
from .sources import REFERENCES

CAT_FR = {"compromise": "Indicateurs de compromission", "drift": "Écarts par rapport à la référence",
          "patch": "Correctifs installés mais non actifs", "hardening": "Configuration à risque",
          "vuln": "Vulnérabilités (CVE) applicables", "coverage": "Couverture et limites de l'analyse"}
ICON = {"red": "🔴", "orange": "🟠", "green": "🟢", "incomplete": "⚪"}

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2330;--muted:#5d6878;--line:#e3e6eb;--red:#c62828;--red-bg:#fdecea;
--orange:#b45309;--orange-bg:#fff4e0;--green:#2e7d32;--green-bg:#e8f5e9;--blue:#1f5fbf;--code:#f0f2f5;--accent:#1f5fbf}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#11151c;--card:#1a2029;--fg:#e6e9ee;
--muted:#9aa4b2;--line:#2b3340;--red:#ef6b6b;--red-bg:#3a1d1f;--orange:#f0a64a;--orange-bg:#3a2a14;--green:#6cc070;
--green-bg:#18301b;--blue:#7fb0ff;--code:#232a35;--accent:#7fb0ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,
"Segoe UI",Roboto,sans-serif}main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.muted{color:var(--muted)}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:12px 0}
.verdict{border-radius:12px;padding:20px;margin:16px 0;border:2px solid}.verdict h2{border:0;margin:0 0 6px;padding:0;font-size:24px}
.v-red{background:var(--red-bg);border-color:var(--red)}.v-red h2{color:var(--red)}
.v-orange{background:var(--orange-bg);border-color:var(--orange)}.v-orange h2{color:var(--orange)}
.v-green{background:var(--green-bg);border-color:var(--green)}.v-green h2{color:var(--green)}
.v-incomplete{background:var(--card);border-color:var(--muted);border-style:dashed}.v-incomplete h2{color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
.kpi b{display:block;font-size:26px}.kpi span{color:var(--muted);font-size:13px}
.sev{display:inline-block;font-size:12px;font-weight:600;padding:1px 8px;border-radius:999px;border:1px solid;white-space:nowrap}
.s-critical{color:var(--red);border-color:var(--red)}.s-high{color:var(--orange);border-color:var(--orange)}
.s-medium{color:var(--blue);border-color:var(--blue)}.s-low,.s-info{color:var(--muted);border-color:var(--line)}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:8px 0}
summary{cursor:pointer;padding:10px 14px;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
details>div{padding:0 14px 14px}code,pre{background:var(--code);border-radius:6px;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace}
pre{padding:10px;overflow-x:auto;white-space:pre-wrap;word-break:break-all}code{padding:1px 5px;overflow-wrap:anywhere}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px;background:var(--card)}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:var(--muted)}tr:last-child td{border-bottom:0}
.tag{display:inline-block;font-size:11px;padding:0 6px;border-radius:4px;background:var(--code);margin:1px 2px 1px 0}
.tag.kev{background:var(--red);color:#fff}.tag.exp{background:var(--orange);color:#fff}
.reco{border-left:3px solid var(--accent);padding-left:10px;margin-top:8px}
ul.clean{margin:6px 0;padding-left:20px}.accepted{opacity:.75}
.src{font-size:12px;margin-top:6px;color:var(--muted);line-height:1.5}.src a{color:var(--accent)}
.privacy{border-left:4px solid var(--green)}
.banner{background:var(--orange-bg);border:1px dashed var(--orange);padding:8px 12px;border-radius:8px;margin-bottom:12px}
"""


def _e(x) -> str:
    return escape(str(x if x is not None else ""), quote=True)


def _sev(f: Dict) -> str:
    return f'<span class="sev s-{_e(f["severity"])}">{_e(f["severity_fr"])}</span>'


def _finding(f: Dict) -> str:
    att = "".join(f'<span class="tag" title="{_e(n)}">ATT&amp;CK {_e(t)}</span>' for t, n in f["attack_names"].items())
    ev = "".join(f"<li><code>{_e(x)}</code></li>" for x in f["evidence"])
    acc = ""
    if f.get("accepted"):
        a = f["accepted"]
        acc = (f'<p><b>Accepté ({_e(a.get("type"))})</b> — {_e(a.get("justification"))} '
               f'{_e(a.get("statement", ""))} <span class="muted">par {_e(a.get("by") or a.get("author"))}, '
               f'expire {_e(a.get("expires") or "jamais")}</span></p>')
    return (f'<details class="{"accepted" if f.get("accepted") else ""}"><summary>{_sev(f)} <b>{_e(f["title"])}</b> {att}</summary><div>'
            + (f'<p>{_e(f["detail"])}</p>' if f["detail"] else "")
            + (f'<ul class="clean">{ev}</ul>' if ev else "")
            + (f'<p class="reco">{_e(f["recommendation"])}</p>' if f["recommendation"] else "")
            + acc + f'<p class="muted" style="font-size:12px">clé : <code>{_e(f["key"])}</code></p></div></details>')


def _links(x: Dict) -> str:
    """Liens de vérification vers les avis officiels : chaque CVE est traçable jusqu'à sa source."""
    links = x.get("links") or []
    if not links:
        return ""
    a = " · ".join(f'<a href="{_e(l["url"])}" rel="noopener noreferrer" target="_blank">{_e(l["label"])}</a>'
                   for l in links)
    origin = f'avis de la distribution ({_e(x.get("source"))}) via OSV' if x.get("source") else "OSV"
    cvss = f' · CVSS issu de {_e(x["cvss_from"])}' if x.get("cvss_from") else ""
    return (f'<div class="src">Source : {origin}{cvss}<br>Vérifier : {a}</div>')


def _vuln_table(vs: List[Dict]) -> str:
    if not vs:
        return '<p class="muted">Aucune CVE applicable dans les sources consultées.</p>'
    rows = []
    for f in vs:
        x = f["extra"]
        tags = ""
        if x.get("kev"):
            tags += '<span class="tag kev">KEV</span>'
        if x.get("exposed"):
            tags += '<span class="tag exp">exposé</span>'
        if x.get("kernel"):
            tags += '<span class="tag">noyau</span>'
        epss = f'{x["epss"]:.1%}' if x.get("epss") is not None else "—"
        cv = f'{x["cvss"]:.1f}' if x.get("cvss") is not None else _e(x.get("severity_label") or "—")
        rows.append(
            f'<tr class="{"accepted" if f.get("accepted") else ""}"><td><b>{_e(x["priority"])}</b></td>'
            f'<td><b>{_e(x["cve"])}</b><br><span class="muted" style="font-size:12px">{_e((f["detail"] or "")[:140])}</span>'
            + _links(x) + '</td>'
            f'<td>{_e(x["package"])}<br><code>{_e(x["version"])}</code></td>'
            f'<td>{"<code>" + _e(x["fixed"]) + "</code>" if x.get("fixed") else "<i>aucun</i>"}</td>'
            f'<td>{cv}</td><td>{epss}</td><td>{tags}<br><span class="muted" style="font-size:12px">{_e(x["priority_reason"])}</span>'
            + (f'<br><b>VEX/accepté :</b> {_e(f["accepted"].get("justification") or f["accepted"].get("status"))}' if f.get("accepted") else "")
            + "</td></tr>")
    return ('<div class="table-wrap"><table><thead><tr><th>Prio.</th><th>CVE</th><th>Paquet / version</th>'
            '<th>Corrigé en</th><th>CVSS</th><th>EPSS</th><th>Contexte</th></tr></thead><tbody>'
            + "".join(rows) + "</tbody></table></div>")


def render_html(r: Dict, demo: bool = False) -> str:
    fs = r["findings"]
    by = lambda c: [f for f in fs if f["category"] == c and not f.get("accepted")]  # noqa: E731
    c = r["counts"]
    v = r["verdict"]
    comp = r["completeness"]
    k = r["kernel"]

    parts = [f'<!doctype html><html lang="fr"><head><meta charset="utf-8">'
             f'<meta name="viewport" content="width=device-width,initial-scale=1">'
             f'<meta name="referrer" content="no-referrer"><title>check_sec — {_e(r["host"])}</title><style>{CSS}</style></head><body><main>']
    if demo:
        parts.append('<div class="banner"><b>Données de démonstration</b> — serveur fictif, CVE fictives '
                     '(CVE-2099-*). Aucune donnée réelle.</div>')
    parts.append(f'<h1>Audit de sécurité — {_e(r["host"])}</h1>'
                 f'<div class="muted">{_e(r["os"]["pretty"])} · noyau {_e(k["running"])} · '
                 f'{r["packages_count"]} paquets · collecte {_e(r["collection"]["collected_at"])} · '
                 f'analyse {_e(r["analyzed_at"])}</div>')

    # ---- verdict
    claim = ""
    if v == "green":
        srcs = ", ".join(f'{s["name"]} ({s["data_as_of"] or "?"})' for s in r["sources"] if s["available"])
        claim = (f'<p><b>Affirmation vérifiable :</b> aucune CVE connue applicable aux {r["packages_count"]} paquets '
                 f'inventoriés selon {_e(srcs)} ; collecte <code>{_e(r["collection"]["sha256"][:16])}…</code>.</p>')
    gap = ""
    if not comp["complete"]:
        gap = ('<p><b>⚠ Couverture incomplète :</b> ' + _e(" ; ".join(comp["blocking_gaps"]))
               + ".</p>")
    parts.append(f'<section class="verdict v-{v}"><h2>{ICON[v]} {_e(r["verdict_label"])}</h2>'
                 f'<p>{_e(r["verdict_text"])}</p>{claim}{gap}</section>')

    parts.append('<div class="grid">'
                 f'<div class="kpi"><b>{c["compromise"]}</b><span>indicateurs de compromission</span></div>'
                 f'<div class="kpi"><b>{c["drift"]}</b><span>écarts / référence</span></div>'
                 f'<div class="kpi"><b>{c["vuln_by_priority"]["P1"]}</b><span>CVE priorité 1</span></div>'
                 f'<div class="kpi"><b>{c["vuln"]}</b><span>CVE applicables (dont {c["kev"]} KEV)</span></div>'
                 f'<div class="kpi"><b>{c["patch"]}</b><span>correctifs non actifs</span></div>'
                 f'<div class="kpi"><b>{c["hardening"]}</b><span>configurations à risque</span></div>'
                 '</div>')

    # ---- sections
    for cat in ("compromise", "drift", "patch"):
        items = by(cat)
        if items:
            parts.append(f'<h2>{CAT_FR[cat]} ({len(items)})</h2>' + "".join(_finding(f) for f in items))

    vs = [f for f in fs if f["category"] == "vuln"]
    vs.sort(key=lambda f: (f["extra"]["priority"], -(f["extra"].get("epss") or 0), -(f["extra"].get("cvss") or 0)))
    active = [f for f in vs if not f.get("accepted")]
    parts.append(f'<h2>{CAT_FR["vuln"]} ({len(active)})</h2>')
    parts.append(f'<p class="muted">Source de correspondance : {_e(r["vuln_stats"].get("ecosystem_note"))}. '
                 f'{r["vuln_stats"].get("packages_queried", 0)} paquets interrogés, '
                 f'{r["vuln_stats"].get("advisories", 0)} avis trouvés.</p>')
    parts.append(_vuln_table(active))
    if r["vendor_updates"]:
        sec = [u for u in r["vendor_updates"] if u["security"]]
        parts.append(f'<details><summary><b>Mises à jour de sécurité proposées par l\'éditeur sur le serveur : '
                     f'{len(sec)}</b> <span class="muted">({len(r["vendor_updates"])} au total)</span></summary><div>'
                     '<div class="table-wrap"><table><thead><tr><th>Paquet</th><th>Installé</th><th>Disponible</th>'
                     '<th>Origine</th></tr></thead><tbody>'
                     + "".join(f'<tr><td>{_e(u["package"])}</td><td><code>{_e(u["installed"])}</code></td>'
                               f'<td><code>{_e(u["candidate"])}</code></td><td>{_e(u["origin"])}</td></tr>'
                               for u in (sec or r["vendor_updates"])[:200])
                     + '</tbody></table></div></div></details>')

    hd = by("hardening")
    if hd:
        parts.append(f'<h2>{CAT_FR["hardening"]} ({len(hd)})</h2>' + "".join(_finding(f) for f in hd))

    acc = [f for f in fs if f.get("accepted")]
    if acc:
        parts.append(f'<h2>Exceptions appliquées — VEX et risques acceptés ({len(acc)})</h2>'
                     + "".join(_finding(f) for f in acc))
    if r["exception_warnings"]:
        parts.append('<div class="card"><b>Exceptions ignorées ou expirées</b><ul class="clean">'
                     + "".join(f"<li>{_e(w)}</li>" for w in r["exception_warnings"]) + "</ul></div>")

    cov = by("coverage")
    parts.append(f'<h2>{CAT_FR["coverage"]}</h2>'
                 '<div class="card"><b>Ce que cette analyse ne peut PAS garantir</b><ul class="clean">'
                 '<li>Les vulnérabilités non publiées (0-day) et les avis pas encore intégrés aux sources.</li>'
                 '<li>La collecte SSH utilise les commandes du serveur : un rootkit noyau peut falsifier leurs '
                 'résultats. En cas de doute, analyser une copie du disque hors ligne.</li>'
                 '<li>La présence d\'une CVE ne prouve pas son exploitabilité (configuration, modules non chargés) '
                 '— d\'où la priorisation et les déclarations VEX.</li></ul></div>'
                 + "".join(_finding(f) for f in cov))

    # ---- traçabilité
    parts.append('<h2>Sources et traçabilité</h2><p class="muted">Chaque résultat repose sur des sources publiques '
                 'identifiées et datées ; chaque CVE ci-dessus renvoie vers son avis officiel.</p>'
                 '<div class="table-wrap"><table><thead><tr><th>Source</th><th>Publiée par</th><th>Utilisée pour</th>'
                 '<th>Données au</th><th>Mode</th></tr></thead><tbody>'
                 + "".join(f'<tr><td><b>{_e(s["name"])}</b><br><a href="{_e(s.get("url", ""))}" rel="noopener noreferrer" '
                           f'target="_blank" style="font-size:12px">{_e(s.get("url", ""))}</a></td>'
                           f'<td>{_e(s.get("publisher", ""))}</td><td style="font-size:13px">{_e(s.get("role", ""))}</td>'
                           f'<td>{_e(s["data_as_of"] or "—")}</td><td>{_e(", ".join(s["modes"]))}'
                           + (f'<br><span class="muted" style="font-size:12px">{_e("; ".join(s["errors"]))}</span>'
                              if s["errors"] else "") + '</td></tr>'
                           for s in r["sources"])
                 + '</tbody></table></div>'
                 '<details><summary><b>Référentiels utilisés</b></summary><div><ul class="clean">'
                 + "".join(f'<li><b>{_e(ref["name"])}</b> — {_e(ref["publisher"])} : {_e(ref["role"])}</li>'
                           for ref in REFERENCES)
                 + '</ul></div></details>')
    parts.append('<div class="card privacy"><b>Confidentialité</b><ul class="clean">'
                 '<li>Ce rapport est produit et conservé <b>uniquement sur le bastion</b>, lisible par le seul compte '
                 'qui a lancé l\'audit (fichiers 0600). Il ne contient aucune ressource externe et n\'est publié nulle part.</li>'
                 + "".join(f'<li>Envoyé à <b>{_e(n)}</b> : {_e(w)}.</li>' for n, w in SENT)
                 + f'<li><b>Jamais transmis</b> : {_e(NEVER_SENT)}.</li>'
                 '<li>Mode <code>--offline</code> : aucune requête vers l\'extérieur.</li></ul></div>')
    col = r["collection"]
    b = r["baseline"]
    parts.append('<div class="card"><ul class="clean">'
                 f'<li>Empreinte SHA-256 de la collecte : <code>{_e(col["sha256"])}</code></li>'
                 f'<li>Collecteur v{_e(col["collector_version"])} · analyseur v{_e(r["analyzer_version"])} · '
                 f'collecte {"complète" if col["complete"] else "INCOMPLÈTE"} · '
                 f'{"root" if col["as_root"] else "sans root"}</li>'
                 + (f'<li>Référence du {_e(b["created_at"])} (collecte <code>{_e((b["collection_sha256"] or "")[:16])}…</code>)</li>'
                    if b["used"] else "<li>Aucune référence utilisée</li>")
                 + '</ul></div>')
    parts.append('<h2>Règles de priorisation</h2><div class="table-wrap"><table><tbody>'
                 + "".join(f"<tr><td><b>{_e(p)}</b></td><td>{_e(t)}</td></tr>" for p, t in r["priority_rules"])
                 + '</tbody></table></div><p class="muted">Règles transparentes et reproductibles : KEV = '
                   'exploitation constatée ; EPSS = probabilité d\'exploitation sous 30 jours ; exposition = '
                   'processus du paquet à l\'écoute hors localhost.</p>')
    parts.append("</main></body></html>")
    return "".join(parts)


def to_json(r: Dict) -> str:
    return json.dumps({k: v for k, v in r.items() if not k.startswith("_")}, indent=2, ensure_ascii=False,
                      default=list)
