"""Vue consolidée du périmètre : inventaire déclaré × derniers rapports d'audit.

Répond aux questions de pilotage :
  * couverture  — quels serveurs de l'inventaire sont audités, jamais audités, ou audités trop anciennement ?
  * shadow IT   — quels serveurs audités ne figurent pas dans l'inventaire ?
  * exposition  — quels services écoutent hors localhost, sur quels serveurs (matrice port × serveurs) ?
  * accès       — qui détient une clé SSH, une règle sudo ou l'UID 0, et sur quels serveurs ?
  * risque      — verdicts, CVE P1 / KEV, indicateurs de compromission, par zone et criticité.
"""
from __future__ import annotations

import csv
import glob
import io
import json
import os
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import privacy
from .report import CSS, _e

INVENTORY_FIELDS = ["hote", "adresse", "zone", "criticite", "proprietaire", "role", "utilisateur", "port"]
CRIT_ORDER = {"critique": 0, "haute": 1, "élevée": 1, "moyenne": 2, "basse": 3, "faible": 3}
STATUS_ORDER = {"red": 0, "never": 1, "stale": 2, "incomplete": 3, "orange": 4, "unlisted": 5, "green": 6}
STATUS_LABEL = {"red": "🔴 Écart suspect", "orange": "🟠 À corriger", "green": "🟢 Conforme",
                "incomplete": "⚪ Non concluant", "never": "⛔ Jamais audité", "stale": "⌛ Audit périmé",
                "unlisted": "❓ Hors inventaire"}


# ------------------------------------------------------------- inventaire --
def load_inventory(path: str) -> List[Dict[str, str]]:
    """CSV (séparateur ; ou ,) — colonnes : hote, adresse, zone, criticite, proprietaire, role, utilisateur, port."""
    with open(path, "r", encoding="utf-8-sig") as fh:
        text = fh.read()
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if not lines:
        return []
    delim = ";" if lines[0].count(";") >= lines[0].count(",") else ","
    rows = []
    for r in csv.DictReader(io.StringIO("\n".join(lines)), delimiter=delim):
        row = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
        if row.get("hote"):
            rows.append({f: row.get(f, "") for f in INVENTORY_FIELDS})
    return rows


# ---------------------------------------------------------------- rapports --
def latest_reports(reports_dir: str) -> Dict[str, Dict]:
    """Dernier rapport JSON par hôte (les SBOM sont ignorés)."""
    latest: Dict[str, Dict] = {}
    for path in glob.glob(os.path.join(reports_dir, "**", "*.json"), recursive=True):
        if path.endswith(".sbom.cdx.json"):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                r = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(r, dict) or "verdict" not in r or "host" not in r:
            continue
        r["_path"] = path
        cur = latest.get(r["host"])
        if cur is None or r.get("analyzed_at", "") > cur.get("analyzed_at", ""):
            latest[r["host"]] = r
    return latest


def _age_days(ts: Optional[str], now: datetime) -> Optional[float]:
    if not ts:
        return None
    try:
        d = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return max(0.0, (now - d).total_seconds() / 86400)   # horloges décalées : jamais négatif


# ------------------------------------------------------------ consolidation --
def build(inventory: List[Dict[str, str]], reports: Dict[str, Dict], max_age_days: float = 8,
          now: Optional[datetime] = None) -> Dict:
    now = now or datetime.now(timezone.utc)
    inv_by_host = {i["hote"]: i for i in inventory}
    hosts = list(inv_by_host) + sorted(h for h in reports if h not in inv_by_host)
    rows = []
    for h in hosts:
        inv = inv_by_host.get(h) or dict({f: "" for f in INVENTORY_FIELDS}, hote=h)
        r = reports.get(h)
        row = {"host": h, "inventory": inv, "listed": h in inv_by_host, "report": None}
        if r is None:
            row["status"] = "never"
        else:
            age = _age_days(r.get("collection", {}).get("collected_at") or r.get("analyzed_at"), now)
            c = r.get("counts", {})
            row.update({
                "report": r["_path"], "verdict": r["verdict"], "age_days": age,
                "analyzed_at": r.get("analyzed_at"), "os": (r.get("os") or {}).get("pretty", ""),
                "kernel": (r.get("kernel") or {}).get("running", ""),
                "p1": c.get("vuln_by_priority", {}).get("P1", 0), "p2": c.get("vuln_by_priority", {}).get("P2", 0),
                "vulns": c.get("vuln", 0), "kev": c.get("kev", 0), "compromise": c.get("compromise", 0),
                "drift": c.get("drift", 0), "patch": c.get("patch", 0),
                "complete": (r.get("completeness") or {}).get("complete", False),
                "baseline": (r.get("baseline") or {}).get("used", False),
                "exposure": [e for e in r.get("exposure", []) if e.get("public")],
                "access": r.get("access", {}),
            })
            if r["verdict"] == "red":
                row["status"] = "red"
            elif age is not None and age > max_age_days:
                row["status"] = "stale"
            elif not row["listed"]:
                row["status"] = "unlisted"
            else:
                row["status"] = r["verdict"]
        rows.append(row)

    rows.sort(key=lambda x: (STATUS_ORDER[x["status"]],
                             CRIT_ORDER.get(x["inventory"].get("criticite", "").lower(), 9), x["host"]))

    # Matrice d'exposition : (proto, port, service) -> serveurs
    exposure: Dict[str, Dict] = {}
    for row in rows:
        for e in row.get("exposure", []):
            k = f'{e["proto"]}/{e["port"]}'
            ent = exposure.setdefault(k, {"proto": e["proto"], "port": e["port"], "services": set(), "hosts": set()})
            ent["services"].add(e.get("process") or e.get("exe") or "?")
            ent["hosts"].add(row["host"])
    exposure_list = sorted(({"proto": v["proto"], "port": v["port"], "services": sorted(v["services"]),
                             "hosts": sorted(v["hosts"])} for v in exposure.values()),
                           key=lambda x: (int(x["port"]) if x["port"].isdigit() else 99999, x["proto"]))

    # Matrice des accès : identité -> {serveur: droits}
    access: Dict[str, Dict[str, List[str]]] = {}
    for row in rows:
        a = row.get("access") or {}
        h = row["host"]
        for u in a.get("uid0", []):
            access.setdefault(u, {}).setdefault(h, []).append("UID 0")
        for k in a.get("ssh_keys", []):
            access.setdefault(k["user"], {}).setdefault(h, []).append(f'clé SSH {k["fingerprint"][:20]}…')
        for path, rules in (a.get("sudo_rules") or {}).items():
            for rule in rules:
                who = rule.split()[0] if rule.split() else "?"
                access.setdefault(who, {}).setdefault(h, []).append(
                    "sudo NOPASSWD" if "NOPASSWD" in rule else "sudo")
        for g, members in (a.get("priv_groups") or {}).items():
            for m in members:
                access.setdefault(m, {}).setdefault(h, []).append(f"groupe {g}")
    access_list = sorted(({"identity": u, "hosts": {h: sorted(set(v)) for h, v in hs.items()}}
                          for u, hs in access.items()), key=lambda x: (-len(x["hosts"]), x["identity"]))

    listed = [r for r in rows if r["listed"]]
    covered = [r for r in listed if r["status"] not in ("never", "stale")]
    kpi = {
        "inventoried": len(listed),
        "covered": len(covered),
        "coverage_pct": round(100 * len(covered) / len(listed)) if listed else 0,
        "never": sum(1 for r in rows if r["status"] == "never"),
        "stale": sum(1 for r in rows if r["status"] == "stale"),
        "unlisted": sum(1 for r in rows if not r["listed"]),
        "red": sum(1 for r in rows if r.get("verdict") == "red"),
        "orange": sum(1 for r in rows if r.get("verdict") == "orange"),
        "green": sum(1 for r in rows if r.get("verdict") == "green"),
        "incomplete": sum(1 for r in rows if r.get("verdict") == "incomplete"),
        "p1": sum(r.get("p1", 0) for r in rows),
        "kev": sum(r.get("kev", 0) for r in rows),
        "exposed_services": sum(len(r.get("exposure", [])) for r in rows),
        "no_baseline": sum(1 for r in rows if r.get("report") and not r.get("baseline")),
    }
    return {"generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "max_age_days": max_age_days,
            "kpi": kpi, "hosts": rows, "exposure": exposure_list, "access": access_list}


# ------------------------------------------------------------------- sorties --
def to_csv(p: Dict) -> str:
    out = io.StringIO()
    w = csv.writer(out, delimiter=";")
    w.writerow(["hote", "statut", "zone", "criticite", "proprietaire", "role", "dernier_audit", "age_jours",
                "cve_p1", "cve_kev", "cve_total", "indicateurs_compromission", "ecarts", "correctifs_inactifs",
                "services_exposes", "reference", "couverture_complete", "rapport"])
    for r in p["hosts"]:
        i = r["inventory"]
        w.writerow([r["host"], STATUS_LABEL[r["status"]].split(" ", 1)[1], i.get("zone"), i.get("criticite"),
                    i.get("proprietaire"), i.get("role"), r.get("analyzed_at", ""),
                    f'{r["age_days"]:.1f}' if r.get("age_days") is not None else "",
                    r.get("p1", ""), r.get("kev", ""), r.get("vulns", ""), r.get("compromise", ""), r.get("drift", ""),
                    r.get("patch", ""), " ".join(f'{e["proto"]}/{e["port"]}' for e in r.get("exposure", [])),
                    "oui" if r.get("baseline") else ("non" if r.get("report") else ""),
                    "oui" if r.get("complete") else ("non" if r.get("report") else ""),
                    r.get("report") or ""])
    return out.getvalue()


def to_html(p: Dict, out_dir: str) -> str:
    k = p["kpi"]

    def link(r):
        if not r.get("report"):
            return "—"
        html_path = r["report"][:-len(".json")] + ".html"
        rel = os.path.relpath(html_path, out_dir).replace(os.sep, "/")
        return f'<a href="{_e(rel)}">rapport</a>'

    rows = []
    for r in p["hosts"]:
        i = r["inventory"]
        expo = " ".join(f'<span class="tag">{_e(e["proto"])}/{_e(e["port"])} {_e(e.get("process", ""))}</span>'
                        for e in r.get("exposure", []))
        age = f'{r["age_days"]:.0f} j' if r.get("age_days") is not None else "—"
        risk = ""
        if r.get("report"):
            risk = (f'P1 <b>{r["p1"]}</b> · KEV <b>{r["kev"]}</b> · CVE {r["vulns"]}'
                    f'<br>compromission <b>{r["compromise"]}</b> · écarts {r["drift"]} · correctifs inactifs {r["patch"]}')
            if not r.get("baseline"):
                risk += '<br><span class="muted">sans référence</span>'
        rows.append(
            f'<tr><td><b>{_e(r["host"])}</b><br><span class="muted" style="font-size:12px">{_e(i.get("role"))}'
            f'{" · " + _e(r.get("os")) if r.get("os") else ""}</span></td>'
            f'<td>{_e(STATUS_LABEL[r["status"]])}</td>'
            f'<td>{_e(i.get("zone") or "—")}<br><span class="muted" style="font-size:12px">{_e(i.get("criticite"))}</span></td>'
            f'<td>{_e(i.get("proprietaire") or "—")}</td><td>{age}</td><td style="font-size:13px">{risk}</td>'
            f'<td>{expo or "—"}</td><td>{link(r)}</td></tr>')

    expo_rows = "".join(
        f'<tr><td><b>{_e(e["proto"])}/{_e(e["port"])}</b></td><td>{_e(", ".join(e["services"]))}</td>'
        f'<td>{len(e["hosts"])}</td><td>{_e(", ".join(e["hosts"]))}</td></tr>' for e in p["exposure"])
    acc_rows = "".join(
        f'<tr><td><b>{_e(a["identity"])}</b></td><td>{len(a["hosts"])}</td><td>'
        + "<br>".join(f'{_e(h)} : {_e(", ".join(v))}' for h, v in sorted(a["hosts"].items()))
        + "</td></tr>" for a in p["access"])

    return (f'<!doctype html><html lang="fr"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">'
            f'<title>Périmètre check_sec</title>'
            f'<style>{CSS}</style></head><body><main>'
            f'<h1>Périmètre de sécurité</h1><div class="muted">Généré le {_e(p["generated_at"])} · '
            f'audit considéré périmé au-delà de {p["max_age_days"]:g} jours</div>'
            '<div class="grid" style="margin-top:16px">'
            f'<div class="kpi"><b>{k["coverage_pct"]} %</b><span>couverture ({k["covered"]}/{k["inventoried"]} inventoriés)</span></div>'
            f'<div class="kpi"><b>{k["red"]}</b><span>🔴 écart suspect</span></div>'
            f'<div class="kpi"><b>{k["p1"]}</b><span>CVE priorité 1 (dont {k["kev"]} KEV)</span></div>'
            f'<div class="kpi"><b>{k["never"] + k["stale"]}</b><span>jamais audités / audits périmés</span></div>'
            f'<div class="kpi"><b>{k["unlisted"]}</b><span>hors inventaire</span></div>'
            f'<div class="kpi"><b>{k["exposed_services"]}</b><span>services exposés</span></div>'
            '</div>'
            '<h2>Serveurs</h2><div class="table-wrap"><table><thead><tr><th>Serveur</th><th>Statut</th><th>Zone</th>'
            '<th>Propriétaire</th><th>Âge</th><th>Risque</th><th>Exposé</th><th></th></tr></thead><tbody>'
            + "".join(rows) + '</tbody></table></div>'
            '<h2>Matrice d\'exposition</h2><p class="muted">Services à l\'écoute hors localhost. Toute ligne '
            'inattendue doit être justifiée (flux autorisé) ou fermée.</p>'
            '<div class="table-wrap"><table><thead><tr><th>Port</th><th>Service</th><th>Nb</th><th>Serveurs</th>'
            '</tr></thead><tbody>' + (expo_rows or '<tr><td colspan="4">Aucun</td></tr>') + '</tbody></table></div>'
            '<h2>Matrice des accès</h2><p class="muted">Identités disposant d\'un accès SSH par clé, de droits sudo, '
            'd\'un groupe privilégié ou de l\'UID 0. Une même identité présente partout = rayon d\'impact maximal '
            'si elle est compromise.</p>'
            '<div class="table-wrap"><table><thead><tr><th>Identité</th><th>Serveurs</th><th>Droits</th></tr></thead>'
            '<tbody>' + (acc_rows or '<tr><td colspan="3">Aucun</td></tr>') + '</tbody></table></div>'
            '<h2>Légende</h2><div class="card"><ul class="clean">'
            '<li><b>Jamais audité</b> : présent dans l\'inventaire, aucun rapport. <b>Audit périmé</b> : dernier '
            'audit plus ancien que le seuil.</li>'
            '<li><b>Hors inventaire</b> : audité mais non déclaré — à rattacher à un propriétaire ou à décommissionner.</li>'
            '<li>Les serveurs sont triés par urgence, puis par criticité déclarée.</li></ul></div>'
            '<div class="card privacy"><b>Confidentialité</b> — vue produite et conservée uniquement sur le bastion, '
            'lisible par le seul compte qui l\'a générée (fichiers 0600). Elle liste des comptes, des ports et des '
            'faiblesses : ne pas la publier ni la stocker sur un partage ouvert.</div>'
            '</main></body></html>')


def write(p: Dict, out_dir: str) -> str:
    privacy.private_dir(out_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = os.path.join(out_dir, f"perimetre-{stamp}")
    privacy.write_private(base + ".html", to_html(p, out_dir))
    privacy.write_private(base + ".csv", to_csv(p), encoding="utf-8-sig", newline="")   # BOM : ouverture dans Excel
    privacy.write_private(base + ".json", json.dumps(p, indent=2, ensure_ascii=False, default=list))
    return base
