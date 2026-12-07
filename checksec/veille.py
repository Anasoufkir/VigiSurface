"""Veille quotidienne : ne signaler que ce qui est NOUVEAU depuis la veille.

Sans se reconnecter aux serveurs : la dernière collecte de chaque serveur est réanalysée avec les sources du jour
(OSV, CISA KEV, FIRST EPSS). Les résultats sont comparés à l'état précédent, et seuls les changements sont notifiés :

  * nouvelle CVE applicable à un serveur ;
  * CVE déjà connue qui entre dans le catalogue KEV (exploitation constatée) ;
  * priorité relevée (ex. P3 → P1) ou probabilité d'exploitation EPSS en forte hausse ;
  * CVE disparue (corrigée depuis le dernier audit) ;
  * nouvelle faille exploitée (KEV) sur un produit de la liste de surveillance, même absent des serveurs ;
  * sources injoignables ou audits trop anciens : le silence ne doit jamais être pris pour « tout va bien ».

Notifications gratuites : e-mail (n'importe quel serveur SMTP) ou webhook Slack / Discord / Teams / JSON.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import smtplib
import ssl
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Callable, Dict, List, Optional

from . import engine, privacy
from .collection import load
from .feeds import Feeds

PRIO_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
EPSS_JUMP = 0.10          # hausse absolue d'EPSS considérée comme significative
STALE_DAYS = 8


# ------------------------------------------------------------------ collectes --
def latest_collections(reports_dir: str) -> Dict[str, str]:
    """Dernière collecte brute par hôte (nom de fichier : HOTE-AAAAMMJJTHHMMSSZ.collect.txt)."""
    latest: Dict[str, tuple] = {}
    for path in glob.glob(os.path.join(reports_dir, "*.collect.txt")):
        m = re.match(r"^(.*)-(\d{8}T\d{6}Z)\.collect\.txt$", os.path.basename(path))
        if not m:
            continue
        host, stamp = m.group(1), m.group(2)
        if host not in latest or stamp > latest[host][0]:
            latest[host] = (stamp, path)
    return {h: v[1] for h, v in sorted(latest.items())}


def load_watchlist(path: Optional[str]) -> List[str]:
    if not path:
        return []
    with open(path, "r", encoding="utf-8-sig") as fh:
        return [l.strip().lower() for l in fh if l.strip() and not l.lstrip().startswith("#")]


def _age_days(ts: Optional[str], now: datetime) -> Optional[float]:
    try:
        d = datetime.strptime(ts or "", "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return max(0.0, (now - d).total_seconds() / 86400)


# --------------------------------------------------------------------- analyse --
def run(reports_dir: str, feeds: Feeds, state_path: str, baseline_dir: str = "baselines",
        vex_path: Optional[str] = None, accept_path: Optional[str] = None, watchlist: Optional[List[str]] = None,
        now: Optional[datetime] = None, write_report: Optional[Callable] = None) -> Dict:
    now = now or datetime.now(timezone.utc)
    watchlist = watchlist or []
    old = _load_state(state_path)
    first_run = old is None
    old = old or {"hosts": {}, "kev_seen": []}

    current_hosts: Dict[str, Dict] = {}
    events: List[Dict] = []
    problems: List[str] = []
    reports: Dict[str, str] = {}

    collections = latest_collections(reports_dir)
    if not collections:
        problems.append(f"Aucune collecte trouvée dans {reports_dir} : lancer d'abord checksec scan / scan-all.")

    for safe_host, path in collections.items():
        col = load(path)
        host = col.hostname
        age = _age_days(col.meta.get("collected_at"), now)
        if age is not None and age > STALE_DAYS:
            problems.append(f"{host} : dernière collecte vieille de {age:.0f} jours — relancer scan-all "
                            "(la veille ne voit que les paquets de cette collecte).")
        bpath = os.path.join(baseline_dir, safe_host + ".json")
        r = engine.run(col, feeds, baseline_path=bpath if os.path.exists(bpath) else None,
                       vex_path=vex_path, accept_path=accept_path)
        if write_report:
            reports[host] = write_report(r, col) + ".html"
        cur: Dict[str, Dict] = {}
        for f in r["findings"]:
            if f["category"] != "vuln" or f.get("accepted"):
                continue
            x = f["extra"]
            link = next((l["url"] for l in x.get("links", []) if l.get("kind") == "avis"), "")
            cur[f'{x["package"]}|{x["cve"]}'] = {
                "cve": x["cve"], "package": x["package"], "version": x["version"], "fixed": x.get("fixed"),
                "priority": x["priority"], "reason": x["priority_reason"], "kev": bool(x.get("kev")),
                "epss": x.get("epss"), "exposed": bool(x.get("exposed")), "summary": (f.get("detail") or "")[:160],
                "link": link}
        current_hosts[host] = cur
        prev = old["hosts"].get(host)
        if prev is None:
            if not first_run:
                events.append({"type": "new_host", "host": host, "count": len(cur),
                               "p1": sum(1 for v in cur.values() if v["priority"] == "P1")})
            continue
        for k, v in cur.items():
            p = prev.get(k)
            if p is None:
                events.append({"type": "new", "host": host, **v})
                continue
            if v["kev"] and not p.get("kev"):
                events.append({"type": "now_kev", "host": host, **v})
            elif PRIO_RANK[v["priority"]] < PRIO_RANK.get(p.get("priority"), 4):
                events.append({"type": "priority_up", "host": host, "from": p.get("priority"), **v})
            elif (v.get("epss") or 0) - (p.get("epss") or 0) >= EPSS_JUMP:
                events.append({"type": "epss_up", "host": host, "epss_from": p.get("epss"), **v})
        for k, p in prev.items():
            if k not in cur:
                events.append({"type": "resolved", "host": host, **p})

    for s in feeds.sources_report():
        if not s["available"]:
            problems.append(f"Source {s['name']} injoignable ({'; '.join(s['errors'])[:160]}) : "
                            "la veille du jour est incomplète.")

    # Produits surveillés : nouvelles entrées KEV, même pour des logiciels absents des serveurs
    kev = feeds.kev() or {}
    kev_seen = set(old.get("kev_seen", []))
    if kev and not first_run and watchlist:
        for cve, e in sorted(kev.items()):
            if cve in kev_seen:
                continue
            hay = " ".join(str(e.get(k) or "") for k in ("vendor", "product", "name")).lower()
            hit = next((w for w in watchlist if w in hay), None)
            if hit:
                events.append({"type": "watch_kev", "cve": cve, "keyword": hit, "vendor": e.get("vendor"),
                               "product": e.get("product"), "name": e.get("name"), "date": e.get("dateAdded"),
                               "link": f"https://nvd.nist.gov/vuln/detail/{cve}"})
    if kev:
        kev_seen |= set(kev)

    # L'état n'est enregistré que sur une analyse complète : sinon, demain, tout apparaîtrait « nouveau »
    # (ou des failles sembleraient « résolues » à tort).
    sources_ok = all(s["available"] for s in feeds.sources_report())
    if sources_ok and collections:
        _save_state(state_path, {"updated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "hosts": current_hosts,
                                 "kev_seen": sorted(kev_seen)})

    urgent = [e for e in events if e["type"] in ("now_kev", "watch_kev")
              or (e["type"] in ("new", "priority_up") and e.get("priority") == "P1")]
    summary = {
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "first_run": first_run,
        "hosts": {h: {"cves": len(v), "p1": sum(1 for x in v.values() if x["priority"] == "P1"),
                      "kev": sum(1 for x in v.values() if x["kev"])} for h, v in current_hosts.items()},
        "events": events, "urgent": len(urgent), "problems": problems, "reports": reports,
        "sources": feeds.sources_report(),
    }
    return summary


def _load_state(path: str) -> Optional[Dict]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _save_state(path: str, state: Dict) -> None:
    privacy.write_private(path, json.dumps(state, indent=1, ensure_ascii=False))


def should_notify(s: Dict, always: bool = False, urgent_only: bool = False) -> bool:
    """Envoyer une notification ? Les problèmes et la première exécution sont toujours signalés."""
    if always or s["first_run"] or s["problems"]:
        return True
    return bool(s["urgent"]) if urgent_only else bool(s["events"])


def exit_code(s: Dict) -> int:
    if s["problems"] and not s["events"]:
        return 3
    if s["urgent"]:
        return 2
    return 1 if any(e["type"] != "resolved" for e in s["events"]) else 0


# ------------------------------------------------------------------- message --
def _alias(host: str, mask: bool) -> str:
    return "serveur-" + hashlib.sha256(host.encode()).hexdigest()[:6] if mask else host


LABEL = {"new": "NOUVELLE", "now_kev": "DEVENUE EXPLOITÉE (KEV)", "priority_up": "PRIORITÉ RELEVÉE",
         "epss_up": "EPSS EN HAUSSE", "resolved": "RÉSOLUE", "watch_kev": "PRODUIT SURVEILLÉ — EXPLOITÉE (KEV)",
         "new_host": "NOUVEAU SERVEUR SUIVI"}
ORDER = ["now_kev", "watch_kev", "new", "priority_up", "epss_up", "new_host", "resolved"]


def render_text(s: Dict, mask_hosts: bool = False) -> str:
    """Résumé lisible (e-mail, messagerie, fichier). mask_hosts remplace les noms de serveurs par un alias."""
    L: List[str] = []
    ev = sorted(s["events"], key=lambda e: (ORDER.index(e["type"]), PRIO_RANK.get(e.get("priority"), 5)))
    head = "check_sec — veille du " + s["generated_at"][:10]
    if s["first_run"] and s["problems"]:
        L += [head, "", "Première exécution impossible à terminer : l'état initial n'est pas enregistré "
              "(voir ci-dessous). Elle sera retentée à la prochaine exécution.", ""]
    elif s["first_run"]:
        L += [head, "", "Première exécution : état initial enregistré. Les prochains messages ne signaleront "
              "que les changements.", ""]
        for h, v in s["hosts"].items():
            L.append(f"• {_alias(h, mask_hosts)} : {v['cves']} CVE applicables, dont {v['p1']} P1 et {v['kev']} KEV")
    elif not ev:
        L += [head, "", "Aucun changement depuis la veille."]
    else:
        L += [f"{head} — {len(ev)} changement(s), dont {s['urgent']} urgent(s)", ""]
        for e in ev:
            t = LABEL[e["type"]]
            if e["type"] == "watch_kev":
                L.append(f"[{t}] {e['cve']} — {e.get('vendor')} {e.get('product')} : {e.get('name')}")
                L.append(f"    mot surveillé : « {e['keyword']} » · ajoutée au catalogue CISA KEV le {e.get('date')}")
            elif e["type"] == "new_host":
                L.append(f"[{t}] {_alias(e['host'], mask_hosts)} : {e['count']} CVE, dont {e['p1']} P1")
                continue
            else:
                L.append(f"[{t}] {_alias(e['host'], mask_hosts)} · {e['cve']} · {e['package']} {e['version']}"
                         f" · {e['priority']}" + (" · KEV" if e.get("kev") else "")
                         + (f" · EPSS {e['epss']:.0%}" if e.get("epss") is not None else ""))
                if e.get("summary"):
                    L.append(f"    {e['summary']}")
                if e["type"] != "resolved":
                    L.append("    " + (f"Corriger : mettre à jour vers {e['fixed']} ou plus récent"
                                       if e.get("fixed") else "Pas de correctif publié : mesure de contournement + VEX"))
                    if e["type"] == "priority_up":
                        L.append(f"    Priorité {e.get('from')} → {e['priority']} : {e.get('reason')}")
                    if e["type"] == "epss_up":
                        L.append(f"    EPSS {(e.get('epss_from') or 0):.0%} → {e['epss']:.0%}")
            if e.get("link"):
                L.append(f"    Source : {e['link']}")
            L.append("")
    if s["problems"]:
        L += ["", "⚠ À vérifier :"] + [f"• {p}" for p in s["problems"]]
    srcs = ", ".join(f"{x['name']} ({(x['data_as_of'] or '—')[:10]})" for x in s["sources"])
    L += ["", f"Sources : {srcs}",
          "Détail : rapports sur le bastion (accès réservé à l'administrateur)."]
    return "\n".join(L).strip() + "\n"


# --------------------------------------------------------------- notifications --
def send_email(text: str, subject: str, host: str, port: int, sender: str, to: List[str],
               user: Optional[str] = None, password: Optional[str] = None, tls: str = "starttls") -> None:
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, sender, ", ".join(to)
    msg.set_content(text)
    ctx = ssl.create_default_context()
    if tls == "ssl":
        with smtplib.SMTP_SSL(host, port, context=ctx, timeout=30) as smtp:
            if user:
                smtp.login(user, password or "")
            smtp.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=30) as smtp:
            if tls == "starttls":
                smtp.starttls(context=ctx)
            if user:
                smtp.login(user, password or "")
            smtp.send_message(msg)


def webhook_payload(text: str, fmt: str, summary: Dict, mask_hosts: bool) -> Dict:
    if fmt == "slack":            # Slack, Mattermost, Rocket.Chat (format compatible)
        return {"text": text}
    if fmt == "discord":          # limite Discord : 2000 caractères
        return {"content": text if len(text) <= 1990 else text[:1950] + "\n… (suite dans le rapport)"}
    if fmt == "teams":            # Teams : flux « Workflows » recevant une requête webhook (carte adaptative)
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                        "version": "1.4", "body": [{"type": "TextBlock", "text": text, "wrap": True}]}}]}
    # générique : JSON structuré, pour un outil interne
    data = json.loads(json.dumps(summary, default=list))
    data.pop("reports", None)
    if mask_hosts:
        data["hosts"] = {_alias(h, True): v for h, v in data["hosts"].items()}
        for e in data["events"]:
            if "host" in e:
                e["host"] = _alias(e["host"], True)
    data["text"] = text
    return data


def send_webhook(url: str, payload: Dict) -> None:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "check_sec"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (URL fournie par l'administrateur)
        if resp.status >= 300:
            raise OSError(f"webhook : HTTP {resp.status}")
