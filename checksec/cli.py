"""Interface en ligne de commande.

  checksec scan HOST      collecte SSH (lecture seule) + analyse + rapport
  checksec analyze FILE   analyse d'une collecte déjà récupérée
  checksec baseline FILE  valide une collecte comme référence (refusé si indicateurs de compromission)
  checksec scan-all INV   audite tous les serveurs d'un inventaire CSV puis produit la vue du périmètre
  checksec perimetre      vue consolidée : couverture, exposition, accès, risque par serveur
  checksec veille         veille quotidienne : ne notifie que les nouvelles failles (sans toucher aux serveurs)

Codes de sortie : 0 conforme · 1 à corriger ou non concluant · 2 écart suspect · 3 erreur
"""
from __future__ import annotations

import argparse
import json
import os
import re
import smtplib
import subprocess
import sys
from datetime import datetime, timezone

from . import __version__
from . import baseline as bl
from . import engine, perimeter, privacy, report, veille
from .collection import Collection, load, parse
from .feeds import Feeds

EXIT = {"green": 0, "orange": 1, "incomplete": 1, "red": 2}
HERE = os.path.dirname(os.path.abspath(__file__))
COLLECTOR = os.path.join(os.path.dirname(HERE), "collector", "audit-collect.sh")


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:80] or "host"


def ssh_collect(args) -> str:
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15",
           "-o", "ServerAliveInterval=30", "-p", str(args.port)]
    if args.identity:
        cmd += ["-i", args.identity, "-o", "IdentitiesOnly=yes"]
    target = f"{args.user}@{args.host}" if args.user else args.host
    if args.mode == "forced":
        # La clé est restreinte côté serveur (command="sudo -n /usr/local/sbin/audit-collect") :
        # la commande envoyée est ignorée par le serveur.
        cmd += [target, "audit-collect"]
        stdin = subprocess.DEVNULL
    else:
        # Mode « push » : script envoyé par stdin, exécuté SANS sudo (couverture réduite)
        cmd += [target, "bash -s"]
        stdin = open(COLLECTOR, "rb")
    try:
        proc = subprocess.run(cmd, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=args.timeout)
    finally:
        if stdin is not subprocess.DEVNULL:
            stdin.close()
    out = proc.stdout.decode("utf-8", "replace")
    if "@@@SECTION meta" not in out:
        raise RuntimeError(f"collecte échouée (ssh code {proc.returncode}) : "
                           f"{proc.stderr.decode('utf-8', 'replace').strip()[:500]}")
    return out


def write_outputs(result, col: Collection, out_dir: str, demo: bool = False) -> str:
    # Résultats sensibles : lisibles uniquement par le compte qui lance l'audit (voir privacy.py)
    privacy.private_dir(out_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = os.path.join(out_dir, f"{_safe(result['host'])}-{stamp}")
    privacy.write_private(base + ".collect.txt", col.raw)
    privacy.write_private(base + ".json", report.to_json(result))
    privacy.write_private(base + ".sbom.cdx.json", json.dumps(result["_sbom"], indent=1))
    privacy.write_private(base + ".html", report.render_html(result, demo=demo))
    return base


def _analyze(col: Collection, args):
    feeds = Feeds(args.cache_dir, offline=args.offline)
    bpath = os.path.join(args.baseline_dir, _safe(col.hostname) + ".json")
    return engine.run(col, feeds, baseline_path=bpath if os.path.exists(bpath) else None,
                      vex_path=args.vex, accept_path=args.accept)


def _summary(result, base: str) -> None:
    c = result["counts"]
    print(f"{result['host']} : {result['verdict_label']}  "
          f"(compromission {c['compromise']}, écarts {c['drift']}, CVE {c['vuln']} "
          f"[P1 {c['vuln_by_priority']['P1']}, KEV {c['kev']}], correctifs inactifs {c['patch']})")
    if not result["completeness"]["complete"]:
        print("  couverture incomplète : " + " ; ".join(result["completeness"]["blocking_gaps"]))
    print(f"  rapport : {base}.html")


def cmd_scan(args) -> int:
    raw = ssh_collect(args)
    col = parse(raw)
    result = _analyze(col, args)
    base = write_outputs(result, col, args.out)
    _summary(result, base)
    return EXIT[result["verdict"]]


def cmd_scan_all(args) -> int:
    inv = perimeter.load_inventory(args.inventory)
    if not inv:
        print("Inventaire vide ou illisible.", file=sys.stderr)
        return 3
    worst, failures = 0, []
    for i, row in enumerate(inv, 1):
        a = argparse.Namespace(**vars(args))
        a.host = row["adresse"] or row["hote"]
        a.user = row["utilisateur"] or args.user
        a.port = int(row["port"]) if row["port"].isdigit() else args.port
        print(f"[{i}/{len(inv)}] {row['hote']} ({a.host})")
        try:
            col = parse(ssh_collect(a))
            if col.hostname != row["hote"]:
                print(f"  attention : le serveur se nomme « {col.hostname} » et non « {row['hote']} » dans "
                      "l'inventaire — corriger la colonne hote pour le rapprochement.")
            result = _analyze(col, args)
            _summary(result, write_outputs(result, col, args.out))
            worst = max(worst, EXIT[result["verdict"]])
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            failures.append(row["hote"])
            print(f"  ÉCHEC : {exc}")
    p = perimeter.build(inv, perimeter.latest_reports(args.out), max_age_days=args.max_age)
    base = perimeter.write(p, args.out)
    print(f"\nPérimètre : couverture {p['kpi']['coverage_pct']} % — {base}.html")
    if failures:
        print(f"Échecs de collecte ({len(failures)}) : {', '.join(failures)}")
        return 3
    return worst


def cmd_perimeter(args) -> int:
    inv = perimeter.load_inventory(args.inventory) if args.inventory else []
    p = perimeter.build(inv, perimeter.latest_reports(args.reports or args.out), max_age_days=args.max_age)
    base = perimeter.write(p, args.out)
    k = p["kpi"]
    print(f"Périmètre : {k['inventoried']} inventoriés, couverture {k['coverage_pct']} %, "
          f"{k['never']} jamais audités, {k['stale']} périmés, {k['unlisted']} hors inventaire, "
          f"{k['red']} en écart suspect, {k['p1']} CVE P1")
    print(f"  vue : {base}.html  (tableur : {base}.csv)")
    return 2 if k["red"] else (1 if (k["never"] or k["stale"] or k["p1"]) else 0)


def cmd_veille(args) -> int:
    reports_dir = args.reports or args.out
    state = args.etat or os.path.join(reports_dir, "veille", "etat.json")
    feeds = Feeds(args.cache_dir, offline=args.offline)
    writer = (lambda r, col: write_outputs(r, col, args.out)) if args.rapports else None
    s = veille.run(reports_dir, feeds, state, baseline_dir=args.baseline_dir, vex_path=args.vex,
                   accept_path=args.accept, watchlist=veille.load_watchlist(args.surveiller), write_report=writer)
    text = veille.render_text(s, mask_hosts=args.masquer_hotes)
    day = s["generated_at"][:10]
    privacy.write_private(os.path.join(reports_dir, "veille", f"veille-{day}.txt"), veille.render_text(s))
    print(text)
    code = veille.exit_code(s)
    if not veille.should_notify(s, always=args.toujours, urgent_only=args.seulement_urgent):
        return code
    subject = (f"[check_sec] {s['urgent']} alerte(s) urgente(s) — veille du {day}" if s["urgent"]
               else f"[check_sec] veille du {day} — {len(s['events'])} changement(s)")
    try:
        if args.mail_to:
            veille.send_email(text, subject, args.smtp_host, args.smtp_port, args.mail_from or args.smtp_user or "",
                              [a.strip() for a in args.mail_to.split(",") if a.strip()], user=args.smtp_user,
                              password=os.environ.get("CHECKSEC_SMTP_PASSWORD"), tls=args.smtp_tls)
            print(f"E-mail envoyé à {args.mail_to}")
        url = args.webhook or os.environ.get("CHECKSEC_WEBHOOK")
        if url:
            veille.send_webhook(url, veille.webhook_payload(text, args.webhook_format, s, args.masquer_hotes))
            print(f"Notification {args.webhook_format} envoyée")
    except (OSError, smtplib.SMTPException) as exc:
        print(f"ÉCHEC de la notification : {exc}", file=sys.stderr)
        return 3
    return code


def cmd_analyze(args) -> int:
    col = load(args.file)
    result = _analyze(col, args)
    base = write_outputs(result, col, args.out, demo=args.demo)
    _summary(result, base)
    return EXIT[result["verdict"]]


def cmd_baseline(args) -> int:
    col = load(args.file)
    if not col.complete:
        print("Refusé : collecte incomplète.", file=sys.stderr)
        return 3
    result = _analyze(col, args)
    blockers = engine.blocking_for_baseline(result)
    if blockers and not args.force:
        print("Refusé : ce serveur présente des indicateurs de compromission. Les valider comme référence "
              "reviendrait à considérer l'intrusion comme « normale ».", file=sys.stderr)
        for b in blockers:
            print(f"  - {b}", file=sys.stderr)
        print("Investiguer d'abord, ou --force avec une justification (--note).", file=sys.stderr)
        return 2
    path = os.path.join(args.baseline_dir, _safe(col.hostname) + ".json")
    bl.save(path, col, result["_snapshot"], note=args.note or "")
    print(f"Référence enregistrée : {path}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="checksec", description="Audit de sécurité sans agent (SSH, lecture seule)")
    p.add_argument("--cache-dir", default=os.environ.get("CHECKSEC_CACHE", os.path.expanduser("~/.cache/checksec")))
    p.add_argument("--baseline-dir", default="baselines")
    p.add_argument("--out", default="reports")
    p.add_argument("--vex", help="fichier OpenVEX (CVE non applicables)")
    p.add_argument("--accept", help="fichier d'acceptations de risque (exceptions.json)")
    p.add_argument("--offline", action="store_true", help="n'utiliser que le cache local des sources")
    p.add_argument("--version", action="version", version=f"check_sec {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="collecter via SSH puis analyser")
    s.add_argument("host")
    s.add_argument("--user", default="audit")
    s.add_argument("--port", type=int, default=22)
    s.add_argument("--identity", "-i")
    s.add_argument("--mode", choices=["forced", "push"], default="forced",
                   help="forced : clé restreinte côté serveur (recommandé) ; push : script via stdin, sans sudo")
    s.add_argument("--timeout", type=int, default=900)
    s.set_defaults(fn=cmd_scan)

    sa = sub.add_parser("scan-all", help="auditer tous les serveurs d'un inventaire CSV")
    sa.add_argument("inventory", help="inventaire CSV (hote;adresse;zone;criticite;proprietaire;role;utilisateur;port)")
    sa.add_argument("--user", default="audit")
    sa.add_argument("--port", type=int, default=22)
    sa.add_argument("--identity", "-i")
    sa.add_argument("--mode", choices=["forced", "push"], default="forced")
    sa.add_argument("--timeout", type=int, default=900)
    sa.add_argument("--max-age", type=float, default=8, help="âge (jours) au-delà duquel un audit est périmé")
    sa.set_defaults(fn=cmd_scan_all)

    pe = sub.add_parser("perimetre", help="vue consolidée du périmètre à partir des rapports")
    pe.add_argument("--inventory", "--inventaire", help="inventaire CSV (recommandé)")
    pe.add_argument("--reports", help="dossier des rapports (défaut : --out)")
    pe.add_argument("--max-age", type=float, default=8, help="âge (jours) au-delà duquel un audit est périmé")
    pe.set_defaults(fn=cmd_perimeter)

    v = sub.add_parser("veille", help="veille quotidienne : ne signaler que les nouvelles failles")
    v.add_argument("--reports", help="dossier des collectes (défaut : --out)")
    v.add_argument("--etat", help="fichier d'état de la veille (défaut : <reports>/veille/etat.json)")
    v.add_argument("--surveiller", help="liste de produits à surveiller (un mot-clé par ligne)")
    v.add_argument("--rapports", action="store_true", help="régénérer aussi les rapports HTML du jour")
    v.add_argument("--toujours", action="store_true", help="notifier même sans changement (preuve que la veille tourne)")
    v.add_argument("--seulement-urgent", action="store_true",
                   help="ne notifier que les alertes urgentes (KEV, P1) et les problèmes ; le reste reste dans le résumé")
    v.add_argument("--masquer-hotes", action="store_true", help="remplacer les noms de serveurs par un alias dans les notifications")
    v.add_argument("--mail-to", help="destinataires e-mail, séparés par des virgules")
    v.add_argument("--mail-from")
    v.add_argument("--smtp-host", default="localhost")
    v.add_argument("--smtp-port", type=int, default=587)
    v.add_argument("--smtp-user", help="identifiant SMTP (mot de passe : variable CHECKSEC_SMTP_PASSWORD)")
    v.add_argument("--smtp-tls", choices=["starttls", "ssl", "none"], default="starttls")
    v.add_argument("--webhook", help="URL du webhook (de préférence via la variable CHECKSEC_WEBHOOK)")
    v.add_argument("--webhook-format", choices=["slack", "discord", "teams", "json"], default="slack")
    v.set_defaults(fn=cmd_veille)

    a = sub.add_parser("analyze", help="analyser une collecte existante")
    a.add_argument("file")
    a.add_argument("--demo", action="store_true", help=argparse.SUPPRESS)
    a.set_defaults(fn=cmd_analyze)

    b = sub.add_parser("baseline", help="valider une collecte comme référence")
    b.add_argument("file")
    b.add_argument("--force", action="store_true")
    b.add_argument("--note", help="justification / ticket de validation")
    b.set_defaults(fn=cmd_baseline)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
