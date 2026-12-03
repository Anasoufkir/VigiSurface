"""Interface en ligne de commande.

  checksec scan HOST      collecte SSH (lecture seule) + analyse + rapport
  checksec analyze FILE   analyse d'une collecte déjà récupérée
  checksec baseline FILE  valide une collecte comme référence (refusé si indicateurs de compromission)

Codes de sortie : 0 conforme · 1 à corriger ou non concluant · 2 écart suspect · 3 erreur
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

from . import baseline as bl
from . import engine, report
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
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = os.path.join(out_dir, f"{_safe(result['host'])}-{stamp}")
    with open(base + ".collect.txt", "w", encoding="utf-8") as fh:
        fh.write(col.raw)
    with open(base + ".json", "w", encoding="utf-8") as fh:
        fh.write(report.to_json(result))
    with open(base + ".sbom.cdx.json", "w", encoding="utf-8") as fh:
        json.dump(result["_sbom"], fh, indent=1)
    with open(base + ".html", "w", encoding="utf-8") as fh:
        fh.write(report.render_html(result, demo=demo))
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
