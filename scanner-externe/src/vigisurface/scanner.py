from __future__ import annotations

import secrets
import time
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Callable

import httpx

from .authz import AuthorizationError, DbAuthorizationStore, is_ip, validate_target
from .checks import dns_mail, http_headers, passive, ports, tls
from .config import Settings
from .grading import compute_score
from .journal import Journal
from .models import Mode, ScanResult
from .vulns import VulnDb, passive_vuln_findings, service_vuln_findings

Progress = Callable[[str], None]


class ScanRefused(Exception):
    pass


def new_scan_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)


def scan_dir(settings: Settings, scan_id: str) -> Path:
    return settings.scans_dir / scan_id


def run_scan(
    target: str,
    mode: Mode,
    settings: Settings,
    operator: str = "cli",
    progress: Progress | None = None,
    scan_id: str | None = None,
    dns_client: dns_mail.DnsClient | None = None,
    vulndb: VulnDb | None = None,
    nmap_runner: Callable[..., list] | None = None,
    auth_store=None,
    client_id: int | None = None,
    test_bypass: bool = False,
) -> ScanResult:
    say = progress or (lambda _m: None)
    journal = Journal(settings.journal_file)
    try:
        target = validate_target(target)
    except ValueError as exc:
        raise ScanRefused(str(exc)) from exc
    scan_id = scan_id or new_scan_id()
    auth = None
    bypass = test_bypass and settings.test_mode and mode == Mode.actif
    if bypass:
        journal.write("scan_sans_autorisation", scan_id=scan_id, cible=target, operateur=operator,
                      motif="mode test (VS_MODE_TEST=1)", ip_source=settings.source_ip)
    elif mode == Mode.actif:
        try:
            store = auth_store or DbAuthorizationStore(settings, client_id)
            auth = store.find_for_target(target, date.today())
        except AuthorizationError as exc:
            journal.write("scan_refuse", scan_id=scan_id, cible=target, mode=mode.value,
                          operateur=operator, motif=str(exc), ip_source=settings.source_ip)
            raise ScanRefused(str(exc)) from exc

    result = ScanResult(scan_id=scan_id, target=target, mode=mode,
                        started_at=datetime.now(timezone.utc),
                        authorization_ref=auth.reference if auth else ("MODE-TEST" if bypass else None),
                        client=auth.client if auth else None)
    journal.write("scan_debut", scan_id=scan_id, cible=target, mode=mode.value, operateur=operator,
                  autorisation=result.authorization_ref, ip_source=settings.source_ip)
    t0 = time.monotonic()
    dns_client = dns_client or dns_mail.DnsClient()
    vulndb = vulndb or VulnDb(settings.cache_dir, settings.online, settings.nvd_api_key)
    host_is_ip = is_ip(target)

    say("Résolution DNS")
    result.ips = [target] if host_is_ip else dns_mail.resolve_ips(dns_client, target)
    if not host_is_ip:
        say("Vérification SPF, DKIM, DMARC, CAA")
        findings, _ = dns_mail.run_dns_mail_checks(dns_client, target)
        result.findings += findings

    if mode == Mode.passif:
        _passive(result, target, host_is_ip, settings, vulndb, say)
    else:
        _active(result, target, auth, settings, vulndb, say, nmap_runner or ports.run_nmap)

    if client_id:
        _merge_internal(result, settings, client_id, say, journal)
    result.score, result.grade = compute_score(result.findings)
    result.finished_at = datetime.now(timezone.utc)
    out = scan_dir(settings, scan_id)
    out.mkdir(parents=True, exist_ok=True)
    (out / "resultat.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    journal.write("scan_fin", scan_id=scan_id, cible=target, mode=mode.value, operateur=operator,
                  autorisation=result.authorization_ref, ip_source=settings.source_ip,
                  ips_scannees=result.ips_scanned, ips_exclues=result.ips_excluded,
                  note=result.grade, score=result.score, constats=len(result.findings),
                  duree_s=round(time.monotonic() - t0, 1), erreurs=result.errors)
    return result


def _merge_internal(result: ScanResult, settings: Settings, client_id: int, say: Progress, journal: Journal) -> None:
    """Offres Complet et Continu : dernière analyse interne de chaque serveur (moins de 35 jours) dans la note."""
    from .interne import internal_findings

    try:
        findings, names = internal_findings(settings, client_id)
    except Exception as exc:  # noqa: BLE001
        journal.write("fusion_interne_erreur", scan_id=result.scan_id, erreur=str(exc)[:300])
        return
    if names:
        say("Fusion de l'analyse interne des serveurs")
        result.findings += findings
        result.internal_servers = names


def _web_checks(result: ScanResult, target: str, settings: Settings, say: Progress) -> None:
    say("En-têtes HTTP")
    findings, _ = http_headers.run_http_checks(target, settings.http_timeout)
    result.findings += findings
    say("Certificat et protocoles TLS")
    findings, info = tls.run_tls_checks(target, 443, settings.http_timeout)
    result.findings += findings
    if "erreur" in info:
        result.errors.append(f"TLS 443 : {info['erreur']}")


def _passive(result, target, host_is_ip, settings, vulndb, say) -> None:
    ip_vulns: dict[str, list[str]] = {}
    if settings.online:
        with httpx.Client(timeout=20, headers={"User-Agent": "VigiSurface/0.1"}) as client:
            if not host_is_ip:
                say("Sous-domaines (journaux de certificats)")
                result.subdomains = passive.crtsh_subdomains(dns_mail.mail_domain(target), client)
            for ip in result.ips:
                say(f"Données publiques indexées pour {ip}")
                services, vulns = passive.internetdb(ip, client)
                result.services += services
                ip_vulns[ip] = vulns
    result.findings += ports.port_findings(result.services)
    result.findings += passive_vuln_findings(ip_vulns, vulndb)
    if not host_is_ip:
        _web_checks(result, target, settings, say)


def _active(result, target, auth, settings, vulndb, say, nmap_runner) -> None:
    from .authz import validate_target

    def allowed(ip: str) -> bool:
        if auth is not None:
            return auth.covers_ip(ip)
        try:  # mode test : toute IP publique résolue
            validate_target(ip)
            return True
        except ValueError:
            return False

    result.ips_scanned = [ip for ip in result.ips if allowed(ip)]
    result.ips_excluded = [ip for ip in result.ips if not allowed(ip)]
    if result.ips_excluded:
        result.errors.append("IP hors autorisation, non scannées : " + ", ".join(result.ips_excluded))
    if result.ips_scanned:
        say(f"Ports et versions ({len(result.ips_scanned)} IP, débit limité)")
        try:
            result.services = nmap_runner(result.ips_scanned, settings.nmap_top_ports,
                                          settings.nmap_max_rate)
        except (ports.NmapError, OSError) as exc:
            result.errors.append(f"nmap : {exc}")
    result.findings += ports.port_findings(result.services)
    if result.services:
        say("Correspondance des failles (NVD, KEV, EPSS)")
        result.findings += service_vuln_findings(result.services, vulndb)
    if not is_ip(target):
        _web_checks(result, target, settings, say)
