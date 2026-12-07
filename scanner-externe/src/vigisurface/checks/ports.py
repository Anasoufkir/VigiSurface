from __future__ import annotations

import ipaddress
import shutil
import subprocess
import xml.etree.ElementTree as ET

from ..models import Finding, Service, Severity

FORBIDDEN_ARGS = ("--script", "-sC", "-A", "--script-args", "-O", "--privileged")

SENSITIVE_PORTS = {
    21: ("FTP", Severity.moyenne),
    23: ("Telnet", Severity.haute),
    445: ("SMB", Severity.haute),
    1433: ("SQL Server", Severity.haute),
    2375: ("API Docker sans TLS", Severity.critique),
    3306: ("MySQL/MariaDB", Severity.haute),
    3389: ("Bureau à distance (RDP)", Severity.haute),
    5432: ("PostgreSQL", Severity.haute),
    5900: ("VNC", Severity.haute),
    6379: ("Redis", Severity.haute),
    9200: ("Elasticsearch", Severity.haute),
    11211: ("Memcached", Severity.haute),
    27017: ("MongoDB", Severity.haute),
}


class NmapError(Exception):
    pass


def build_command(ips: list[str], top_ports: int, max_rate: int) -> list[str]:
    cmd = [
        "nmap", "-sT", "-sV", "--version-intensity", "5", "-Pn", "-n",
        "--top-ports", str(top_ports), "--max-rate", str(max_rate),
        "--max-retries", "2", "--host-timeout", "30m", "-T3", "-oX", "-",
    ]
    if ips and all(ipaddress.ip_address(i).version == 6 for i in ips):
        cmd.append("-6")
    cmd += ips
    for arg in cmd:
        if arg in FORBIDDEN_ARGS:
            raise NmapError(f"option interdite : {arg}")
    return cmd


def parse_nmap_xml(xml_text: str) -> list[Service]:
    root = ET.fromstring(xml_text)
    services = []
    for host in root.findall("host"):
        addr_el = host.find("address")
        if addr_el is None:
            continue
        ip = addr_el.get("addr", "")
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            services.append(Service(
                ip=ip,
                port=int(port.get("portid", "0")),
                protocol=port.get("protocol", "tcp"),
                name=svc.get("name", "") if svc is not None else "",
                product=svc.get("product", "") if svc is not None else "",
                version=svc.get("version", "") if svc is not None else "",
                extrainfo=svc.get("extrainfo", "") if svc is not None else "",
                cpes=[c.text for c in svc.findall("cpe") if c.text] if svc is not None else [],
            ))
    return services


def run_nmap(ips: list[str], top_ports: int, max_rate: int, timeout: int = 1800) -> list[Service]:
    if not ips:
        return []
    if shutil.which("nmap") is None:
        raise NmapError("nmap introuvable")
    v4 = [i for i in ips if ipaddress.ip_address(i).version == 4]
    v6 = [i for i in ips if ipaddress.ip_address(i).version == 6]
    services: list[Service] = []
    for group in (v4, v6):
        if not group:
            continue
        cmd = build_command(group, top_ports, max_rate)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        if proc.returncode != 0:
            raise NmapError(proc.stderr.strip()[:500] or f"code {proc.returncode}")
        services += parse_nmap_xml(proc.stdout)
    return services


def port_findings(services: list[Service]) -> list[Finding]:
    out = []
    for s in services:
        if s.port in SENSITIVE_PORTS:
            label, sev = SENSITIVE_PORTS[s.port]
            out.append(Finding(
                category="Ports", severity=sev, title=f"{label} exposé sur Internet",
                detail=f"Port {s.port}/{s.protocol} ouvert ({s.product} {s.version}".strip() + ").",
                recommendation="Fermer ce port au pare-feu ou le restreindre à un VPN / des IP connues.",
                asset=f"{s.ip}:{s.port}"))
    return out
