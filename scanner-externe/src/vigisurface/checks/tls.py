from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from ..models import Finding, Severity


def _connect(host: str, port: int, ctx: ssl.SSLContext, timeout: float, verify_name: bool = True):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host if verify_name else None) as tls:
            return tls.version(), tls.getpeercert(), tls.getpeercert(binary_form=True)


def protocol_supported(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, ssl.SSLError):
        return False
    try:
        _connect(host, port, ctx, timeout, verify_name=False)
        return True
    except (OSError, ssl.SSLError):
        return False


def cert_findings(host: str, port: int, not_after: datetime | None, verify_error: str | None,
                  now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    asset = f"{host}:{port}"
    out = []
    if verify_error:
        out.append(Finding(
            category="TLS", severity=Severity.haute, title="Certificat non valide",
            detail=verify_error,
            recommendation="Installer un certificat valide pour ce nom (ex. Let's Encrypt).", asset=asset))
    if not_after:
        days = (not_after - now).days
        if days < 0:
            out.append(Finding(category="TLS", severity=Severity.critique, title="Certificat expiré",
                               detail=f"Expiré depuis {-days} jours.",
                               recommendation="Renouveler le certificat immédiatement.", asset=asset))
        elif days < 14:
            out.append(Finding(category="TLS", severity=Severity.haute, title="Certificat expire bientôt",
                               detail=f"Expire dans {days} jours.",
                               recommendation="Renouveler et automatiser le renouvellement.", asset=asset))
        elif days < 30:
            out.append(Finding(category="TLS", severity=Severity.moyenne, title="Certificat expire sous 30 jours",
                               detail=f"Expire dans {days} jours.",
                               recommendation="Vérifier le renouvellement automatique.", asset=asset))
    return out


def run_tls_checks(host: str, port: int = 443, timeout: float = 8.0) -> tuple[list[Finding], dict]:
    info: dict = {"port": port}
    verify_error = None
    not_after = None
    ctx = ssl.create_default_context()
    try:
        version, cert, _ = _connect(host, port, ctx, timeout)
        info["version"] = version
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
        loose = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        try:
            version, _, der = _connect(host, port, loose, timeout, verify_name=False)
            info["version"] = version
            cert = _decode_der(der)
        except (OSError, ssl.SSLError):
            cert = None
    except (OSError, ssl.SSLError) as exc:
        info["erreur"] = str(exc)
        return [], info
    if cert and cert.get("notAfter"):
        not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        info["expiration"] = not_after.date().isoformat()
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        info["emetteur"] = issuer.get("organizationName", issuer.get("commonName", ""))
    findings = cert_findings(host, port, not_after, verify_error)
    legacy = []
    for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        if protocol_supported(host, port, ver, timeout):
            legacy.append(label)
    info["anciens_protocoles"] = legacy
    if legacy:
        findings.append(Finding(
            category="TLS", severity=Severity.moyenne, title="Protocoles TLS obsolètes acceptés",
            detail=", ".join(legacy) + " encore accepté(s).",
            recommendation="Désactiver TLS 1.0 et 1.1, garder TLS 1.2 et 1.3.", asset=f"{host}:{port}"))
    tls13 = protocol_supported(host, port, ssl.TLSVersion.TLSv1_3, timeout)
    info["tls13"] = tls13
    if not tls13:
        findings.append(Finding(
            category="TLS", severity=Severity.info, title="TLS 1.3 non proposé",
            recommendation="Activer TLS 1.3.", asset=f"{host}:{port}"))
    return findings, info


def _decode_der(der: bytes) -> dict | None:
    import tempfile
    from pathlib import Path
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        path = fh.name
    try:
        return ssl._ssl._test_decode_cert(path)
    except Exception:
        return None
    finally:
        Path(path).unlink(missing_ok=True)
