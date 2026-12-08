from __future__ import annotations

import os
import smtplib
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import make_msgid
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from .config import Settings, get_settings


@dataclass
class SmtpConfig:
    host: str
    port: int
    user: str
    password: str
    sender: str
    security: str
    admin: str

    @classmethod
    def from_env(cls) -> "SmtpConfig":
        return cls(
            host=os.environ.get("VS_SMTP_HOST", "").strip(),
            port=int(os.environ.get("VS_SMTP_PORT", "587")),
            user=os.environ.get("VS_SMTP_USER", "").strip(),
            password=os.environ.get("VS_SMTP_PASSWORD", ""),
            sender=os.environ.get("VS_SMTP_FROM", "VigiSurface <rapports@vigisurface.fr>").strip(),
            security=os.environ.get("VS_SMTP_SECURITE", "starttls").strip().lower(),
            admin=os.environ.get("VS_ADMIN_EMAIL", "").strip(),
        )


def _env() -> Environment:
    return Environment(loader=PackageLoader("vigisurface", "templates/emails"),
                       autoescape=select_autoescape(["html"]))


def render(name: str, **ctx) -> tuple[str, str]:
    env = _env()
    return env.get_template(f"{name}.txt").render(**ctx), env.get_template(f"{name}.html").render(**ctx)


def build(cfg: SmtpConfig, to: str, subject: str, text: str, html: str | None = None,
          attachments: list[tuple[str, bytes, str]] | None = None) -> EmailMessage:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = cfg.sender, to, subject
    msg["Message-ID"] = make_msgid(domain="vigisurface")
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    for name, data, mime in attachments or []:
        maintype, subtype = mime.split("/", 1)
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return msg


def send(to: str, subject: str, text: str, html: str | None = None,
         attachments: list[tuple[str, bytes, str]] | None = None, settings: Settings | None = None) -> str:
    """Envoie par SMTP. Sans VS_SMTP_HOST : dépose le message dans data/boite-envoi (à relire, développement)."""
    settings = settings or get_settings()
    cfg = SmtpConfig.from_env()
    msg = build(cfg, to, subject, text, html, attachments)
    if not cfg.host:
        out = settings.data_dir / "boite-envoi"
        out.mkdir(parents=True, exist_ok=True)
        path = out / f"{datetime.now(timezone.utc):%Y%m%d-%H%M%S-%f}.eml"
        path.write_bytes(bytes(msg))
        return "fichier"
    ctx = ssl.create_default_context()
    if cfg.security == "ssl":
        with smtplib.SMTP_SSL(cfg.host, cfg.port, context=ctx, timeout=30) as smtp:
            _login_send(smtp, cfg, msg)
    else:
        with smtplib.SMTP(cfg.host, cfg.port, timeout=30) as smtp:
            if cfg.security == "starttls":
                smtp.starttls(context=ctx)
            _login_send(smtp, cfg, msg)
    return "envoyé"


def _login_send(smtp: smtplib.SMTP, cfg: SmtpConfig, msg: EmailMessage) -> None:
    if cfg.user:
        smtp.login(cfg.user, cfg.password)
    smtp.send_message(msg)


def outbox(settings: Settings) -> list[Path]:
    d = settings.data_dir / "boite-envoi"
    return sorted(d.glob("*.eml")) if d.exists() else []
