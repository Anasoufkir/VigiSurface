from __future__ import annotations

import base64
import hashlib
import hmac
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


LOGO = Path(__file__).parent / "templates" / "emails" / "logo.png"
LOGO_CID = "logo@vigisurface"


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
                       autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)


# ------------------------------------------------------------- désabonnement --

def _secret() -> bytes:
    return (os.environ.get("VS_SECRET_KEY", "") or os.environ.get("VS_WEB_TOKEN", "") or "dev").encode()


def unsubscribe_token(client_id: int) -> str:
    """Jeton signé, sans expiration (lien présent dans chaque e-mail de rapport ou d'alerte)."""
    mac = hmac.new(_secret(), f"desabonnement:{client_id}".encode(), hashlib.sha256).digest()[:16]
    return f"{client_id}.{base64.urlsafe_b64encode(mac).decode().rstrip('=')}"


def verify_unsubscribe(token: str) -> int | None:
    cid = token.split(".", 1)[0]
    if not cid.isdigit():
        return None
    return int(cid) if hmac.compare_digest(token, unsubscribe_token(int(cid))) else None


# --------------------------------------------------------------- identité --

def branding(settings: Settings | None = None, client=None, unsubscribe: bool = False) -> dict:
    """Identité visuelle et signature des e-mails. Client d'un partenaire ESN : marque blanche du partenaire."""
    settings = settings or get_settings()
    env = os.environ.get
    partner = getattr(client, "partenaire", None) if client is not None else None
    white = partner is not None and bool(partner.marque)
    b = {
        "nom": partner.marque if white else "VigiSurface",
        "marque_blanche": white,
        "couleur": "#13233A", "accent": "#E8743B",
        "accroche": "" if white else "Voyez vos serveurs comme un attaquant les voit. Chaque mois.",
        "site": "" if white else env("VS_SITE_URL", settings.base_url).strip().rstrip("/"),
        "signature_nom": partner.nom if white else env("VS_SIGNATURE_NOM", "Anas OUFKIR").strip(),
        "signature_titre": "" if white else env("VS_SIGNATURE_TITRE", "Fondateur, VigiSurface").strip(),
        "signature_email": partner.email if white else env("VS_EDITEUR_EMAIL", "contact@vigisurface.fr").strip(),
        "signature_tel": "" if white else env("VS_SIGNATURE_TEL", "").strip(),
        "mentions": "" if white else "{} · {}".format(
            env("VS_EDITEUR_NOM", "Anas OUFKIR, entrepreneur individuel (VigiSurface)").strip(),
            (env("VS_EDITEUR_ADRESSE", "") or "").strip() or "France"),
        "mentions_url": "" if white else f"{settings.base_url}/mentions-legales",
        "confidentialite_url": "" if white else f"{settings.base_url}/confidentialite",
        "desabonnement_url": None,
    }
    if unsubscribe and client is not None and getattr(client, "id", None):
        b["desabonnement_url"] = f"{settings.base_url}/desabonnement/{unsubscribe_token(client.id)}"
    return b


def render(name: str, settings: Settings | None = None, client=None, unsubscribe: bool = False,
           **ctx) -> tuple[str, str]:
    """Rend la version texte et la version HTML d'un modèle, avec identité et signature de marque."""
    env = _env()
    ctx.setdefault("b", branding(settings, client, unsubscribe))
    ctx.setdefault("brand", ctx["b"]["nom"])
    return env.get_template(f"{name}.txt").render(**ctx), env.get_template(f"{name}.html").render(**ctx)


def build(cfg: SmtpConfig, to: str, subject: str, text: str, html: str | None = None,
          attachments: list[tuple[str, bytes, str]] | None = None,
          unsubscribe_url: str | None = None, reply_to: str | None = None) -> EmailMessage:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = cfg.sender, to, subject
    msg["Message-ID"] = make_msgid(domain="vigisurface")
    msg["Auto-Submitted"] = "auto-generated"
    if reply_to:
        msg["Reply-To"] = reply_to
    if unsubscribe_url:
        msg["List-Unsubscribe"] = f"<{unsubscribe_url}>"
        msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
        if f"cid:{LOGO_CID}" in html:
            msg.get_payload()[1].add_related(LOGO.read_bytes(), "image", "png", cid=f"<{LOGO_CID}>",
                                             filename="logo.png", disposition="inline")
    for name, data, mime in attachments or []:
        maintype, subtype = mime.split("/", 1)
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return msg


def send(to: str, subject: str, text: str, html: str | None = None,
         attachments: list[tuple[str, bytes, str]] | None = None, settings: Settings | None = None,
         unsubscribe_url: str | None = None, reply_to: str | None = None) -> str:
    """Envoie par SMTP. Sans VS_SMTP_HOST : dépose le message dans data/boite-envoi (à relire, développement)."""
    settings = settings or get_settings()
    cfg = SmtpConfig.from_env()
    msg = build(cfg, to, subject, text, html, attachments, unsubscribe_url, reply_to)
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
