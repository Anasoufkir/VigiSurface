from __future__ import annotations

import hashlib
import hmac
import os
import time
from datetime import datetime
from collections import defaultdict, deque
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates

from ..report import SEV_LABEL

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals.update(test_mode=lambda: __import__('vigisurface.config', fromlist=['x']).get_settings().test_mode,
                             SEV_LABEL=SEV_LABEL, SEV_KEYS=("critique", "haute", "moyenne", "basse", "info"),
                             SEV_LABEL_STR={k.value: v for k, v in SEV_LABEL.items()}, now=datetime.now)
templates.env.filters["dt"] = lambda d, fmt="%d/%m/%Y %H:%M": d.strftime(fmt) if d else "-"


def secret() -> str:
    token = os.environ.get("VS_WEB_TOKEN", "")
    if len(token) < 16:
        raise RuntimeError("VS_WEB_TOKEN doit contenir au moins 16 caractères")
    return os.environ.get("VS_SECRET_KEY", "") or token


def sign(kind: str, value: str, issued: int) -> str:
    mac = hmac.new(secret().encode(), f"{kind}:{value}:{issued}".encode(), hashlib.sha256).hexdigest()
    return f"{value}.{issued}.{mac}"


def verify(kind: str, cookie: str | None, ttl: int) -> str | None:
    if not cookie or cookie.count(".") < 2:
        return None
    value, issued_s, _ = cookie.rsplit(".", 2)
    if not issued_s.isdigit() or time.time() - int(issued_s) > ttl:
        return None
    return value if hmac.compare_digest(cookie, sign(kind, value, int(issued_s))) else None


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "inconnue"


def safe_id(scan_id: str) -> str:
    if not scan_id or not all(c.isalnum() or c == "-" for c in scan_id) or len(scan_id) > 40:
        raise HTTPException(404)
    return scan_id


class RateLimiter:
    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self.hits: dict[str, deque] = defaultdict(deque)

    def blocked(self, key: str) -> bool:
        now = time.time()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return len(q) >= self.limit

    def hit(self, key: str) -> None:
        self.hits[key].append(time.time())

    def reset(self, key: str) -> None:
        self.hits.pop(key, None)

    def clear(self) -> None:
        self.hits.clear()


def scan_context(row) -> dict:
    from ..report import GRADE_TEXT

    result = row.result_model()
    if result is None:
        raise HTTPException(404)
    return {
        "row": row, "r": result, "findings": result.sorted_findings(), "counts": result.counts(),
        "grade_text": GRADE_TEXT[result.grade],
        "services": sorted(result.services, key=lambda s: (s.ip, s.port)),
    }


def history_chart(rows) -> str:
    from ..charts import trend

    done = [r for r in rows if r.statut == "terminé" and r.score is not None]
    done.sort(key=lambda r: r.cree_le)
    return trend([(r.cree_le.strftime("%d/%m/%y"), r.score, r.note) for r in done[-12:]])
