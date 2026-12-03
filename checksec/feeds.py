"""Sources de vulnérabilités : OSV.dev, CISA KEV, FIRST EPSS — avec cache local et mode hors ligne.

Chaque source utilisée est tracée (URL, date de récupération, mode) pour que le rapport
puisse dire précisément « sur quelles données, à quelle date » repose le verdict.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from . import privacy
from typing import Callable, Dict, List, Optional, Tuple

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"

QUERY_TTL = 24 * 3600        # une réponse "quelles vulns pour ce paquet ?" vieillit vite
VULN_TTL = 7 * 24 * 3600     # le détail d'un avis change peu
KEV_TTL = 24 * 3600
EPSS_TTL = 24 * 3600

HttpFn = Callable[[str, Optional[bytes]], bytes]


def _default_http(url: str, data: Optional[bytes]) -> bytes:
    req = urllib.request.Request(url, data=data, headers={
        "User-Agent": "check_sec/1.0", "Content-Type": "application/json", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 (URL fixes, HTTPS)
        return resp.read()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Feeds:
    def __init__(self, cache_dir: str, offline: bool = False, http: Optional[HttpFn] = None):
        self.cache_dir = cache_dir
        self.offline = offline
        self.http = http or _default_http
        self.status: Dict[str, Dict] = {}   # nom -> {url, fetched_at, mode, error}
        privacy.private_dir(cache_dir)

    # ------------------------------------------------------------- cache --
    def _path(self, *parts: str) -> str:
        p = os.path.join(self.cache_dir, *parts)
        if not os.path.isdir(os.path.dirname(p)):
            privacy.private_dir(os.path.dirname(p))
        return p

    def _read(self, path: str) -> Tuple[Optional[object], float]:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            return doc["data"], float(doc["fetched_at"])
        except (OSError, ValueError, KeyError):
            return None, 0.0

    def _write(self, path: str, data: object) -> None:
        tmp = path + ".tmp"
        privacy.write_private(tmp, json.dumps({"fetched_at": time.time(), "data": data}))
        os.replace(tmp, path)

    def _get(self, name: str, path: str, ttl: int, fetch: Callable[[], object]):
        cached, ts = self._read(path)
        fresh = cached is not None and (time.time() - ts) < ttl
        if fresh or (self.offline and cached is not None):
            self._note(name, ts, "cache")
            return cached
        if self.offline:
            self._note(name, 0, "indisponible", "mode hors ligne et aucun cache")
            return None
        try:
            data = fetch()
            self._write(path, data)
            self._note(name, time.time(), "en ligne")
            return data
        except (urllib.error.URLError, OSError, ValueError) as exc:
            if cached is not None:
                self._note(name, ts, "cache (source injoignable)", str(exc))
                return cached
            self._note(name, 0, "indisponible", str(exc))
            return None

    def _note(self, name: str, ts: float, mode: str, error: str = "") -> None:
        st = self.status.setdefault(name, {"oldest": None, "modes": set(), "errors": set()})
        if ts:
            st["oldest"] = ts if st["oldest"] is None else min(st["oldest"], ts)
        st["modes"].add(mode)
        if error:
            st["errors"].add(error[:200])

    def sources_report(self) -> List[Dict]:
        from .sources import FEEDS
        out = []
        for name, st in self.status.items():
            meta = FEEDS.get(name, {})
            out.append({
                "name": name, "url": meta.get("url", ""), "publisher": meta.get("publisher", ""),
                "role": meta.get("role", ""), "frequency": meta.get("frequency", ""),
                "data_as_of": _iso(st["oldest"]) if st["oldest"] else None,
                "modes": sorted(st["modes"]), "errors": sorted(st["errors"]),
                "available": "indisponible" not in st["modes"] or len(st["modes"]) > 1,
            })
        return out

    def available(self, name: str) -> bool:
        st = self.status.get(name)
        return bool(st) and st["modes"] != {"indisponible"}

    # --------------------------------------------------------------- OSV --
    def _qpath(self, q: Tuple[str, str, str]) -> str:
        return self._path("osv", "query", hashlib.sha256("|".join(q).encode()).hexdigest() + ".json")

    def osv_query(self, queries: List[Tuple[str, str, str]]) -> Dict[Tuple[str, str, str], Optional[List[str]]]:
        """queries: (écosystème, nom, version) -> liste d'identifiants d'avis (None = inconnu)."""
        results: Dict[Tuple[str, str, str], Optional[List[str]]] = {}
        missing: List[Tuple[str, str, str]] = []
        for q in queries:
            cached, ts = self._read(self._qpath(q))
            if cached is not None and (self.offline or time.time() - ts < QUERY_TTL):
                results[q] = cached
                self._note("OSV", ts, "cache")
            else:
                missing.append(q)
        if missing and self.offline:
            for q in missing:
                results[q] = None
            self._note("OSV", 0, "indisponible", f"{len(missing)} paquets sans cache en mode hors ligne")
            return results
        for i in range(0, len(missing), 500):
            chunk = missing[i:i + 500]
            try:
                ids = self._osv_batch(chunk)
            except (urllib.error.URLError, OSError, ValueError) as exc:
                for q in chunk:   # repli sur un cache ancien plutôt que rien
                    cached, ts = self._read(self._qpath(q))
                    results[q] = cached
                    if cached is not None:
                        self._note("OSV", ts, "cache (source injoignable)", str(exc))
                self._note("OSV", 0, "indisponible", str(exc))
                continue
            for q, vids in zip(chunk, ids):
                self._write(self._qpath(q), vids)
                results[q] = vids
            self._note("OSV", time.time(), "en ligne")
        return results

    def _osv_batch(self, chunk: List[Tuple[str, str, str]]) -> List[List[str]]:
        body = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]}
        pending = {i: body["queries"][i] for i in range(len(chunk))}
        out: List[List[str]] = [[] for _ in chunk]
        while pending:
            idx = list(pending)
            payload = json.dumps({"queries": [pending[i] for i in idx]}).encode()
            resp = json.loads(self.http(OSV_BATCH, payload))
            nxt = {}
            for i, r in zip(idx, resp.get("results", [])):
                out[i].extend(v["id"] for v in r.get("vulns", []) or [])
                if r.get("next_page_token"):
                    q = dict(pending[i])
                    q["page_token"] = r["next_page_token"]
                    nxt[i] = q
            pending = nxt
        return [sorted(set(x)) for x in out]

    def osv_vuln(self, vid: str) -> Optional[Dict]:
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in vid)
        return self._get("OSV", self._path("osv", "vulns", safe + ".json"), VULN_TTL,
                         lambda: json.loads(self.http(OSV_VULN.format(id=vid), None)))

    # --------------------------------------------------------------- KEV --
    def kev(self) -> Optional[Dict[str, Dict]]:
        def fetch():
            doc = json.loads(self.http(KEV_URL, None))
            return {v["cveID"]: {"dateAdded": v.get("dateAdded"),
                                 "ransomware": v.get("knownRansomwareCampaignUse"),
                                 "name": v.get("vulnerabilityName"),
                                 "dueDate": v.get("dueDate"),
                                 "vendor": v.get("vendorProject"), "product": v.get("product")}
                    for v in doc.get("vulnerabilities", [])}
        return self._get("CISA KEV", self._path("kev.json"), KEV_TTL, fetch)

    # -------------------------------------------------------------- EPSS --
    def epss(self, cves: List[str]) -> Dict[str, Dict]:
        path = self._path("epss.json")
        cached, _ = self._read(path)
        table: Dict[str, Dict] = dict(cached or {})
        now = time.time()
        todo = [c for c in cves if c not in table or (not self.offline and now - table[c].get("_ts", 0) > EPSS_TTL)]
        if cves and not todo:
            self._note("FIRST EPSS", min(table[c].get("_ts", now) for c in cves), "cache")
        if todo and self.offline:
            self._note("FIRST EPSS", 0, "indisponible" if not cached else "cache",
                       "mode hors ligne" if not cached else "")
        elif todo:
            try:
                for i in range(0, len(todo), 80):
                    chunk = todo[i:i + 80]
                    doc = json.loads(self.http(EPSS_URL.format(cves=",".join(chunk)), None))
                    for row in doc.get("data", []):
                        table[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"]),
                                             "date": row.get("date"), "_ts": now}
                    for c in chunk:   # CVE sans score : on mémorise pour ne pas redemander
                        table.setdefault(c, {"epss": None, "percentile": None, "date": None, "_ts": now})
                self._write(path, table)
                self._note("FIRST EPSS", now, "en ligne")
            except (urllib.error.URLError, OSError, ValueError) as exc:
                self._note("FIRST EPSS", 0, "indisponible", str(exc))
        return {c: table[c] for c in cves if c in table}
