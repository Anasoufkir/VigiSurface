"""Lecture d'une collecte brute produite par collector/audit-collect.sh."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class Collection:
    raw: str
    sections: Dict[str, List[str]] = field(default_factory=dict)
    complete: bool = False
    sha256: str = ""

    def lines(self, name: str) -> List[str]:
        return self.sections.get(name, [])

    def kv(self, name: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for line in self.lines(name):
            if "=" in line:
                k, v = line.split("=", 1)
                out.setdefault(k.strip(), v.strip())
        return out

    def files(self, name: str) -> Dict[str, List[str]]:
        """Pour les sections produites par dumpf (@@@FILE <chemin>)."""
        out: Dict[str, List[str]] = {}
        current = None
        for line in self.lines(name):
            if line.startswith("@@@FILE "):
                current = line[len("@@@FILE "):]
                out[current] = []
            elif current is not None:
                out[current].append(line)
        for k in out:
            while out[k] and not out[k][-1].strip():
                out[k].pop()
        return out

    @property
    def meta(self) -> Dict[str, str]:
        return self.kv("meta")

    @property
    def hostname(self) -> str:
        return self.meta.get("hostname", "inconnu")

    @property
    def is_root(self) -> bool:
        return self.meta.get("uid") == "0"


def parse(text: str) -> Collection:
    col = Collection(raw=text, sha256=hashlib.sha256(text.encode("utf-8", "replace")).hexdigest())
    current = None
    for line in text.splitlines():
        if line.startswith("@@@SECTION "):
            current = line.split(" ", 1)[1].strip()
            col.sections.setdefault(current, [])
            continue
        if line.strip() == "@@@END":
            col.complete = True
            current = None
            continue
        if current is not None:
            col.sections[current].append(line)
    for name, lines in col.sections.items():
        while lines and not lines[-1].strip():
            lines.pop()
        while lines and not lines[0].strip():
            lines.pop(0)
    return col


def load(path: str) -> Collection:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return parse(fh.read())
