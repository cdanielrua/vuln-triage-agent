"""Registro de auditoria encadenado por hash (evidencia a prueba de manipulacion).

Cada evento guarda el hash del anterior: si alguien borra o edita una linea, la cadena
se rompe y `verify()` lo detecta. Sirve como evidencia para ISO/IEC 27001 (A.8.8,
gestion de vulnerabilidades tecnicas) y para reconstruir por que se tomo cada decision.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


class AuditLog:
    def __init__(self, policy_version: str, actor: str = "triage-pipeline"):
        self.events: list[dict] = []
        self.policy_version = policy_version
        self.actor = actor
        self._prev = "0" * 64

    def log(self, event_type: str, ids, detail: dict, actor: str | None = None) -> dict:
        ev = {
            "seq": len(self.events) + 1,
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event_type,
            "ids": list(ids) if isinstance(ids, (list, tuple)) else [ids],
            "actor": actor or self.actor,
            "policy_version": self.policy_version,
            "detail": detail,
            "prev_hash": self._prev,
        }
        ev["hash"] = hashlib.sha256(json.dumps(ev, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        self._prev = ev["hash"]
        self.events.append(ev)
        return ev

    def write(self, path: str | Path) -> None:
        Path(path).write_text(
            "\n".join(json.dumps(e, ensure_ascii=False) for e in self.events) + "\n", encoding="utf-8"
        )

    @staticmethod
    def verify(path: str | Path) -> tuple[bool, str]:
        prev = "0" * 64
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            ev = json.loads(line)
            h = ev.pop("hash")
            if ev["prev_hash"] != prev:
                return False, f"cadena rota en seq {ev['seq']}"
            if hashlib.sha256(json.dumps(ev, sort_keys=True, ensure_ascii=False).encode()).hexdigest() != h:
                return False, f"evento alterado en seq {ev['seq']}"
            prev = h
        return True, "cadena integra"
