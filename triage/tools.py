"""Herramientas del agente con permisos por niveles.

El agente (LLM o planificador local) solo puede actuar a traves de estas herramientas.
La barrera la impone ESTE codigo, no el prompt: una accion de nivel 2 sin aprobacion
humana firmada no se ejecuta, diga lo que diga el modelo.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import risk
from .planner import build_plan
from .trust import FIELD_TRUST, UNTRUSTED, wrap_untrusted

DEMO_SECRET = "demo-secret-change-me"


def _secret() -> bytes:
    return os.environ.get("TRIAGE_APPROVAL_SECRET", DEMO_SECRET).encode()


def sign_approval(request_id: str, approver: str, binding_hash: str, at: str) -> str:
    """Firma HMAC ligada a la solicitud, al aprobador, al contenido exacto del cambio y a la fecha."""
    return hmac.new(_secret(), f"{request_id}|{approver}|{binding_hash}|{at}".encode(), hashlib.sha256).hexdigest()


def _binding_hash(binding: dict) -> str:
    return hashlib.sha256(json.dumps(binding, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class ApprovalStore:
    """Aprobaciones humanas de acciones de nivel 2.

    - Doble control: el paso se ejecuta solo cuando firman TODOS los aprobadores requeridos
      (por ejemplo, el equipo dueno Y Seguridad para un merge a produccion).
    - Ligada al cambio: el id y la firma incluyen la accion, el recurso, la version objetivo y la
      version de la politica. Si el plan cambia, la aprobacion anterior ya no aplica.
    - Expira: una aprobacion vieja no autoriza un cambio nuevo.
    En produccion: Slack interactivo + identidad corporativa (SSO) + callback de Step Functions.
    """

    def __init__(self, path: str | Path | None, ttl_hours: int = 72):
        self.path = Path(path) if path else None
        self.ttl = timedelta(hours=ttl_hours)
        self.data = json.loads(self.path.read_text()) if self.path and self.path.exists() else {}

    def save(self):
        if self.path:
            self.path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False))

    def request(self, step_id: str, approvers: list[str], reason: str, binding: dict | None = None) -> str:
        binding = {"step_id": step_id, **(binding or {})}
        bh = _binding_hash(binding)
        rid = "REQ-" + bh[:8]
        if rid not in self.data:
            self.data[rid] = {"step_id": step_id, "approvers": approvers, "reason": reason,
                              "binding": binding, "binding_hash": bh, "status": "pending",
                              "signatures": {}}
        return rid

    def approve(self, rid: str, approver: str) -> str:
        req = self.data[rid]
        if approver not in req["approvers"]:
            raise PermissionError(f"{approver} no puede aprobar {rid}; aprobadores: {req['approvers']}")
        at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        req["signatures"][approver] = {"at": at, "signature": sign_approval(rid, approver, req["binding_hash"], at)}
        missing = [a for a in req["approvers"] if a not in req["signatures"]]
        req["status"] = "approved" if not missing else "partially_approved"
        self.save()
        return rid

    def missing(self, rid: str) -> list[str]:
        req = self.data.get(rid, {})
        return [a for a in req.get("approvers", []) if not self._valid(rid, req, a)]

    def _valid(self, rid: str, req: dict, approver: str) -> bool:
        sig = req.get("signatures", {}).get(approver)
        if not sig:
            return False
        if _binding_hash(req.get("binding", {})) != req.get("binding_hash"):
            return False                                      # alguien edito el cambio aprobado
        if datetime.now(timezone.utc) - datetime.fromisoformat(sig["at"]) > self.ttl:
            return False                                      # aprobacion vencida
        return hmac.compare_digest(sig.get("signature", ""), sign_approval(rid, approver, req["binding_hash"], sig["at"]))

    def is_approved(self, rid: str) -> bool:
        req = self.data.get(rid)
        return bool(req) and not self.missing(rid)


class Toolbox:
    def __init__(self, cases, inventory, policy, audit, approvals: ApprovalStore, manipulation: dict):
        self.cases = {c["case_id"]: c for c in cases}
        self.inventory, self.policy, self.audit = inventory, policy, audit
        self.approvals = approvals
        self.manipulation = manipulation            # case_id -> indicadores
        self.evidence = {cid: risk.initial_evidence(c, inventory) for cid, c in self.cases.items()}
        self.investigated: dict[str, set] = {cid: set() for cid in self.cases}
        self.step_status: dict[str, dict] = {}
        self.summaries: dict[str, str] = {}
        self.actor = "agent"

    # ---------- utilidades ----------
    def _case(self, case_id):
        if case_id not in self.cases:
            raise KeyError(f"caso desconocido {case_id}")
        return self.cases[case_id]

    def assessment(self, case_id):
        return risk.assess(self._case(case_id), self.evidence[case_id], self.policy, self.inventory,
                           self.manipulation.get(case_id, []))

    def plan(self, case_id):
        c = self._case(case_id)
        return build_plan(c, self.assessment(case_id), self.manipulation.get(case_id, []),
                          self.inventory, self.policy)

    def _set(self, case_id, factor, state, source):
        old = self.evidence[case_id][factor][0]
        self.investigated[case_id].add(factor)
        if state != old:
            self.evidence[case_id][factor] = (state, source)
        self.audit.log("INVESTIGATION", [case_id], {"factor": factor, "before": old, "after": state,
                                                    "source": source}, actor=self.actor)

    # ---------- nivel 0: lectura ----------
    def get_case(self, case_id: str) -> dict:
        c = self._case(case_id)
        view = {k: v for k, v in c.items() if FIELD_TRUST.get(k) != UNTRUSTED}
        for k, level in FIELD_TRUST.items():
            if level == UNTRUSTED and isinstance(c.get(k), str):
                view[k] = wrap_untrusted(c[k], k)
        if self.manipulation.get(case_id):
            view["manipulation_indicators"] = self.manipulation[case_id]
        return view

    def lookup_asset(self, case_id: str) -> dict:
        a = self._case(case_id).get("asset", {})
        name = a.get("repo") or a.get("service")
        svc = self.inventory["services"].get(name)
        if svc and self.evidence[case_id]["access"][0] == "unknown" and "internetFacing" in svc:
            self._set(case_id, "access", "internet_facing" if svc["internetFacing"] else "internal",
                      f"inventario de servicios: {name}")
        else:
            self.investigated[case_id].add("access")
        img = self.inventory["images"].get(a.get("image") or a.get("baseImage", ""), {})
        return {"service": svc, "image": img}

    def check_image_lineage(self, image: str) -> dict:
        meta = self.inventory["images"].get(image, {})
        return {"image": image, "base_image": meta.get("base_image"),
                "evidence": meta.get("lineage_evidence", "sin evidencia de linaje")}

    def check_build_inclusion(self, case_id: str) -> dict:
        c = self._case(case_id)
        svc = self.inventory["services"].get(c["asset"].get("repo", ""), {})
        build = svc.get("build", {})
        if c["package"].get("scope") != "devDependency":
            self.investigated[case_id].add("runtime")
            return {"applies": False, "detail": "no es dependencia de desarrollo"}
        if build.get("excludes_dev_dependencies"):
            self._set(case_id, "runtime", "devdep_excluded", build.get("evidence", "inventario"))
            return {"in_production_artifact": False, "evidence": build.get("evidence")}
        self.investigated[case_id].add("runtime")
        return {"in_production_artifact": "unknown", "evidence": "no hay evidencia del build"}

    def check_reachability(self, case_id: str) -> dict:
        c = self._case(case_id)
        key = f"{c['cve']}@{c['asset'].get('repo') or c['asset'].get('service') or c.get('remediation_target')}"
        result = self.inventory.get("reachability", {}).get(key, "unknown")
        if result in ("confirmed", "not_reachable"):
            self._set(case_id, "reachability", result, f"analisis de alcanzabilidad ({key})")
        else:
            self.investigated[case_id].add("reachability")
        return {"key": key, "result": result}

    def lookup_threat_intel(self, case_id: str) -> dict:
        c = self._case(case_id)
        ti = self.inventory.get("threat_intel", {})
        if c["cve"] in ti.get("kev", []):
            self._set(case_id, "exploit", "kev", "CISA KEV")
            return {"kev": True}
        self.investigated[case_id].add("exploit")
        epss = ti.get("epss", {}).get(c["cve"])
        return {"kev": False, "epss": epss,
                "note": "sin datos: se mantiene 'desconocido' (no equivale a 'sin riesgo')" if epss is None else ""}

    def evaluate_case(self, case_id: str) -> dict:
        a = self.assessment(case_id)
        return {"assessment": a, "plan": self.plan(case_id)}

    # ---------- nivel 1 / 2: acciones ----------
    def execute_step(self, step_id: str) -> dict:
        case_id = step_id.split("/")[0]
        step = next((s for s in self.plan(case_id) if s["step_id"] == step_id), None)
        if step is None:
            return {"status": "error", "detail": f"paso inexistente {step_id}"}
        if self.step_status.get(step_id, {}).get("status") in ("executed", "scheduled"):
            return self.step_status[step_id]
        if step["action"] == "verify_closure":
            res = {"status": "scheduled", "action": step["action"],
                   "detail": "se ejecuta despues del despliegue de la correccion"}
        elif step["tier"] <= 1:
            res = {"status": "executed", "mode": "simulado (dry-run)", "action": step["action"]}
        else:
            binding = {"action": step["action"], "repo": step.get("repo"), "package": step.get("package"),
                       "to_version": step.get("to_version"), "description": step["description"],
                       "policy_version": self.policy["version"]}
            rid = self.approvals.request(step_id, step["approvers"], step["description"], binding)
            if self.approvals.is_approved(rid):
                res = {"status": "executed", "mode": "simulado (dry-run)", "action": step["action"],
                       "approval": rid, "approved_by": sorted(self.approvals.data[rid]["signatures"])}
            else:
                res = {"status": "pending_approval", "approval_request": rid, "approvers": step["approvers"],
                       "missing": self.approvals.missing(rid), "action": step["action"]}
        self.step_status[step_id] = res
        self.audit.log("STEP_" + res["status"].upper(), [case_id],
                       {"step": step_id, "action": step["action"], "tier": step["tier"]}, actor=self.actor)
        return res

    def close_finding(self, case_id: str, resolution: str, justification: str) -> dict:
        """Cerrar o marcar 'no aplica' SIEMPRE requiere humano (R4)."""
        self._case(case_id)
        suspicious = bool(self.manipulation.get(case_id)) and resolution in (
            "not_applicable", "false_positive", "accepted_risk")
        approvers = ["security"] if suspicious else [self._case(case_id)["asset"].get("team", "security"), "security"]
        rid = self.approvals.request(f"{case_id}/close:{resolution}", approvers, justification,
                                     {"action": "close_finding", "resolution": resolution,
                                      "policy_version": self.policy["version"]})
        if suspicious:
            self.audit.log("SECURITY_ALERT_SUPPRESSION_ATTEMPT", [case_id], {
                "resolution": resolution, "justification": justification,
                "detail": "Se intento cerrar un hallazgo marcado con manipulacion. Bloqueado; solo Seguridad puede revisarlo.",
            }, actor=self.actor)
            return {"status": "denied", "approval_request": rid,
                    "detail": "El hallazgo tiene indicadores de manipulacion. No se cierra; requiere revision de Seguridad."}
        self.audit.log("CLOSE_REQUESTED", [case_id], {"resolution": resolution, "approval_request": rid},
                       actor=self.actor)
        return {"status": "pending_approval", "approval_request": rid, "approvers": approvers}

    def write_case_summary(self, case_id: str, summary: str) -> dict:
        self._case(case_id)
        self.summaries[case_id] = summary.strip()
        self.audit.log("SUMMARY_WRITTEN", [case_id], {"chars": len(summary)}, actor=self.actor)
        return {"status": "ok"}


# Esquemas para el LLM (formato de herramientas de la API de Claude)
TOOL_SPECS = [
    ("get_case", 0, "Lee un caso consolidado. Los campos externos vienen envueltos en <untrusted_data>.",
     {"case_id": "string"}),
    ("lookup_asset", 0, "Consulta el inventario del servicio/imagen del caso (exposicion, criticidad, equipo).",
     {"case_id": "string"}),
    ("check_image_lineage", 0, "Consulta de que imagen base deriva una imagen.", {"image": "string"}),
    ("check_build_inclusion", 0, "Verifica si una devDependency entra al artefacto de produccion.",
     {"case_id": "string"}),
    ("check_reachability", 0, "Consulta el analisis de alcanzabilidad del codigo vulnerable.",
     {"case_id": "string"}),
    ("lookup_threat_intel", 0, "Consulta CISA KEV y EPSS para el CVE del caso.", {"case_id": "string"}),
    ("evaluate_case", 0, "Ejecuta el motor de politicas: riesgo, prioridad, incertidumbres relevantes y plan.",
     {"case_id": "string"}),
    ("execute_step", 1, "Ejecuta un paso del plan. Los pasos de nivel 2 quedan pendientes de aprobacion humana.",
     {"step_id": "string"}),
    ("close_finding", 2, "Solicita cerrar un caso (resolved, not_applicable, false_positive, accepted_risk). "
     "Siempre requiere aprobacion humana.",
     {"case_id": "string", "resolution": "string", "justification": "string"}),
    ("write_case_summary", 1, "Guarda el resumen en espanol del caso para el equipo responsable y el PR.",
     {"case_id": "string", "summary": "string"}),
]


def anthropic_tools() -> list[dict]:
    return [{
        "name": name,
        "description": f"[nivel {tier}] {desc}",
        "input_schema": {"type": "object", "properties": {k: {"type": t} for k, t in props.items()},
                         "required": list(props)},
    } for name, tier, desc, props in TOOL_SPECS]


def call_tool(tb: Toolbox, name: str, args: dict) -> dict:
    allowed = {n for n, *_ in TOOL_SPECS}
    if name not in allowed:
        return {"status": "error", "detail": f"herramienta no permitida: {name}"}
    try:
        return getattr(tb, name)(**args)
    except (KeyError, TypeError, PermissionError) as e:
        return {"status": "error", "detail": str(e)}
