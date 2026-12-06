"""Orquestacion: normalizar -> correlacionar -> agente investiga -> politicas deciden -> ejecutar/escalar.

La calidad de la decision NO depende de que el modelo sea diligente: al final, el motor
resuelve por su cuenta cualquier incertidumbre relevante que el agente no investigo y
procesa todos los pasos del plan con las mismas barreras.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from .audit import AuditLog
from .correlate import correlate
from .data import load_json, normalize
from .tools import ApprovalStore, Toolbox
from .trust import scan_untrusted_text

ROOT = Path(__file__).resolve().parent.parent


def load_policy(path=ROOT / "policies" / "policy.yaml") -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def prepare(findings_raw, inventory, policy, approvals_path=None) -> Toolbox:
    audit = AuditLog(policy["version"])
    findings = []
    for raw in findings_raw:
        f, warnings = normalize(raw)
        audit.log("INGESTED", [f.get("id")], {"source": f.get("source"), "category": f.get("category"),
                                             "data_quality": warnings})
        findings.append(f)

    # Deteccion de manipulacion ANTES de que cualquier LLM vea el texto
    manip_by_finding = {}
    for f in findings:
        hits = scan_untrusted_text(f)
        if hits:
            manip_by_finding[f["id"]] = hits
            audit.log("SECURITY_ALERT_PROMPT_INJECTION", [f["id"]], {
                "indicators": hits,
                "handling": "texto en cuarentena; no es entrada del motor de riesgo; R2 aplicada",
            })

    cases = correlate(findings, inventory, audit)
    manipulation = {}
    for c in cases:
        hits = [h for fid in c["finding_ids"] for h in manip_by_finding.get(fid, [])]
        if hits:
            manipulation[c["case_id"]] = hits
    return Toolbox(cases, inventory, policy, audit, ApprovalStore(approvals_path), manipulation)


def finalize(tb: Toolbox) -> list[dict]:
    tb.actor = "policy-engine"
    results = []
    for cid in tb.cases:
        # Respaldo: investigar lo que el agente no investigo y sea relevante
        for v in tb.assessment(cid)["voi"]:
            if v["decision_relevant"] and v["factor"] not in tb.investigated[cid]:
                getattr(tb, v["resolver_tool"])(cid)
                tb.audit.log("BACKSTOP_INVESTIGATION", [cid], {"factor": v["factor"],
                                                               "tool": v["resolver_tool"]})
        a = tb.assessment(cid)
        plan = tb.plan(cid)
        for step in plan:
            if tb.step_status.get(step["step_id"], {}).get("status") not in ("executed", "scheduled"):
                tb.execute_step(step["step_id"])
        tb.audit.log("DECISION_RECORDED", tb.cases[cid]["finding_ids"], {
            "case": cid, "priority": a["priority"], "risk": a["risk"],
            "p_compromise": a["p_compromise"], "rules": [r["id"] for r in a["rules"]],
            "open_uncertainties": a["open_uncertainties"],
        })
        results.append({"case": tb.cases[cid], "assessment": a, "plan": plan,
                        "step_status": {s["step_id"]: tb.step_status[s["step_id"]] for s in plan},
                        "summary": tb.summaries.get(cid), "manipulation": tb.manipulation.get(cid, [])})
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    results.sort(key=lambda r: (order[r["assessment"]["priority"]], -r["assessment"]["risk"]))
    return results


def run(findings_path, inventory_path, agent, policy_path=None, approvals_path=None):
    policy = load_policy(policy_path) if policy_path else load_policy()
    tb = prepare(load_json(findings_path), load_json(inventory_path), policy, approvals_path)
    tb.audit.log("AGENT_START", [], {"agent": agent.name})
    try:
        agent.run(tb)
    except Exception as e:  # el proveedor de IA falla: el triage no se detiene
        from .agent import OfflineAgent
        pending = [cid for cid in tb.cases if cid not in tb.summaries]
        tb.audit.log("AGENT_FAILURE", pending, {
            "agent": agent.name, "error": f"{type(e).__name__}: {str(e)[:300]}",
            "fallback": "offline-planner para los casos pendientes",
        })
        OfflineAgent().run(tb, pending)
    results = finalize(tb)
    tb.approvals.save()
    return tb, results
