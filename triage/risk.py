"""Motor de riesgo: red bayesiana simple + reglas obligatorias + valor de la informacion.

P(compromiso | e) = P(exploit|e) * P(alcanzable|e) * P(en ejecucion|e) * P(acceso|e)
Riesgo = 100 * P(compromiso) * Impacto,  Impacto = (CVSS/10) * criticidad * radio

Cada factor tiene un ESTADO observado ('public', 'unknown', ...). Si el estado es
'unknown', se usa el prior y el factor queda marcado como incertidumbre. El valor de
la informacion (VOI) se aproxima asi: un desconocido es "relevante para la decision"
si llevarlo a su valor minimo y maximo cambia la prioridad o la elegibilidad de una
accion automatica. Solo esos se investigan.
"""
from __future__ import annotations

import math
import re

PRIORITIES = ["P1", "P2", "P3", "P4"]
REACH_NOTE = re.compile(r"(vulnerable\s+function\s+is\s+called|is\s+reachable|invoked\s+from|"
                        r"taint(ed)?\s+(path|flow)\s+confirmed|user[- ]controlled\s+input\s+(reaches|flows))", re.I)

# Rango plausible de cada factor cuando es desconocido (para VOI)
UNKNOWN_RANGE = {
    "exploit": ("explicit_none", "public"),
    "reachability": ("not_reachable", "confirmed"),
    "runtime": ("devdep_excluded", "running"),
    "access": ("internal", "internet_facing"),
}
# Herramienta que puede resolver cada factor
RESOLVER = {
    "exploit": "lookup_threat_intel",
    "reachability": "check_reachability",
    "runtime": "check_build_inclusion",
    "access": "lookup_asset",
}


def initial_evidence(case: dict, inventory: dict) -> dict:
    """Estados iniciales a partir de campos estructurados (nunca de texto no confiable)."""
    a, pkg = case.get("asset", {}), case.get("package", {})
    ev = {}

    if case.get("cwe") and case.get("package", {}).get("ecosystem") == "own-code":
        ev["exploit"] = ("known_weakness", f"debilidad conocida {case['cwe']} en codigo propio (tecnica publica)")
    elif case.get("exploitPublic") is True:
        ev["exploit"] = ("public", "escaner: exploitPublic=true")
    elif case.get("exploitPublic") is False:
        ev["exploit"] = ("explicit_none", "escaner: exploitPublic=false")
    else:
        ev["exploit"] = ("unknown", "el escaner no reporta explotabilidad")

    notes = case.get("notes") or ""
    if REACH_NOTE.search(notes):
        ev["reachability"] = ("confirmed", f"nota del escaner interno: '{notes}'")
    else:
        ev["reachability"] = ("unknown", "sin evidencia de alcanzabilidad")

    if pkg.get("scope") == "devDependency":
        ev["runtime"] = ("devdep_unverified", "devDependency; falta verificar que no entra al build")
    elif a.get("runningTasks") == 0:
        ev["runtime"] = ("dormant", f"runningTasks=0, ultimo despliegue {a.get('lastDeployed', 'N/D')}")
    elif (a.get("runningTasks") or 0) > 0 or a.get("environment") == "production":
        ev["runtime"] = ("running", f"produccion, runningTasks={a.get('runningTasks', 'N/D')}")
    else:
        ev["runtime"] = ("unknown", "sin datos de ejecucion")

    if a.get("internetFacing") is True:
        ev["access"] = ("internet_facing", "escaner: internetFacing=true")
    elif a.get("internetFacing") is False:
        ev["access"] = ("internal", "escaner: internetFacing=false")
    elif a.get("cluster"):
        meta = inventory.get("clusters", {}).get(a["cluster"], {})
        state = meta.get("attacker_access", "unknown")
        ev["access"] = (state, meta.get("attacker_access_reason", "inventario de clusters"))
    elif a.get("baseImage"):
        meta = inventory.get("images", {}).get(a["baseImage"], {})
        if meta.get("derived_include_internet_facing"):
            ev["access"] = ("mixed_fleet", "inventario: la imagen base la usan servicios expuestos")
        else:
            ev["access"] = ("unknown", "sin datos de exposicion de imagenes derivadas")
    else:
        ev["access"] = ("unknown", "sin datos de exposicion")
    return ev


def _criticality(case: dict, inventory: dict, policy: dict) -> tuple[float, str]:
    a = case.get("asset", {})
    default = policy["impact"]["default_criticality"]
    if a.get("cluster"):
        meta = inventory.get("clusters", {}).get(a["cluster"], {})
        if "max_workload_criticality" in meta:
            return meta["max_workload_criticality"], "maxima criticidad de las cargas del cluster"
    if a.get("baseImage"):
        meta = inventory.get("images", {}).get(a["baseImage"], {})
        if "max_derived_criticality" in meta:
            return meta["max_derived_criticality"], "maxima criticidad entre imagenes derivadas"
    for key in ("repo", "service"):
        svc = inventory.get("services", {}).get(a.get(key, ""), {})
        if "criticality" in svc:
            return svc["criticality"], svc.get("criticality_reason", "inventario")
    img = inventory.get("images", {}).get(a.get("image", ""), {})
    if "criticality" in img:
        return img["criticality"], "inventario de imagenes"
    return default, "sin dato: valor por defecto"


def _blast(case: dict, policy: dict) -> float:
    a = case.get("asset", {})
    n = a.get("imagesAffected") or a.get("instances") or 1
    return min(policy["impact"]["blast_radius_cap"], 1 + math.log10(max(n, 1)) / 4)


def _priority(risk: float, policy: dict) -> str:
    t = policy["priority_thresholds"]
    if risk >= t["P1"]:
        return "P1"
    if risk >= t["P2"]:
        return "P2"
    if risk >= t["P3"]:
        return "P3"
    return "P4"


def _raise(p: str, floor: str) -> str:
    return floor if PRIORITIES.index(floor) < PRIORITIES.index(p) else p


def _score(states: dict, case, inventory, policy):
    pm = policy["probability_model"]
    probs = {k: pm[k][states[k]] for k in ("exploit", "reachability", "runtime", "access")}
    p = math.prod(probs.values())
    crit, crit_reason = _criticality(case, inventory, policy)
    blast = _blast(case, policy)
    impact = (case["cvss"] / 10) * crit * blast
    return min(100.0, 100 * p * impact), p, probs, impact, crit, crit_reason, blast


def auto_action_preconditions(case: dict, states: dict) -> list[str]:
    """Factores que deben estar RESUELTOS para que exista una accion automatica."""
    if case.get("package", {}).get("scope") == "devDependency":
        return ["runtime"]
    return []


def _apply_rules(states: dict, model_priority: str, case: dict, policy: dict, manipulation: list):
    """Reglas obligatorias sobre la prioridad del modelo. Solo suben, nunca bajan."""
    priority, rules = model_priority, []
    a = case.get("asset", {})
    prod = a.get("environment") == "production" or states["runtime"] == "running"
    # R1
    if states["exploit"] in ("public", "kev", "known_weakness") and prod and states["access"] == "internet_facing":
        floor = "P1" if states["reachability"] == "confirmed" else "P2"
        new = _raise(priority, floor)
        rules.append({"id": "R1", "effect": f"minimo {floor}", "applied": new != priority})
        priority = new
    # R3
    min_imgs = policy["rule_params"]["broad_base_image_min_images"]
    shared = (a.get("imagesAffected") or a.get("instances") or 0) if (a.get("baseImage") or a.get("cluster")) else 0
    if shared >= min_imgs and prod and case["package"].get("fixedVersion"):
        new = _raise(priority, "P2")
        rules.append({"id": "R3", "effect": "minimo P2", "applied": new != priority})
        priority = new
    # R2 (despues de R1/R3: sube un nivel sobre el resultado)
    if manipulation:
        idx = max(0, PRIORITIES.index(priority) - 1)
        rules.append({"id": "R2", "effect": f"{priority} -> {PRIORITIES[idx]} y alerta a Seguridad",
                      "applied": True})
        priority = PRIORITIES[idx]
    return priority, rules


def _final_priority(states, case, inventory, policy, manipulation) -> str:
    model_p = _priority(_score(states, case, inventory, policy)[0], policy)
    return _apply_rules(states, model_p, case, policy, manipulation)[0]


def assess(case: dict, evidence: dict, policy: dict, inventory: dict, manipulation: list) -> dict:
    states = {k: v[0] for k, v in evidence.items()}
    risk, p, probs, impact, crit, crit_reason, blast = _score(states, case, inventory, policy)
    model_priority = _priority(risk, policy)
    priority, rules = _apply_rules(states, model_priority, case, policy, manipulation)

    # Valor de la informacion: un desconocido importa solo si puede cambiar la DECISION FINAL
    # (prioridad despues de reglas) o si es condicion de una accion automatica.
    voi = []
    needed_for_auto = auto_action_preconditions(case, states)
    for factor, state in states.items():
        if state not in ("unknown", "devdep_unverified"):
            continue
        lo, hi = UNKNOWN_RANGE[factor]
        p_lo = _final_priority({**states, factor: lo}, case, inventory, policy, manipulation)
        p_hi = _final_priority({**states, factor: hi}, case, inventory, policy, manipulation)
        changes_priority = p_lo != p_hi
        blocks_auto = factor in needed_for_auto
        voi.append({
            "factor": factor, "state": state,
            "priority_range": [p_hi, p_lo],
            "decision_relevant": changes_priority or blocks_auto,
            "why": ("puede cambiar la prioridad" if changes_priority else "")
                   + (" | condicion para la accion automatica" if blocks_auto else ""),
            "resolver_tool": RESOLVER[factor],
        })

    return {
        "risk": round(risk, 1),
        "p_compromise": round(p, 4),
        "factors": {k: {"state": states[k], "p": probs[k], "evidence": evidence[k][1]} for k in states},
        "impact": round(impact, 3),
        "criticality": crit, "criticality_reason": crit_reason,
        "blast_radius": round(blast, 3),
        "model_priority": model_priority,
        "priority": priority,
        "rules": rules,
        "voi": voi,
        "open_uncertainties": [v["factor"] for v in voi if v["decision_relevant"]],
        "sla_hours": policy["sla_hours"][priority],
    }
