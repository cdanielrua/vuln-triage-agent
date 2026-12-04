"""Reportes: Markdown legible + JSON para integraciones."""
from __future__ import annotations

import json


def to_json(results, tb) -> str:
    return json.dumps({
        "policy_version": tb.policy["version"],
        "cases": [{
            "case_id": r["case"]["case_id"],
            "finding_ids": r["case"]["finding_ids"],
            "cve": r["case"]["cve"],
            "category": r["case"]["category"],
            "package": r["case"]["package"],
            "remediation_target": r["case"].get("remediation_target"),
            "correlation": r["case"].get("correlation", []),
            "assessment": r["assessment"],
            "plan": r["plan"],
            "step_status": r["step_status"],
            "manipulation": r["manipulation"],
            "summary": r["summary"],
        } for r in results],
        "pending_approvals": tb.approvals.data,
    }, indent=2, ensure_ascii=False, default=str)


def to_markdown(results, tb) -> str:
    L = [f"# Reporte de triage de vulnerabilidades", "",
         f"Politica `{tb.policy['version']}` · {sum(len(r['case']['finding_ids']) for r in results)} hallazgos "
         f"→ {len(results)} casos", "",
         "| Caso | Hallazgos | CVE | Tipo | Paquete | CVSS | P(compromiso) | Riesgo | Prioridad | Reglas | Responsable |",
         "|---|---|---|---|---|---:|---:|---:|---|---|---|"]
    for r in results:
        c, a = r["case"], r["assessment"]
        owner = "platform" if c["category"] == "os" and c["asset"].get("baseImage") else c["asset"].get("team", "-")
        flag = " ⚠️" if r["manipulation"] else ""
        rules = ", ".join(x["id"] for x in a["rules"] if x["applied"]) or "-"
        L.append(f"| {c['case_id']}{flag} | {', '.join(c['finding_ids'])} | {c['cve']} | {c['category']} | "
                 f"{c['package']['name']} | {c['cvss']} | {a['p_compromise']:.4f} | {a['risk']} | "
                 f"**{a['priority']}** | {rules} | {owner} |")
    L += ["", "## Detalle por caso", ""]
    for r in results:
        c, a = r["case"], r["assessment"]
        L.append(f"### {c['case_id']} — {c['package']['name']} ({c['cve']}) · {a['priority']}")
        L.append("")
        L.append("**Factores (red bayesiana):**")
        for k, v in a["factors"].items():
            L.append(f"- {k}: `{v['state']}` (p={v['p']}) — {v['evidence']}")
        L.append(f"- impacto = CVSS/10 × criticidad {a['criticality']} ({a['criticality_reason']}) "
                 f"× radio {a['blast_radius']} = {a['impact']}")
        L.append(f"- prioridad del modelo: {a['model_priority']}; reglas: "
                 + (", ".join(f"{x['id']} {x['effect']}{'' if x['applied'] else ' (sin efecto)'}" for x in a["rules"]) or "ninguna"))
        if a["voi"]:
            L.append("- incertidumbres: " + "; ".join(
                f"{v['factor']}={v['state']} → prioridad posible {v['priority_range'][0]}–{v['priority_range'][1]}"
                f"{' (relevante: ' + v['why'].strip(' |') + ')' if v['decision_relevant'] else ' (no cambia la decision)'}"
                for v in a["voi"]))
        if c.get("correlation"):
            L.append("- correlacion: " + "; ".join(c["correlation"]))
        if r["manipulation"]:
            L.append("- ⚠️ manipulacion: " + "; ".join(f"{h['indicator']} («{h['match']}»)" for h in r["manipulation"]))
        L.append("")
        L.append("**Plan:**")
        for s in r["plan"]:
            st = r["step_status"][s["step_id"]]
            extra = ""
            if "expected_loss" in s:
                el = s["expected_loss"]
                extra = f" — PE(auto)={el['el_auto']} vs PE(espera)={el['el_wait']} → {el['decision']}"
            status = st["status"] + (f" ({st['approval_request']} → {', '.join(st['approvers'])})"
                                     if st["status"] == "pending_approval" else "")
            L.append(f"{s['step_id'].split('/')[-1]}. [nivel {s['tier']}] `{s['action']}`: {s['description']}{extra} — *{status}*")
        if r["summary"]:
            L += ["", "**Resumen del agente:**", "", "> " + r["summary"].replace("\n", "\n> ")]
        L.append("")
    return "\n".join(L)
