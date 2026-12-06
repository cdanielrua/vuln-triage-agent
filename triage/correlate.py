"""Deduplicacion y correlacion por causa raiz.

1. Mismo (CVE, paquete, ecosistema/distro) => candidato a duplicado.
2. Se agrupan SOLO si el linaje lo confirma (imagen derivada -> imagen base) o si
   afectan el mismo activo. Sin linaje confirmado quedan separados y enlazados como
   "posible duplicado" (no se oculta un hallazgo por un supuesto).
3. El caso consolidado apunta a la causa raiz (la imagen base) y conserva los activos
   derivados y los ids originales para trazabilidad.
"""
from __future__ import annotations

import copy


def _root_target(f: dict, inventory: dict) -> tuple[str, str | None]:
    """(objetivo de remediacion, evidencia de linaje)."""
    a = f.get("asset", {})
    if a.get("baseImage"):
        return a["baseImage"], None
    img = a.get("image")
    if img:
        meta = inventory.get("images", {}).get(img, {})
        if meta.get("base_image"):
            return meta["base_image"], meta.get("lineage_evidence", "inventario")
        return img, None
    return a.get("repo") or a.get("service") or f["id"], None


def correlate(findings: list[dict], inventory: dict, audit) -> list[dict]:
    cases: dict[tuple, dict] = {}
    for f in findings:
        pkg = f.get("package", {})
        target, lineage = _root_target(f, inventory)
        key = (f["cve"], pkg.get("name"), pkg.get("distro") or pkg.get("ecosystem"), target)
        if key not in cases:
            case = copy.deepcopy(f)
            case["case_id"] = f"CASE-{f['id'].split('-')[-1]}"
            case["finding_ids"] = [f["id"]]
            case["remediation_target"] = target
            case["derived_assets"] = []
            case["correlation"] = []
            if lineage:
                case["derived_assets"].append(f.get("asset", {}).get("image"))
            cases[key] = case
            continue

        case = cases[key]
        case["finding_ids"].append(f["id"])
        case["case_id"] = "CASE-" + "+".join(i.split("-")[-1] for i in case["finding_ids"])
        a = f.get("asset", {})
        derived = a.get("image") or a.get("service")
        if derived and derived not in case["derived_assets"]:
            case["derived_assets"].append(derived)
        if not case["package"].get("fixedVersion") and pkg.get("fixedVersion"):
            case["package"]["fixedVersion"] = pkg["fixedVersion"]
            case["correlation"].append(f"fixedVersion completada desde {f['id']}")
        if a.get("baseImage") and not case["asset"].get("baseImage"):
            # El hallazgo de la imagen base tiene mayor alcance: pasa a ser el principal
            extra_team = case["asset"].get("team")
            case["asset"] = {**case["asset"], **a}
            if extra_team:
                case.setdefault("notify_teams", []).append(extra_team)
        elif a.get("team"):
            case.setdefault("notify_teams", []).append(a["team"])
        evidence = lineage or "mismo activo"
        case["correlation"].append(
            f"{f['id']} consolidado por linaje {derived} -> {target} ({evidence})"
        )
        audit.log("CORRELATED", case["finding_ids"], {
            "cve": f["cve"], "package": pkg.get("name"), "root_target": target,
            "evidence": evidence,
        })

    # Posibles duplicados sin linaje confirmado: se enlazan, no se fusionan
    by_cve: dict[tuple, list[dict]] = {}
    for c in cases.values():
        pkg = c["package"]
        # Incluye distro/ecosistema: el mismo CVE en Debian 11 y Debian 12 tiene correcciones distintas
        by_cve.setdefault((c["cve"], pkg.get("name"), pkg.get("distro") or pkg.get("ecosystem")), []).append(c)
    for group in by_cve.values():
        if len(group) > 1:
            ids = [c["case_id"] for c in group]
            for c in group:
                c["correlation"].append(f"posible duplicado sin linaje confirmado: {ids}")
            audit.log("POSSIBLE_DUPLICATE", ids, {"action": "verificacion humana del linaje"})

    # Completar fixedVersion entre casos del mismo CVE/paquete/distro
    for group in by_cve.values():
        fixed = next((c["package"].get("fixedVersion") for c in group if c["package"].get("fixedVersion")), None)
        for c in group:
            if fixed and not c["package"].get("fixedVersion"):
                c["package"]["fixedVersion"] = fixed
                c["correlation"].append("fixedVersion completada desde caso relacionado")
    return list(cases.values())
