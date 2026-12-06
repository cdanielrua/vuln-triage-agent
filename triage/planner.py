"""Plan de remediacion por caso y limite de automatizacion.

Niveles de accion:
  0 = lectura / verificacion        -> automatico
  1 = cambio reversible, bajo impacto (abrir PR, correr CI, notificar, etiquetar) -> automatico
  2 = privilegiado o irreversible (merge a produccion, promover imagen base, retirar,
      aceptar riesgo, marcar "no aplica")  -> requiere aprobacion humana firmada

Dentro del nivel 1, una accion automatica con efecto real (auto-merge) solo se ejecuta
si su perdida esperada es menor que la de esperar a un humano:
  PE(auto)   = P(error) * costo_error
  PE(espera) = riesgo * factor_latencia + esfuerzo_humano
"""
from __future__ import annotations


def _same_major(cur: str | None, fix: str | None) -> bool:
    if not cur or not fix:
        return False
    return cur.split(".")[0].split("-")[0] == fix.split(".")[0].split("-")[0]


def expected_loss_auto(assessment: dict, policy: dict, action: str) -> dict:
    au = policy["automation"]
    n_unknown = len(assessment["open_uncertainties"])
    p_err = min(1.0, au["base_error_probability"] + au["error_probability_per_unknown"] * n_unknown)
    el_auto = p_err * au["action_error_cost"][action]
    el_wait = (assessment["risk"] / 100) * au["human_latency_factor"] + au["human_effort_cost"]
    return {
        "p_error": round(p_err, 3), "el_auto": round(el_auto, 4), "el_wait": round(el_wait, 4),
        "decision": "auto" if el_auto < el_wait and n_unknown == 0 else "humano",
    }


def build_plan(case: dict, assessment: dict, manipulation: list, inventory: dict, policy: dict) -> list[dict]:
    a, pkg = case.get("asset", {}), case.get("package", {})
    fixed, cur = pkg.get("fixedVersion"), pkg.get("version")
    sla = assessment["sla_hours"]
    steps: list[dict] = []

    def add(action, tier, desc, approvers=None, **extra):
        steps.append({"step_id": f"{case['case_id']}/{len(steps) + 1}", "action": action, "tier": tier,
                      "description": desc, "approvers": approvers or [], **extra})

    if manipulation:
        add("security_alert", 1, "Alertar a Seguridad: el advisory intenta manipular herramientas/IA. "
            "Se registra la fuente y el texto queda en cuarentena.")

    if case["category"] == "code" and pkg.get("ecosystem") == "own-code":
        # Hallazgo en codigo propio (SAST): no hay version corregida que instalar
        team = a.get("team", "app-owner")
        loc = case.get("location", {})
        where = f"{a.get('repo')}:{loc.get('file')}:{loc.get('line')}"
        add("create_ticket", 1, f"Ticket para {team} con la ubicacion ({where}), el flujo de datos y la guia "
            f"de correccion de {case.get('cwe')}; SLA {sla} h")
        add("draft_fix_pull_request", 1, "El agente propone un PR en BORRADOR con la correccion (p. ej. consulta "
            "parametrizada) y una prueba que reproduce el ataque. Nunca se fusiona solo")
        add("add_ci_guardrail", 1, f"Agregar la regla de {case.get('cwe')} como bloqueante en el gate de CI del "
            "repositorio para evitar que el patron vuelva")
        add("merge_to_production", 2, f"Revision de codigo del equipo {team} y de Seguridad antes del merge",
            approvers=[team, "security"], repo=a.get("repo"), package=f"{case.get('cwe')}@{where}")
    elif case["category"] == "code":
        team = a.get("team", "app-owner")
        repo = a.get("repo")
        is_dev = pkg.get("scope") == "devDependency"
        version_note = "" if _same_major(cur, fixed) else " CAMBIO DE VERSION MAYOR: requiere revision humana."
        add("open_pull_request", 1, f"PR en {repo}: {pkg['name']} {cur} -> {fixed}.{version_note}",
            repo=repo, package=pkg["name"], to_version=fixed)
        add("run_ci_and_rescan", 1, "Correr pruebas y re-escanear la rama del PR")
        if is_dev:
            el = expected_loss_auto(assessment, policy, "auto_merge_dev_dependency")
            auto_ok = el["decision"] == "auto" and _same_major(cur, fixed)
            add("auto_merge_if_green", 1 if auto_ok else 2,
                "Merge automatico si CI pasa (dependencia de desarrollo verificada fuera del build)"
                if auto_ok else "Merge con aprobacion: hay incertidumbre sin resolver",
                approvers=[] if auto_ok else [team], expected_loss=el,
                repo=repo, package=pkg["name"], to_version=fixed)
            add("notify_owner", 1, f"Informar a {team} (SLA {sla} h). Nota: la dependencia corre en CI; "
                "revisar que los jobs de prueba no tengan secretos de produccion.")
        else:
            urgency = "fast-track" if assessment["priority"] == "P1" else "revision estandar"
            add("notify_owner", 1, f"Notificar a {team}: {assessment['priority']}, SLA {sla} h ({urgency})")
            add("merge_to_production", 2, f"Aprobar merge y despliegue en produccion de {repo}",
                approvers=[team, "security"], repo=repo, package=pkg["name"], to_version=fixed)
    else:  # os
        dormant = assessment["factors"]["runtime"]["state"] == "dormant"
        if dormant:
            img = a.get("image")
            team = a.get("team", "platform")
            add("tag_deprecated_and_alert_on_deploy", 1,
                f"Etiquetar {img} como obsoleta y alertar si alguien intenta desplegarla (no bloquea)")
            add("retire_image_and_block_deploy", 2,
                f"Retirar {img} y bloquear su despliegue. Confirmar con {team} que no hay procesos "
                "manuales/periodicos; si se necesita, parchear a "
                f"{fixed} y reconstruir antes de usarla", approvers=[team], repo=img)
        elif a.get("cluster"):
            cl = a["cluster"]
            add("open_pull_request", 1, f"PR en Terraform: launch template de {cl} con la AMI optimizada de ECS "
                f"que trae {pkg['name']} {fixed}", repo="infra-terraform", package=pkg["name"], to_version=fixed)
            add("notify_owner", 1, f"Notificar a platform: los contenedores comparten el kernel del host; una "
                f"escalada en el kernel es una via de escape de contenedor. SLA {sla} h")
            add("instance_refresh_with_drain", 2, f"Instance refresh gradual de las {a.get('instances', '?')} "
                "instancias con drenado de tareas (requiere reinicio)", approvers=["platform"],
                repo=cl, package=pkg["name"], to_version=fixed)
        elif a.get("baseImage"):
            base = a["baseImage"]
            notify = sorted(set(case.get("notify_teams", [])))
            add("open_pull_request", 1, f"PR en el repo de la imagen base {base}: {pkg['name']} -> {fixed}",
                repo=base, package=pkg["name"], to_version=fixed)
            add("build_and_scan_candidate", 1, "Construir la imagen candidata y escanearla")
            add("notify_owner", 1, f"Notificar a platform (responsable) y a {', '.join(notify) or 'equipos derivados'}; "
                f"SLA {sla} h")
            add("promote_base_image_and_rebuild", 2,
                f"Promover {base} y reconstruir las {a.get('imagesAffected', '?')} imagenes derivadas "
                "con despliegue gradual (canary)", approvers=["platform"],
                repo=base, package=pkg["name"], to_version=fixed)
        else:
            team = a.get("team", "platform")
            add("schedule_patch", 2, f"Parchear {pkg['name']} a {fixed} en ventana de mantenimiento",
                approvers=[team], package=pkg["name"], to_version=fixed)

    add("verify_closure", 0, "Re-escanear tras el despliegue: el caso solo se cierra si el hallazgo desaparece")
    return steps
