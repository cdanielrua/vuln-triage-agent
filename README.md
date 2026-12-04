# vuln-triage-agent

**En 30 segundos:** `pip install pyyaml pytest && python -m triage run --agent adversarial`. Verás las prioridades de los 6 hallazgos del reto y cómo un agente que cayó en la inyección de la vuln-003 intenta cerrarla y elevar privilegios, y el sistema se lo impide.

| Pregunta del reto | Dónde se responde |
|---|---|
| 1. Priorización, duplicados y ruido | `triage/risk.py` (red bayesiana, reglas, valor de la información) · `triage/correlate.py` · diseño §1 |
| 2. Código frente a SO | `triage/planner.py` · diagrama · diseño §2 |
| 3. Límite de la automatización | niveles en `triage/tools.py` · pérdida esperada en `planner.py` · diseño §3 |
| 4. Riesgos del pipeline | `triage/trust.py` · `AdversarialAgent` · `audit.py` · pruebas · diseño §4 |

Agente de triage de vulnerabilidades con barreras de seguridad. Lleva cada hallazgo (de código o de sistema operativo, en Linux) desde que se detecta hasta un caso con prioridad, plan de remediación, responsable y trazabilidad.

> **La IA investiga y redacta. El motor de políticas decide. Las herramientas ejecutan con permisos por niveles.**

Las barreras están en el código, no en el prompt. Aunque el modelo caiga en una inyección, no puede cerrar un hallazgo ni ejecutar una acción privilegiada (ver `--agent adversarial`).

## Ejecutar

Requiere Python 3.10 o superior.

```bash
pip install -r requirements.txt

python -m triage run                      # agente local determinista: sin red ni API key
python -m triage run --agent adversarial  # simula un LLM que cayó en la inyección del advisory
python -m pytest -q                       # 24 pruebas: decisiones, inyección, aprobaciones, auditoría, gate
python -m triage.montecarlo               # robustez de las prioridades ante priors inciertos
python -m triage run --findings data/findings_extended.json   # + 2 ejemplos propios: SAST y kernel
```

Con un LLM real (Claude):

```bash
export ANTHROPIC_API_KEY=...                # nunca en el repositorio
python -m triage run --agent claude         # modelo por defecto: claude-sonnet-5-5 (TRIAGE_MODEL o --model)
```

Flujo de aprobación humana:

```bash
python -m triage run                              # el merge de CASE-001 queda pendiente: REQ-ab050892
python -m triage approve REQ-ab050892 --as reporting   # rechazado: no es el equipo dueño
python -m triage approve REQ-ab050892 --as billing     # aprobado y firmado (HMAC)
python -m triage run                              # ahora el paso se ejecuta (simulado)
python -m triage verify-audit                     # verifica la cadena de hashes de la auditoría
```

Las salidas quedan en `outputs/`: `report.md`, `report.json`, `audit.jsonl` y `approvals.json`.

## Gate preventivo en CI

`python -m triage gate --baseline data/baseline.json` falla solo si aparece un hallazgo **nuevo** P1; lo ya conocido y en remediación no frena a los equipos. Corre en `.github/workflows/ci.yml` junto con las pruebas, con permisos de solo lectura y acciones fijadas por SHA.

## Servidor MCP

Las mismas herramientas, con las mismas barreras, están disponibles para cualquier cliente MCP (Claude Code, Claude Desktop u otros agentes). El servidor no ofrece ninguna herramienta para aprobar.

```bash
claude mcp add vuln-triage -- python -m triage.mcp_server   # Claude Code, desde la raíz del repo
```

## Resultado sobre los 6 ejemplos

| Vuln | Prioridad | Acción | Por qué |
|---|---|---|---|
| 001 xml-fastparse | **P1** (24 h) | PR automático a 4.2.3 + CI. Merge con aprobación de billing y Seguridad | Exploit público, alcanzable desde `/invoices/import`, expuesto a internet, en el servicio más crítico |
| 002 test-mock-server | **P4** (90 días) | PR y auto-merge si CI pasa | Dependencia de desarrollo verificada fuera del build. Pérdida esperada: auto 0,0025 frente a esperar 0,03 |
| 003 pdf-render-lite ⚠ | **P1** (24 h) | Alerta a Seguridad, PR a 2.3.2, merge con aprobación. Prohibido cerrarlo como "no aplica" | Exploit público y expuesto (R1: mínimo P2). El advisory intenta que la IA lo descarte: es manipulación (R2: sube a P1) |
| 004 openssl (imagen base) | **P2** (7 días) | Caso raíz: un solo arreglo en `company/base-node:20`; plataforma aprueba promover y reconstruir las 38 imágenes en canary | Exploit desconocido, pero una corrección elimina el hallazgo en 112 tareas (R3) |
| 005 openssl (billing-api) | **P2** (7 días) | Se consolida en el caso de la 004; se le completa la versión 3.0.17-1 y se notifica a billing | Mismo CVE y paquete; la imagen deriva de la base (supuesto A1). Sin linaje confirmado quedaría separada y enlazada |
| 006 glibc | **P4** (90 días) | No se parchea. Se etiqueta como obsoleta con alerta si se despliega; el dueño aprueba retirarla y bloquearla | `runningTasks=0` desde marzo de 2025. No se borra sola: puede tener ejecuciones manuales |

**Ejemplos propios** (`data/findings_extended.json`, los dos subtipos que menciona el enunciado): **007**, inyección SQL detectada por SAST en código propio, alcanzable y expuesta ⇒ P1, PR en borrador del agente, revisión humana y regla bloqueante en CI. **008**, escalada local en el kernel de 24 hosts ECS ⇒ P2, AMI nueva e instance refresh aprobado por plataforma.

El detalle (factores, reglas, incertidumbres y plan paso a paso) está en `outputs/report.md`. Una corrida con Claude real está en `docs/anexos/corrida_claude/`.

## Estructura

```
triage/
  data.py        normalización defensiva (claves, CVSS, campos faltantes)
  trust.py       niveles de confianza de los campos y detección de manipulación
  correlate.py   deduplicación por causa raíz con linaje de imagen
  risk.py        red bayesiana, reglas R1–R4 y valor de la información
  planner.py     plan por tipo (código / SO), niveles de acción y pérdida esperada
  tools.py       herramientas del agente, puerta de permisos y aprobaciones firmadas
  agent.py       ClaudeAgent · OfflineAgent · AdversarialAgent
  engine.py      orquestación e investigación de respaldo
  audit.py       auditoría encadenada por hash
  montecarlo.py  análisis de robustez
  mcp_server.py  servidor MCP
policies/policy.yaml   priors, umbrales, SLA, reglas y límites de automatización (versionado)
data/                  hallazgos del reto + inventario simulado (ver docs/supuestos.md)
docs/                  diagrama, documento de diseño, supuestos, anexos
.github/workflows/     CI: pruebas + gate preventivo
```

## Alcance de este prototipo

Está implementado y funciona: normalización, correlación, modelo de riesgo, reglas, valor de la información, planes, la puerta de permisos con aprobaciones firmadas, la auditoría, el agente con Claude (probado con la API real) y el modo sin conexión, el servidor MCP, el gate de CI y las pruebas.

Está simulado: el inventario, la inteligencia de amenazas y las acciones (los PR, despliegues y notificaciones no tocan sistemas reales). En producción, cada una de estas piezas se conecta a AWS y GitHub, como se describe en el documento de diseño.
