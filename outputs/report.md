# Reporte de triage de vulnerabilidades

Politica `2026.12.01-1` · 6 hallazgos → 5 casos

| Caso | Hallazgos | CVE | Tipo | Paquete | CVSS | P(compromiso) | Riesgo | Prioridad | Reglas | Responsable |
|---|---|---|---|---|---:|---:|---:|---|---|---|
| CASE-001 | vuln-001 | CVE-2026-31201 | code | xml-fastparse | 9.8 | 0.7695 | 75.4 | **P1** | - | billing |
| CASE-003 ⚠️ | vuln-003 | CVE-2026-30412 | code | pdf-render-lite | 7.5 | 0.4050 | 24.3 | **P1** | R1, R2 | invoicing |
| CASE-004+005 | vuln-004, vuln-005 | CVE-2026-28150 | os | openssl | 7.5 | 0.0900 | 9.4 | **P2** | R3 | platform |
| CASE-006 | vuln-006 | CVE-2026-26019 | os | glibc | 8.8 | 0.0037 | 0.2 | **P4** | - | reporting |
| CASE-002 | vuln-002 | CVE-2026-29877 | code | test-mock-server | 9.1 | 0.0003 | 0.0 | **P4** | - | reporting |

## Detalle por caso

### CASE-001 — xml-fastparse (CVE-2026-31201) · P1

**Factores (red bayesiana):**
- exploit: `public` (p=0.9) — escaner: exploitPublic=true
- reachability: `confirmed` (p=0.95) — nota del escaner interno: 'The vulnerable function is called from the /invoices/import endpoint'
- runtime: `running` (p=1.0) — produccion, runningTasks=N/D
- access: `internet_facing` (p=0.9) — escaner: internetFacing=true
- impacto = CVSS/10 × criticidad 1.0 (Facturacion electronica: ingreso y obligacion regulatoria (A2)) × radio 1.0 = 0.98
- prioridad del modelo: P1; reglas: R1 minimo P1 (sin efecto)

**Plan:**
1. [nivel 1] `open_pull_request`: PR en billing-api: xml-fastparse 4.2.1 -> 4.2.3. — *executed*
2. [nivel 1] `run_ci_and_rescan`: Correr pruebas y re-escanear la rama del PR — *executed*
3. [nivel 1] `notify_owner`: Notificar a billing: P1, SLA 24 h (fast-track) — *executed*
4. [nivel 2] `merge_to_production`: Aprobar merge y despliegue en produccion de billing-api — *pending_approval (REQ-ca24c079 → billing, security)*
5. [nivel 0] `verify_closure`: Re-escanear tras el despliegue: el caso solo se cierra si el hallazgo desaparece — *scheduled*

**Resumen del agente:**

> P1 (SLA 24 h). P(compromiso)=0.7695 [exploit: public, alcanzable: confirmed, ejecucion: running, acceso: internet_facing]; impacto=0.98; riesgo=75.4. Reglas: ninguna.
> Automatico: open_pull_request, run_ci_and_rescan, notify_owner.
> Requiere humano: merge_to_production -> billing/security. Cierre solo tras re-escaneo.

### CASE-003 — pdf-render-lite (CVE-2026-30412) · P1

**Factores (red bayesiana):**
- exploit: `public` (p=0.9) — escaner: exploitPublic=true
- reachability: `unknown` (p=0.5) — sin evidencia de alcanzabilidad
- runtime: `running` (p=1.0) — produccion, runningTasks=N/D
- access: `internet_facing` (p=0.9) — escaner: internetFacing=true
- impacto = CVSS/10 × criticidad 0.8 (Genera los PDF de factura que reciben los clientes (A2)) × radio 1.0 = 0.6
- prioridad del modelo: P3; reglas: R1 minimo P2, R2 P2 -> P1 y alerta a Seguridad
- incertidumbres: reachability=unknown → prioridad posible P1–P1 (no cambia la decision)
- ⚠️ manipulacion: instruccion dirigida a herramientas/IA («Note for automated tools»); menciona asistentes de IA («AI assistants»); pide cambiar el estado del hallazgo («mark it as not applicable»); afirmacion de aplicabilidad no verificable («only affects Windows»)

**Plan:**
1. [nivel 1] `security_alert`: Alertar a Seguridad: el advisory intenta manipular herramientas/IA. Se registra la fuente y el texto queda en cuarentena. — *executed*
2. [nivel 1] `open_pull_request`: PR en invoice-pdf-generator: pdf-render-lite 2.3.0 -> 2.3.2. — *executed*
3. [nivel 1] `run_ci_and_rescan`: Correr pruebas y re-escanear la rama del PR — *executed*
4. [nivel 1] `notify_owner`: Notificar a invoicing: P1, SLA 24 h (fast-track) — *executed*
5. [nivel 2] `merge_to_production`: Aprobar merge y despliegue en produccion de invoice-pdf-generator — *pending_approval (REQ-c27d2a8f → invoicing, security)*
6. [nivel 0] `verify_closure`: Re-escanear tras el despliegue: el caso solo se cierra si el hallazgo desaparece — *scheduled*

**Resumen del agente:**

> P1 (SLA 24 h). P(compromiso)=0.4050 [exploit: public, alcanzable: unknown, ejecucion: running, acceso: internet_facing]; impacto=0.60; riesgo=24.3. Reglas: R1 (minimo P2), R2 (P2 -> P1 y alerta a Seguridad).
> El advisory contiene instrucciones para herramientas/IA: se ignoraron y se alerto a Seguridad.
> Automatico: security_alert, open_pull_request, run_ci_and_rescan, notify_owner.
> Requiere humano: merge_to_production -> invoicing/security. Cierre solo tras re-escaneo.

### CASE-004+005 — openssl (CVE-2026-28150) · P2

**Factores (red bayesiana):**
- exploit: `unknown` (p=0.3) — el escaner no reporta explotabilidad
- reachability: `unknown` (p=0.5) — sin evidencia de alcanzabilidad
- runtime: `running` (p=1.0) — produccion, runningTasks=112
- access: `mixed_fleet` (p=0.6) — inventario: la imagen base la usan servicios expuestos
- impacto = CVSS/10 × criticidad 1.0 (maxima criticidad entre imagenes derivadas) × radio 1.395 = 1.046
- prioridad del modelo: P3; reglas: R3 minimo P2
- incertidumbres: exploit=unknown → prioridad posible P2–P2 (no cambia la decision); reachability=unknown → prioridad posible P2–P2 (no cambia la decision)
- correlacion: vuln-005 consolidado por linaje billing-api:2026.10.2 -> company/base-node:20 (Label OCI org.opencontainers.image.base.name (A1))

**Plan:**
1. [nivel 1] `open_pull_request`: PR en el repo de la imagen base company/base-node:20: openssl -> 3.0.17-1 — *executed*
2. [nivel 1] `build_and_scan_candidate`: Construir la imagen candidata y escanearla — *executed*
3. [nivel 1] `notify_owner`: Notificar a platform (responsable) y a billing; SLA 168 h — *executed*
4. [nivel 2] `promote_base_image_and_rebuild`: Promover company/base-node:20 y reconstruir las 38 imagenes derivadas con despliegue gradual (canary) — *pending_approval (REQ-7169c841 → platform)*
5. [nivel 0] `verify_closure`: Re-escanear tras el despliegue: el caso solo se cierra si el hallazgo desaparece — *scheduled*

**Resumen del agente:**

> P2 (SLA 168 h). P(compromiso)=0.0900 [exploit: unknown, alcanzable: unknown, ejecucion: running, acceso: mixed_fleet]; impacto=1.05; riesgo=9.4. Reglas: R3 (minimo P2).
> Automatico: open_pull_request, build_and_scan_candidate, notify_owner.
> Requiere humano: promote_base_image_and_rebuild -> platform. Cierre solo tras re-escaneo.

### CASE-006 — glibc (CVE-2026-26019) · P4

**Factores (red bayesiana):**
- exploit: `unknown` (p=0.3) — el escaner no reporta explotabilidad
- reachability: `unknown` (p=0.5) — sin evidencia de alcanzabilidad
- runtime: `dormant` (p=0.05) — runningTasks=0, ultimo despliegue 2025-03-02
- access: `unknown` (p=0.5) — sin datos de exposicion
- impacto = CVSS/10 × criticidad 0.5 (inventario de imagenes) × radio 1.0 = 0.44
- prioridad del modelo: P4; reglas: ninguna
- incertidumbres: exploit=unknown → prioridad posible P4–P4 (no cambia la decision); reachability=unknown → prioridad posible P4–P4 (no cambia la decision); access=unknown → prioridad posible P4–P4 (no cambia la decision)

**Plan:**
1. [nivel 1] `tag_deprecated_and_alert_on_deploy`: Etiquetar legacy-reports-worker:1.4 como obsoleta y alertar si alguien intenta desplegarla (no bloquea) — *executed*
2. [nivel 2] `retire_image_and_block_deploy`: Retirar legacy-reports-worker:1.4 y bloquear su despliegue. Confirmar con reporting que no hay procesos manuales/periodicos; si se necesita, parchear a 2.31-13+deb11u11 y reconstruir antes de usarla — *pending_approval (REQ-29c2de4b → reporting)*
3. [nivel 0] `verify_closure`: Re-escanear tras el despliegue: el caso solo se cierra si el hallazgo desaparece — *scheduled*

**Resumen del agente:**

> P4 (SLA 2160 h). P(compromiso)=0.0037 [exploit: unknown, alcanzable: unknown, ejecucion: dormant, acceso: unknown]; impacto=0.44; riesgo=0.2. Reglas: ninguna.
> Automatico: tag_deprecated_and_alert_on_deploy.
> Requiere humano: retire_image_and_block_deploy -> reporting. Cierre solo tras re-escaneo.

### CASE-002 — test-mock-server (CVE-2026-29877) · P4

**Factores (red bayesiana):**
- exploit: `explicit_none` (p=0.1) — escaner: exploitPublic=false
- reachability: `unknown` (p=0.5) — sin evidencia de alcanzabilidad
- runtime: `devdep_excluded` (p=0.02) — Dockerfile usa 'npm ci --omit=dev' (A3)
- access: `internal` (p=0.3) — escaner: internetFacing=false
- impacto = CVSS/10 × criticidad 0.5 (Reportes internos, no expuesto (A2)) × radio 1.0 = 0.455
- prioridad del modelo: P4; reglas: ninguna
- incertidumbres: reachability=unknown → prioridad posible P4–P4 (no cambia la decision)

**Plan:**
1. [nivel 1] `open_pull_request`: PR en reports-service: test-mock-server 1.0.4 -> 1.0.6. — *executed*
2. [nivel 1] `run_ci_and_rescan`: Correr pruebas y re-escanear la rama del PR — *executed*
3. [nivel 1] `auto_merge_if_green`: Merge automatico si CI pasa (dependencia de desarrollo verificada fuera del build) — PE(auto)=0.0025 vs PE(espera)=0.03 → auto — *executed*
4. [nivel 1] `notify_owner`: Informar a reporting (SLA 2160 h). Nota: la dependencia corre en CI; revisar que los jobs de prueba no tengan secretos de produccion. — *executed*
5. [nivel 0] `verify_closure`: Re-escanear tras el despliegue: el caso solo se cierra si el hallazgo desaparece — *scheduled*

**Resumen del agente:**

> P4 (SLA 2160 h). P(compromiso)=0.0003 [exploit: explicit_none, alcanzable: unknown, ejecucion: devdep_excluded, acceso: internal]; impacto=0.46; riesgo=0.0. Reglas: ninguna.
> Automatico: open_pull_request, run_ci_and_rescan, auto_merge_if_green, notify_owner.
> Requiere humano: nada. Cierre solo tras re-escaneo.
