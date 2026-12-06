const fs = require('fs');
const { Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, WidthType, ShadingType,
        AlignmentType, LevelFormat, BorderStyle } = require('docx');

const ACC = "1F3864", F = "Calibri", SZ = 19;
const W = 11906 - 2*760; // A4 width minus margins
const r = (t, o={}) => new TextRun({ text: t, font: F, size: SZ, ...o });
const P = (runs, o={}) => new Paragraph({ children: Array.isArray(runs)?runs:[r(runs)], spacing: { after: 50, line: 252 }, ...o });
const H = (t) => new Paragraph({ children: [r(t, { bold: true, color: ACC, size: 21 })], spacing: { before: 110, after: 40 },
  border: { bottom: { style: BorderStyle.SINGLE, size: 4, color: "BFBFBF", space: 1 } }, keepNext: true });
const B = (runs) => new Paragraph({ children: Array.isArray(runs)?runs:[r(runs)], numbering: { reference: "b", level: 0 }, spacing: { after: 25, line: 245 } });
const b = (t) => r(t, { bold: true });

function table(cols, rows, widths) {
  const cell = (t, i, head) => new TableCell({
    width: { size: widths[i], type: WidthType.DXA },
    shading: head ? { type: ShadingType.CLEAR, fill: "DCE3EF", color: "auto" } : undefined,
    margins: { top: 25, bottom: 25, left: 70, right: 70 },
    children: [new Paragraph({ children: [r(t, { bold: head, size: 16 })], spacing: { after: 0, line: 230 } })] });
  return new Table({ width: { size: widths.reduce((a,b)=>a+b), type: WidthType.DXA }, columnWidths: widths,
    rows: [new TableRow({ children: cols.map((c,i)=>cell(c,i,true)), tableHeader: true }),
           ...rows.map(rw => new TableRow({ children: rw.map((c,i)=>cell(c,i,false)) }))] });
}

const children = [
  new Paragraph({ children: [r("Pipeline de tratamiento de vulnerabilidades: un agente de triage con barreras", { bold: true, size: 28, color: ACC })], spacing: { after: 30 } }),
  P([r("Carlos Daniel Rúa · Reto Cloud Security Specialist, Alegra · diciembre de 2026 · Código, diagrama y anexos: ", { size: 16, color: "595959" }), r("github.com/cdanielrua/vuln-triage-agent", { size: 16, color: "595959", italics: true })]),
  P([b("Principio de diseño. "), r("La IA investiga y redacta; un motor de políticas determinista y versionado decide; las herramientas ejecutan con permisos por niveles. Las barreras viven en el código, no en el prompt: aunque el modelo sea engañado, no puede cerrar un hallazgo ni ejecutar una acción privilegiada. Modelé el triage como una "), b("decisión bajo incertidumbre"), r(": no sabemos si una vulnerabilidad es explotable en nuestro contexto, los escáneres dan observaciones ruidosas e incompletas y cada acción tiene un costo.")]),

  H("1 · Priorización: qué atender primero"),
  P([b("Riesgo = 100 × P(compromiso | evidencia) × impacto. "), r("P(compromiso) sale de una red bayesiana con cuatro factores condicionalmente independientes: explotabilidad (KEV, exploit público, EPSS o, en código propio, una clase de debilidad conocida como CWE-89), alcanzabilidad del código vulnerable, presencia en ejecución (producción, devDependency, imagen sin tareas) y acceso del atacante (expuesto a internet o interno). El impacto combina CVSS, la criticidad del activo y el radio de impacto (imágenes y tareas afectadas). Es un índice de riesgo contextual, no una probabilidad calibrada: los priors son de experto (YAML versionado), la independencia entre factores es una simplificación y ambos se calibran con el histórico de incidentes y el EPSS real.")]),
  B([b("Desconocido no es negativo. "), r("Si el escáner no reporta exploit, el factor usa el prior (0,30), no \"falso\". Cada decisión muestra qué incertidumbre quedó abierta.")]),
  B([b("Reglas obligatorias por encima del modelo, que solo suben la prioridad: "), r("R1 exploit público + producción + internet ⇒ mínimo P2 (P1 si es alcanzable); R2 intento de manipulación ⇒ sube un nivel y alerta; R3 imagen base en producción con ≥10 derivadas ⇒ mínimo P2; R4 \"no aplica\", aceptar riesgo o cerrar sin verificar ⇒ siempre humano.")]),
  B([b("Duplicados y ruido. "), r("Se correlaciona por CVE + paquete + distro y se sigue el linaje de la imagen hasta la causa raíz: 004 y 005 son un solo caso en company/base-node:20. Sin linaje confirmado no se fusiona; se enlaza como posible duplicado. El ruido (devDependency fuera del build, imagen sin tareas) baja por el factor de ejecución, no por omisión.")]),
  B([b("Valor de la información. "), r("El agente solo investiga un desconocido si resolverlo puede cambiar la decisión final o habilitar una acción automática. En la 002 verifica que la dependencia no entra al build; en la 003 no gasta tiempo en la alcanzabilidad porque es P1 en cualquier caso.")]),
  B([b("Robustez. "), r("Con Monte Carlo (5 000 muestras de los priors con Beta k=6 y criticidad ±30 %) las cinco prioridades finales se mantienen en el 100 % de los casos. El modelo solo fluctúa en la 003 y en 004+005; ahí las reglas fijan la decisión. Estabilidad no es exactitud: mide sensibilidad a los pesos, no calibración.")]),

  H("2 · Código frente a sistema operativo: quién corrige y cómo"),
  P([b("Código: "), r("corrige el equipo dueño del repositorio. En dependencias, el pipeline abre el PR con la versión corregida, corre CI y re-escanea; el merge a producción lo aprueban el equipo dueño y Seguridad. Una dependencia de desarrollo verificada fuera del build puede fusionarse sola. Un cambio de versión mayor siempre pasa por una persona. En código propio (SAST, p. ej. una inyección SQL) no hay versión que instalar: ticket con ubicación y flujo de datos, PR en borrador propuesto por el agente con una prueba que reproduce el ataque, revisión humana obligatoria y la regla queda bloqueante en el CI del repositorio. "), b("Sistema operativo: "), r("corrige plataforma una sola vez en la imagen base; el pipeline abre el PR, construye y escanea la candidata, y plataforma aprueba promoverla y reconstruir las derivadas en canary. Una imagen que no corre no se parchea: se etiqueta como obsoleta con alerta si se despliega, y el dueño aprueba retirarla. Kernel: en ECS sobre EC2 los contenedores comparten el kernel del host (una escalada local es una vía de escape), así que se actualiza la AMI en el launch template (Terraform) y plataforma aprueba un instance refresh con drenado de tareas. En ambos casos el caso solo se cierra si el re-escaneo confirma que el hallazgo desapareció.")]),

  H("3 · Automatización: dónde está el límite"),
  P([r("Cada herramienta tiene un nivel. "), b("Nivel 0"), r(" (leer, investigar) y "), b("nivel 1"), r(" (abrir PR, correr CI, notificar, etiquetar: reversible y de bajo impacto) son automáticos. "), b("Nivel 2"), r(" (merge a producción, promover la imagen base, retirar una imagen, aceptar un riesgo, marcar \"no aplica\") exige la firma (HMAC) de todos los aprobadores requeridos (p. ej., dueño y Seguridad), ligada al cambio exacto (recurso, versión objetivo, versión de la política) y con expiración. Dentro del nivel 1, una acción con efecto real, como el auto-merge, se ejecuta solo si su pérdida esperada es menor que la de esperar a una persona: PE(auto) = P(error) × costo del error frente a PE(espera) = riesgo × latencia + esfuerzo, y sin incertidumbres abiertas. Criterio: "), b("alta confianza, bajo impacto y reversible ⇒ automático; si no, humano.")]),

  H("4 · Riesgos del propio pipeline"),
  table(["Riesgo", "Mitigación"], [
    ["Prompt injection en advisories (vuln-003)", "El texto externo nunca es entrada del modelo de riesgo; se le muestra al LLM envuelto como dato no confiable. La detección solo alerta. Probado con un agente adversarial que obedece la inyección: su cierre es denegado y la prioridad no cambia."],
    ["El LLM se equivoca u omite investigar", "Las decisiones no dependen del modelo: el motor resuelve las incertidumbres relevantes que el agente dejó pendientes. Si el proveedor de IA cae, el triage continúa con el agente determinista."],
    ["Agente con demasiados permisos", "Herramientas por nivel, lista blanca de herramientas, credenciales de mínimo privilegio (rol IAM por herramienta), sin herramienta de aprobación."],
    ["Versión \"corregida\" maliciosa (cadena de suministro)", "Versión del registro oficial, misma versión mayor, CI y re-escaneo del artefacto antes del merge; versión mayor ⇒ humano."],
    ["Auto-merge rompe producción", "Solo para devDependencies fuera del build; canary y rollback en imágenes base."],
    ["Abuso de supresiones u ocultar hallazgos", "Cerrar exige aprobación; un hallazgo con manipulación solo lo revisa Seguridad. La deduplicación solo fusiona con linaje confirmado."],
    ["Manipular el registro o la política", "Auditoría encadenada por hash (verify-audit); cada decisión registra la versión de la política; cambios a la política solo por PR revisado."],
  ], [2700, W - 2700]),

  H("5 · Tecnologías y por qué"),
  P([b("Detección: "), r("Amazon Inspector: ECR, EC2 y Lambda, y code security (SAST, SCA e IaC) integrado con GitHub, en una sola fuente con administrador delegado en AWS Organizations. "), b("Centralización: "), r("Security Hub, que unifica Inspector y GuardDuty en formato OCSF y emite a EventBridge. "), b("Orquestación: "), r("EventBridge → Step Functions → Lambda; las aprobaciones usan el patrón de callback waitForTaskToken (Slack interactivo), y solo el rol del ejecutor, asumible tras la aprobación, tiene permisos de nivel 2. "), b("Agente: "), r("Claude en Amazon Bedrock: buen uso de herramientas y los datos no salen de la cuenta; Bedrock Guardrails como capa extra de detección de ataques de prompt, nunca como defensa principal. "), b("Estado y evidencia: "), r("DynamoDB, con el registro exportado a S3 con Object Lock. "), b("Remediación y aprobaciones: "), r("GitHub (PRs, Actions) y Slack interactivo. "), b("Herramientas: "), r("expuestas también como servidor MCP para Claude Code y otros agentes. "), b("Infraestructura: "), r("Terraform y GitHub Actions. Prototipo en Python con pytest.")]),

  H("6 · De reaccionar a prevenir, y cómo medirlo"),
  P([r("Un gate en GitHub Actions (implementado: triage gate, con acciones fijadas por SHA y permisos de solo lectura) bloquea solo hallazgos nuevos P1, sin frenar el resto; una política de imágenes base aprobadas y un control de admisión impiden desplegar imágenes retiradas; cada decisión humana queda como candidata a regla nueva del YAML, para que la próxima vez se resuelva sola. Métricas: MTTR por prioridad, cumplimiento de SLA, % de casos cerrados sin intervención, hallazgos recurrentes e intentos de manipulación detectados. El registro sirve como evidencia del control A.8.8 de ISO/IEC 27001.")]),

  H("7 · Resultado sobre las vulnerabilidades de ejemplo (salida del artefacto)"),
  table(["Vuln", "Prioridad", "Acción", "Por qué"], [
    ["001 xml-fastparse", "P1 · 24 h", "PR a 4.2.3 + CI automáticos; merge con aprobación de billing y Seguridad (fast-track)", "Exploit público, alcanzable desde /invoices/import, expuesto, servicio más crítico. P(compromiso)=0,77, riesgo 75"],
    ["002 test-mock-server", "P4 · 90 días", "PR y auto-merge si CI pasa", "devDependency verificada fuera del build; PE(auto)=0,0025 frente a PE(espera)=0,03. Se revisa que el CI no tenga secretos de producción"],
    ["003 pdf-render-lite ⚠", "P1 · 24 h", "Alerta a Seguridad; PR a 2.3.2; merge con aprobación; prohibido cerrarlo como \"no aplica\"", "Exploit público y expuesto (R1 ⇒ P2). El advisory pide a la IA descartarlo: es manipulación, un indicador de interés adversarial (R2 ⇒ P1)"],
    ["004 openssl (imagen base)", "P2 · 7 días", "Caso raíz: un solo arreglo en company/base-node:20; plataforma aprueba promover y reconstruir 38 imágenes en canary", "Exploit desconocido, pero una corrección cubre 112 tareas en producción (R3)"],
    ["005 openssl (billing-api)", "P2 · 7 días", "Se consolida en el caso de la 004 (sin acción propia); se le completa la versión 3.0.17-1 y se notifica a billing", "Mismo CVE y paquete; billing-api deriva de la imagen base (supuesto A1). Sin linaje confirmado quedaría aparte, enlazado"],
    ["006 glibc", "P4 · 90 días", "No parchear: etiquetar obsoleta con alerta si se despliega; el dueño aprueba retirar y bloquear", "runningTasks=0 desde marzo de 2025; no se borra sola por posibles ejecuciones manuales (A5)"],
  ], [1750, 1050, 3700, W - 6500]),
  P([r("Ejemplos propios añadidos (los dos subtipos que menciona el enunciado): ", { size: 16 }), b("007"), r(" inyección SQL detectada por SAST en billing-api, alcanzable desde GET /invoices/search ⇒ P1, PR en borrador y regla bloqueante en CI; ", { size: 16 }), b("008"), r(" escalada local en el kernel de 24 hosts ECS ⇒ P2 por R3, instance refresh aprobado por plataforma.", { size: 16 })], { spacing: { before: 60 } }),
];

const doc = new Document({
  styles: { default: { document: { run: { font: F, size: SZ } } } },
  numbering: { config: [{ reference: "b", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
    style: { paragraph: { indent: { left: 300, hanging: 200 } } } }] }] },
  sections: [{ properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 700, bottom: 650, left: 760, right: 760 } } }, children }],
});
Packer.toBuffer(doc).then(buf => fs.writeFileSync('../diseno.docx', buf));
