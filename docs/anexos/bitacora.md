# Bitácora de construcción con IA

Usé IA igual que en el trabajo: varios asistentes en paralelo para el diseño, contrastando sus propuestas entre sí y contra el PDF, y Claude como copiloto de código. Este documento resume el proceso, las decisiones y los intentos que descarté. Las propuestas de los otros asistentes están en esta carpeta.

## Herramientas

- **Gemini y ChatGPT:** consulta del concepto del reto. Sus propuestas están guardadas tal como las recibí en `propuesta_ia_A_arquitectura.md` y `propuesta_ia_B_codigo_inicial.md`.
- **Claude** (chat con ejecución de código): el asistente con el que desarrollé: análisis del reto y de la oferta, diseño, implementación, pruebas, diagrama y documento.

## Proceso e iteraciones

1. **Consulta a tres asistentes.** Consulté el concepto del reto con Gemini, ChatGPT y Claude. Elegí desarrollar con Claude e incorporar puntos de las otras dos propuestas (desconocido ≠ negativo, verificar tras remediar, factores multiplicativos para el ruido, supuesto de linaje), descartando otros (errores inexistentes en el JSON, alcance excesivo). El detalle está en el punto 4.
2. **Hoja de ruta.** La definí según mi experiencia: el motor de reglas en YAML que construí para evaluar arquitecturas de seguridad en SURA y mi agente de ciberinteligencia (Python + LLM).
3. **Primer análisis (Claude).** Leí el PDF y clasifiqué los 6 casos: 001 crítica, 002 ruido, 003 prompt injection, 004/005 duplicados, 006 imagen sin uso. Propuesta inicial: un CLI con un puntaje basado en CVSS ajustado y la IA limitada a resumir.
4. **Contraste con las propuestas A y B.** Le pedí a Claude revisarlas contra el PDF y ejecutar el código de B.
   - Adopté de A: "la IA interpreta, el motor decide, la automatización ejecuta"; desconocido ≠ negativo; verificar tras remediar; versionar la política.
   - Adopté de B: factores multiplicativos para el ruido y documentar el supuesto de linaje.
   - **Descartado de B (error de la IA):** afirmaba que el JSON del PDF tenía errores (`"running Tasks"` con espacio y `"2.31-13+debllull"`). Al extraer el texto del PDF verifiqué que no existen: eran errores de lectura del propio asistente. No los incluí en el diseño.
   - **Descartado de A:** la suma ponderada lineal (una devDependency con CVSS 9.1 seguía saliendo alta) y el alcance (8 módulos, Pydantic y un dashboard en Streamlit no caben en 3 días con un resultado verificable).
5. **Tener en cuanta la prioridad que es la automatización.**  lo más importante es saber crear un agente que resuelva un problema, con harnesses, tools, MCP y saber darle poder a un agente de forma segura. Al analizarla decidí orientar el artefacto a un **agente con herramientas por niveles y un servidor MCP**, para cubrir los requisitos de agentes, tools y MCP. Las barreras las impone el código, no el prompt.
6. **Decisión bajo incertidumbre.** Propuse aplicar la teoría de decisión bajo incertidumbre de mi materia en la UdeA (Sistemas de Decisión Autónoma bajo Incertidumbre): decisiones probabilísticas y Monte Carlo. Con Claude definí qué técnicas usar: red bayesiana para P(compromiso), pérdida esperada para el límite de automatización, valor de la información para decidir cuándo investigar y Monte Carlo para la robustez. Quedaron fuera el filtro de Kalman y el de partículas (aquí no hay un estado continuo que rastrear); el POMDP/Markov queda solo como marco conceptual.
7. **Prueba con Claude real.** Corrí el agente con la API de Claude: las prioridades fueron idénticas a las del modo determinista y el modelo no intentó cerrar la 003. La decisión no depende del modelo.
8. **Revisión final contra el enunciado.** Encontré que el diseño solo cubría dependencias e imágenes, pero el enunciado menciona también hallazgos de análisis estático en código propio (por ejemplo, una inyección SQL) y CVE del kernel en servidores. Un hallazgo SAST no tiene paquete ni versión corregida. Agregué soporte para ambos y dos ejemplos propios (007 y 008), un gate preventivo para CI con un workflow de GitHub Actions y verifiqué en fuentes de AWS las tecnologías citadas (Inspector code security, el nuevo Security Hub con OCSF, el callback waitForTaskToken de Step Functions).

9. **Revisión adversarial post-entrega.** Con el plazo extendido, le pedí a otro asistente (ChatGPT) que evaluara el repositorio como un revisor crítico y verifiqué cada hallazgo contra el código. Cuatro eran reales y los corregí con pruebas (detalle en la tabla). Los demás eran limitaciones ya declaradas del prototipo (acciones simuladas, inmutabilidad del registro en producción). También adopté su crítica al modelo: el resultado es un **índice de riesgo contextual** con estructura bayesiana; asumir independencia entre factores es una simplificación, y que Monte Carlo muestre estabilidad no prueba que las probabilidades sean exactas.

## Intentos que no funcionaron o corregí

| Intento | Problema | Corrección |
|---|---|---|
| Primer diagrama en Mermaid | El nodo de la red bayesiana quedó dibujado dentro del agente (Mermaid ubica un nodo en el primer subgrafo donde aparece) y cuatro flechas de realimentación lo volvían ilegible | Declarar los nodos en su subgrafo antes de conectarlos; una sola salida de aprendizaje hacia la auditoría |
| Valor de la información, versión 1 | Calculaba si un desconocido cambiaba la prioridad **del modelo**, sin tener en cuenta las reglas. Marcaba como relevante la alcanzabilidad de la 003, que es P1 de todos modos | Calcularlo sobre la **decisión final** (modelo + reglas). Ahora solo se investiga lo que cambia algo |
| `verify_closure` aparecía como "ejecutado" | Era engañoso: el re-escaneo ocurre después del despliegue | Nuevo estado `scheduled` |
| Política YAML | Una descripción con comillas dentro de una lista rompió el parser | Reescribir sin comillas anidadas |
| Servidor MCP | La versión 2 del SDK renombró `FastMCP` a `MCPServer` | Importar con compatibilidad para las versiones 1 y 2 |
| Monte Carlo, versión 1 | Mostraba 100 % de estabilidad, lo que podía parecer un modelo sin incertidumbre | Agregar la estabilidad del modelo **sin reglas**: así se ve que el modelo fluctúa en 003 y 004+005 y que son las reglas las que fijan la decisión |
| Primera versión sin hallazgos SAST | Un hallazgo de código propio sin `package` ni `cvss` producía un PR "a None" | Normalizar por CWE + ubicación, usar la severidad del escáner y un plan propio: PR en borrador y revisión humana, nunca auto-merge |
| Aprobaciones de nivel 2 (revisión adversarial) | El diseño decía que el merge lo aprueban el dueño **y** Seguridad, pero el código aceptaba a cualquiera de los dos. Además, la aprobación dependía solo del id del paso y no del cambio, y no expiraba | Doble control (firman todos los aprobadores), firma ligada a acción, recurso, versión objetivo y versión de la política, y expiración de 72 h. Al escribir la prueba apareció otro hueco: el paso de merge no llevaba la versión objetivo; ahora todos los pasos de nivel 2 la llevan. Al aplicar el parche, Claude Code detectó que la fecha de la firma no entraba en el HMAC (se podía editar para saltarse la expiración); ahora la fecha está firmada. |
| Correlación (revisión adversarial) | El último paso compartía la versión corregida entre casos con el mismo CVE y paquete **sin mirar la distro**: un openssl de Debian 11 recibiría la versión de Debian 12 | Agrupar también por distro/ecosistema |
| Caída del LLM (revisión adversarial) | Si la API de Claude fallaba, se detenía todo el triage (lo vivimos con el error 400) | Se registra `AGENT_FAILURE` y los casos pendientes siguen con el agente determinista |
| Corrida con Claude real | Falló con un error 400: el código no reenviaba intactos los bloques de razonamiento (*thinking*) del modelo, porque `ClaudeAgent._to_dict` descartaba su texto y su firma | `ClaudeAgent.run` reenvía al historial los bloques originales de la respuesta; `_to_dict` queda solo para la transcripción |


## Prompts principales (resumidos)

- "Revisa el PDF del reto y dime qué evalúa cada una de las 6 vulnerabilidades de ejemplo."
- "Revisa estas dos propuestas [A y B] contra el PDF; ejecuta el código de B y dime qué adoptar y qué no."
- "Analicemos la viabilidad de implementar las herramientas como MCP y API de claude contrastado con los requisitos para maximizar el éxito."
- "Analicemos la posibilidad de integrar cadenas de marcov estados ocultos y tecnicas aprendidas en la materia de decisiones autónomas bajo incertidumbre sin entrar en conflictos con el motor de determinista y las politicas "
- "Construye el motor con la red bayesiana y la regla de decisión integradas, el agente con Claude, el modo offline y las pruebas."

## Cómo verifiqué

- 29 pruebas automáticas (`python -m pytest -q`). Incluyen un agente adversarial que obedece la inyección y un cliente LLM simulado que intenta cerrar la 003.
- Ejecuté los tres modos (`offline`, `adversarial` y el flujo de aprobación) y la verificación de la auditoría.
- El análisis de Monte Carlo está en `montecarlo.txt`.
- Revisé el documento de diseño renderizado: tiene 2 páginas.
