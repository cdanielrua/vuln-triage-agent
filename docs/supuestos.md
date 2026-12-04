# Supuestos

El reto pide que, si algo no está claro, se tome un supuesto razonable y se escriba. Los supuestos del inventario simulado (A1, A2, A3, A5 y A8) están marcados con su identificador en `data/inventory.json`.

| Id | Supuesto | Por qué es razonable | Qué pasa si es falso |
|---|---|---|---|
| A1 | `billing-api:2026.10.2` deriva de `company/base-node:20` | Es una imagen Node en Debian 12 con el mismo OpenSSL 3.0.15-1 que la imagen base. En producción se confirma con la etiqueta OCI `org.opencontainers.image.base.name` o con el SBOM | Los hallazgos 004 y 005 quedan como casos separados, enlazados como posible duplicado (hay una prueba para esto) |
| A2 | Criticidad: billing-api 1.0, invoice-pdf-generator 0.8, reports-service 0.5 | La facturación electrónica es el núcleo del negocio y una obligación regulatoria. Los reportes internos no están expuestos | Cambia el impacto. El Monte Carlo muestra que las prioridades se mantienen con ±30 % |
| A3 | El build de reports-service excluye las devDependencies (`npm ci --omit=dev`) | Es la práctica estándar en Node para imágenes de producción | Sin esa evidencia, el auto-merge de la 002 pasa a requerir aprobación humana (hay una prueba para esto) |
| A4 | Los CVE del reto no están en CISA KEV ni en EPSS | Son ficticios | El agente los trata como "desconocido" (prior 0,30), nunca como "sin exploit" |
| A5 | `legacy-reports-worker:1.4` no tiene tareas programadas registradas | `runningTasks=0` y último despliegue en marzo de 2025 | Por eso no se borra automáticamente: puede tener ejecuciones manuales o periódicas. El dueño confirma antes de retirarla |
| A6 | Los escáneres reportan `environment` de forma confiable | Es metadato del inventario, no texto libre | Si falta, el factor de ejecución queda "desconocido" |
| A7 | La alcanzabilidad de la 003 es desconocida | El reto no la reporta | No cambia la decisión: la 003 es P1 por las reglas R1 y R2 con o sin alcanzabilidad. El análisis de valor de la información lo detecta y no gasta una investigación en ello |
| A8 | Una escalada local en el kernel requiere ejecutar código en un contenedor primero | Es una vulnerabilidad local, no remota | Si existiera un vector remoto, el acceso pasa a "expuesto" y sube la prioridad |
| A9 | Los hallazgos 007 y 008 son ejemplos propios y ficticios | El enunciado permite agregar ejemplos y menciona SAST y kernel | — |

**Las probabilidades del modelo son priors de experto.** En producción se calibrarían con el histórico de incidentes de Alegra y con el EPSS real. El análisis de Monte Carlo (`python -m triage.montecarlo`) mide cuánto depende la decisión de esos valores.
