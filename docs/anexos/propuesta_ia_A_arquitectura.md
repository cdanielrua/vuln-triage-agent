Revisando el PDF original del reto de **Cloud Security Specialist de Alegra**, considero que la propuesta va bien encaminada, pero haría algunos cambios importantes antes de comenzar a programar.

La oportunidad es demostrar que puedes diseñar una arquitectura de seguridad autónoma, escalable y gobernable, no simplemente un script que clasifica vulnerabilidades.

Además, encaja directamente con tu experiencia desarrollando el motor de evaluación de arquitectura de seguridad en SURA, donde ya trabajaste con reglas, evidencias, automatización y decisiones de cumplimiento.

## **1. Arquitectura que propondría**

Arquitectura conceptual propuesta para producción. El prototipo implementaría principalmente las capas de inteligencia y decisión.

El principio arquitectónico central sería: **la IA interpreta, el motor de políticas decide y la automatización ejecuta bajo permisos controlados.**

## **2. Qué mejoraría de la propuesta inicial**

Hay varios detalles que podrían marcar la diferencia durante la entrevista técnica.

| Propuesta inicial            | Mejora propuesta                                                             |
| ---------------------------- | ---------------------------------------------------------------------------- |
| Clasificar por CVSS ajustado | Motor de riesgo contextual con reglas de escalamiento obligatorio            |
| Deduplicar por CVE y paquete | Correlacionar por CVE, paquete, versión, distribución y linaje del activo    |
| Detectar prompt injection    | Aislar datos no confiables y limitar las capacidades de la IA                |
| Abrir y fusionar PR          | Verificar posteriormente que la vulnerabilidad desapareció                   |
| Guardar registros            | Mantener evidencias, historial de decisiones y versión de las políticas      |
| Reaccionar ante hallazgos    | Incorporar controles preventivos antes del despliegue                        |
| Utilizar IA para resumir     | Utilizar IA también para contextualizar, investigar y proponer remediaciones |

En particular, el PDF pone la IA en el centro de la misión. No la limitaría exclusivamente a generar resúmenes, pero tampoco le permitiría aceptar riesgos o ejecutar cambios privilegiados por sí sola.

## **3. Motor matemático de priorización**

Podemos construir un modelo de riesgo interpretable, sin necesitar entrenar un modelo de machine learning.

Una primera propuesta sería:

\\[ R=100(0.30C+0.25E+0.20X+0.15A+0.10B) \\]

Donde:

| Variable | Significado                                |
| -------- | ------------------------------------------ |
| \\(C\\)  | Severidad CVSS normalizada                 |
| \\(E\\)  | Explotabilidad: EPSS, KEV, exploit público |
| \\(X\\)  | Exposición del activo                      |
| \\(A\\)  | Alcanzabilidad del componente vulnerable   |
| \\(B\\)  | Impacto operativo y alcance                |

Todos los factores se normalizan entre 0 y 1.

### **Simulador del motor de riesgo**

Modifica las variables para observar cómo cambia la prioridad.

Risk score

# **96.4 / 100**

P1 — Crítica

CVSS

9.80

Explotabilidad

1.00

Exposición

1.00

Alcanzabilidad

1.00

Impacto operativo

0.70

Restablecer ejemplo 001Modelo ilustrativo. Los pesos y umbrales son decisiones de diseño propuestas, no valores establecidos por Alegra ni calibrados con datos históricos.

Por encima del puntaje tendremos reglas obligatorias de seguridad. Por ejemplo, una vulnerabilidad explotable en producción, expuesta a internet y con evidencia de alcanzabilidad puede escalar directamente a P1.

También debemos distinguir entre un dato desconocido y un dato negativo. No saber si existe un exploit no significa que no exista.

## **4. Tratamiento de los seis casos**

Según los datos ficticios de las páginas 5 y 6 del PDF, propondría los siguientes resultados iniciales.

| Hallazgo               | Prioridad | Tratamiento                                                                          |
| ---------------------- | --------- | ------------------------------------------------------------------------------------ |
| 001 — xml-fastparse    | P1        | PR urgente y aprobación de billing.                                                  |
| 002 — test-mock-server | P4\*      | Actualización automática condicionada a verificar el aislamiento de desarrollo y CI. |
| 003 — pdf-render-lite  | P1        | Remediación prioritaria y alerta de manipulación.                                    |
| 004 — OpenSSL          | P2        | Actualizar imagen base y reconstruir derivados.                                      |
| 005 — OpenSSL          | P2        | Correlacionar con 004 y verificar linaje.                                            |
| 006 — glibc            | P4\*      | Proponer retiro y bloquear nuevos despliegues.                                       |

Hay tres matices importantes:

- **002:** una dependencia de desarrollo también puede comprometer el pipeline CI/CD. La prioridad baja debe estar condicionada a verificar su contexto.
- **004 y 005:** el JSON no demuestra explícitamente que la imagen de billing derive de la imagen base. Podemos correlacionarlas, pero debemos verificar el linaje antes de consolidar su remediación.
- **006:** tener cero tareas ejecutándose no garantiza que la imagen no vuelva a desplegarse. Debemos controlar esa posibilidad antes de cerrar el hallazgo.

Estas distinciones demuestran que no estamos tomando decisiones basadas en supuestos silenciosos.

## **5. Qué construiría en el repositorio**

Nombre propuesto: `vulnerability-intelligence-pipeline`.

vulnerability-intelligence-pipeline/

README.md

requirements.txt

main.py

data/

findings.json

asset_inventory.json

src/

normalizer.py

enrichment.py

correlation.py

risk_engine.py

ai_assistant.py

policy_engine.py

remediation.py

audit.py

policies/

risk_policy.yaml

automation_policy.yaml

tests/

test_risk_engine.py

test_prompt_injection.py

test_correlation.py

test_automation.py

dashboard/

app.py

outputs/

report.json

audit.jsonl

docs/

architecture.mmd

design.pdf

ai_conversations.md

Utilizaría Python, Pydantic, PyYAML, pytest y, si el tiempo alcanza, Streamlit para visualizar los resultados.

## **6. Un dashboard para la demostración**

No es obligatorio, pero podría aportar bastante valor en la entrevista.

### **Vulnerability Intelligence**

Security Operations Overview

Demo

Hallazgos recibidos

# **6**

Grupos de remediación

# **5\***

Prioridad crítica

# **2**

Alertas de manipulación

# **1**

#### **Distribución de prioridades por grupo**

P1

2

P2

1

P3

0

P4

2

**Untrusted advisory detected**

vuln-003 · Instrucción no autorizada identificada. No se permite modificar la decisión de aplicabilidad mediante texto externo.

Control de seguridad aplicado

Mockup conceptual, no resultados de una ejecución real. \*Cinco grupos suponiendo que se confirme el linaje entre 004 y 005.

## **7. Cómo organizaría los tres días**

### **Plan de ejecución**

0 de 12

**Día 1 — Motor funcional**

Extraer el JSON original

Definir modelo de datos y políticas

Implementar priorización y correlación

Implementar controles frente a prompt injection

**Día 2 — Integración**

Integrar el asistente de IA

Implementar decisiones y trazabilidad

Ejecutar pruebas unitarias

Construir dashboard y diagrama

**Día 3 — Entrega**

Redactar documento de máximo dos páginas

Generar reporte de los seis casos

Completar README y anexos

Ensayar presentación técnica

Ten presente que el 4 de diciembre de 2026 es viernes, no jueves. El PDF establece tres días desde la recepción; falta confirmar la hora exacta del correo.

## **8. Cómo enfocaría estratégicamente este reto**

Siendo la primera persona dedicada a seguridad en Alegra, no basta con demostrar conocimientos técnicos. También debes demostrar capacidad para establecer un modelo operativo de seguridad que otros equipos puedan adoptar.

Incluiría métricas como MTTR, tiempo hasta la clasificación, cumplimiento de SLA, porcentaje de remediaciones automatizadas, vulnerabilidades recurrentes y reducción de exposición al riesgo.

Esto posiciona la solución en cuatro dimensiones: **Cloud Security, DevSecOps, AI Security y Security Architecture.**

Mi recomendación es que construyamos el proyecto paso a paso, entendiendo cada módulo y cada decisión, para que puedas defenderlo ante cualquier pregunta de los entrevistadores.

Empezaría por el **modelo de datos, el motor matemático de riesgo y las políticas de decisión**. Es el núcleo del sistema y sobre él construiremos el resto. No comenzaría por AWS ni por el dashboard.