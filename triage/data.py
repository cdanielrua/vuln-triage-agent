"""Carga y normalizacion defensiva de hallazgos de escaneres heterogeneos."""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

REQUIRED = ("id", "category")
SEVERITY_TO_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0}


def load_json(path: str | Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _camel(key: str) -> str:
    """'running Tasks' / 'running_tasks' -> 'runningTasks'."""
    parts = [p for p in re.split(r"[\s_\-]+", key.strip()) if p]
    if len(parts) <= 1:
        return key.strip()
    return parts[0][0].lower() + parts[0][1:] + "".join(p[:1].upper() + p[1:] for p in parts[1:])


def _normalize_keys(obj):
    if isinstance(obj, dict):
        return {_camel(k): _normalize_keys(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize_keys(v) for v in obj]
    return obj


def normalize(raw: dict) -> tuple[dict, list[str]]:
    """Normaliza un hallazgo. Devuelve (hallazgo, advertencias de calidad de datos)."""
    f = _normalize_keys(copy.deepcopy(raw))
    warnings = []
    for k in REQUIRED:
        if k not in f:
            warnings.append(f"falta el campo obligatorio '{k}'")
    f.setdefault("asset", {})
    f["category"] = str(f.get("category", "")).lower()
    if f["category"] not in ("code", "os"):
        warnings.append(f"categoria desconocida '{f['category']}'")
    if not f.get("cve") and not f.get("cwe"):
        warnings.append("sin CVE ni CWE")
    if not f.get("cve"):
        # Hallazgo de codigo propio (SAST): se identifica por CWE + ubicacion
        loc = f.get("location", {})
        f["cve"] = f"{f.get('cwe', 'SAST')}@{loc.get('file', '?')}:{loc.get('line', '?')}"
    if "package" not in f:
        loc = f.get("location", {})
        f["package"] = {"name": f"{f.get('cwe', 'SAST')} (propio)", "ecosystem": "own-code",
                        "file": loc.get("file")}
    if f.get("cvss") is None and str(f.get("severity", "")).lower() in SEVERITY_TO_CVSS:
        f["cvss"] = SEVERITY_TO_CVSS[str(f["severity"]).lower()]
        warnings.append(f"sin CVSS: se usa la severidad del escaner ({f['severity']})")
    try:
        f["cvss"] = float(f.get("cvss"))
        if not 0 <= f["cvss"] <= 10:
            raise ValueError
    except (TypeError, ValueError):
        warnings.append("CVSS ausente o invalido; se usa 10 (conservador)")
        f["cvss"] = 10.0
    pkg = f.get("package", {})
    if not pkg.get("fixedVersion") and pkg.get("ecosystem") != "own-code":
        warnings.append("sin version corregida (se intentara completar por correlacion)")
    img = f["asset"].get("image")
    if isinstance(img, str):
        f["asset"]["image"] = img.replace(" ", "")
    return f, warnings
