"""Analisis de robustez por Monte Carlo.

Las probabilidades del modelo y las criticidades son priors de experto. Pregunta: si
estan mal, cambia la decision? Se muestrea cada prior de una Beta centrada en su valor
(concentracion k) y cada criticidad con +-30 %, y se recalcula la prioridad final
(modelo + reglas) de cada caso.

  python -m triage.montecarlo [--n 5000] [--k 10]
"""
from __future__ import annotations

import argparse
import copy
import random
from collections import Counter

from .agent import OfflineAgent
from .engine import ROOT, finalize, load_policy, prepare
from .data import load_json
from . import risk


def sample_policy(policy: dict, k: float, rng: random.Random) -> dict:
    p = copy.deepcopy(policy)
    for factor, states in p["probability_model"].items():
        for s, v in states.items():
            v = min(max(v, 1e-3), 1 - 1e-3)
            states[s] = rng.betavariate(v * k, (1 - v) * k)
    return p


def sample_inventory(inv: dict, rng: random.Random) -> dict:
    i = copy.deepcopy(inv)
    for group in ("services", "images"):
        for meta in i[group].values():
            for key in ("criticality", "max_derived_criticality"):
                if key in meta:
                    meta[key] = min(1.0, meta[key] * rng.uniform(0.7, 1.3))
    return i


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5000)
    ap.add_argument("--k", type=float, default=6.0, help="concentracion de la Beta (menor = mas incertidumbre)")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args(argv)

    policy = load_policy()
    findings = load_json(ROOT / "data" / "findings.json")
    inventory = load_json(ROOT / "data" / "inventory.json")
    # Evidencia investigada con la politica base (los estados no cambian, solo los priors)
    tb = prepare(findings, inventory, policy)
    OfflineAgent().run(tb)
    finalize(tb)
    evidence, cases, manip = tb.evidence, tb.cases, tb.manipulation

    rng = random.Random(args.seed)
    counts = {cid: Counter() for cid in cases}
    model_counts = {cid: Counter() for cid in cases}
    top2 = 0
    for _ in range(args.n):
        pol, inv = sample_policy(policy, args.k, rng), sample_inventory(inventory, rng)
        res = {cid: risk.assess(c, evidence[cid], pol, inv, manip.get(cid, [])) for cid, c in cases.items()}
        for cid, a in res.items():
            counts[cid][a["priority"]] += 1
            model_counts[cid][a["model_priority"]] += 1
        ranked = sorted(res, key=lambda c: (["P1", "P2", "P3", "P4"].index(res[c]["priority"]), -res[c]["risk"]))
        top2 += set(ranked[:2]) == {"CASE-001", "CASE-003"}

    base_a = {cid: risk.assess(c, evidence[cid], policy, inventory, manip.get(cid, []))
              for cid, c in cases.items()}
    base = {cid: a["priority"] for cid, a in base_a.items()}
    print(f"Monte Carlo: n={args.n}, Beta(k={args.k}) sobre priors, criticidad +-30 %\n")
    print(f"{'Caso':<14}{'Base':<6}{'P1':>7}{'P2':>7}{'P3':>7}{'P4':>7}   Estable   Solo modelo (sin reglas)")
    for cid in sorted(cases, key=lambda c: ["P1", "P2", "P3", "P4"].index(base[c])):
        c = counts[cid]
        row = "".join(f"{100 * c[p] / args.n:>6.1f}%" for p in ["P1", "P2", "P3", "P4"])
        mb = base_a[cid]["model_priority"]
        mc = model_counts[cid]
        print(f"{cid:<14}{base[cid]:<6}{row}   {100 * c[base[cid]] / args.n:>5.1f}%   "
              f"{mb} en {100 * mc[mb] / args.n:.1f}%")
    print("\nLectura: donde el modelo por si solo es inestable, las reglas obligatorias fijan la decision.")
    print(f"001 y 003 son los dos primeros en el {100 * top2 / args.n:.1f}% de las simulaciones")


if __name__ == "__main__":
    main()
