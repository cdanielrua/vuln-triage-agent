"""CLI.

  python -m triage run [--agent offline|claude|adversarial]
  python -m triage approve REQ-xxxx --as billing
  python -m triage verify-audit
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .audit import AuditLog
from .engine import ROOT, run
from .report import to_json, to_markdown
from .tools import ApprovalStore

OUT = ROOT / "outputs"


def main(argv=None):
    p = argparse.ArgumentParser(prog="triage", description="Agente de triage de vulnerabilidades con barreras")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--agent", choices=["offline", "claude", "adversarial"], default="offline")
    r.add_argument("--findings", default=str(ROOT / "data" / "findings.json"))
    r.add_argument("--inventory", default=str(ROOT / "data" / "inventory.json"))
    r.add_argument("--model", default=None)
    a = sub.add_parser("approve")
    a.add_argument("request_id")
    a.add_argument("--as", dest="approver", required=True)
    sub.add_parser("verify-audit")
    g = sub.add_parser("gate", help="Control preventivo para CI: falla si hay hallazgos NUEVOS de prioridad bloqueante")
    g.add_argument("--findings", default=str(ROOT / "data" / "findings.json"))
    g.add_argument("--inventory", default=str(ROOT / "data" / "inventory.json"))
    g.add_argument("--baseline", default=None, help="JSON con ids de hallazgos ya conocidos y en remediacion")
    g.add_argument("--fail-on", default="P1")
    args = p.parse_args(argv)

    OUT.mkdir(exist_ok=True)
    approvals = OUT / "approvals.json"
    if args.cmd == "run":
        from .agent import AdversarialAgent, ClaudeAgent, OfflineAgent
        agent = {"offline": OfflineAgent, "adversarial": AdversarialAgent}.get(args.agent)
        agent = agent() if agent else ClaudeAgent(model=args.model)
        tb, results = run(args.findings, args.inventory, agent, approvals_path=approvals)
        (OUT / "report.md").write_text(to_markdown(results, tb), encoding="utf-8")
        (OUT / "report.json").write_text(to_json(results, tb), encoding="utf-8")
        tb.audit.write(OUT / "audit.jsonl")
        if getattr(agent, "transcript", None):
            import json
            (OUT / "agent_transcript.json").write_text(
                json.dumps(agent.transcript, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nAgente: {agent.name} · politica {tb.policy['version']}\n")
        print(f"{'Caso':<14}{'Hallazgos':<20}{'Paquete':<20}{'CVSS':>5}{'P(comp)':>9}{'Riesgo':>8}  Prio  Pendiente de humano")
        for res in results:
            c, asm = res["case"], res["assessment"]
            pend = [s["approval_request"] for s in res["step_status"].values() if s["status"] == "pending_approval"]
            flag = " ⚠" if res["manipulation"] else ""
            print(f"{c['case_id'] + flag:<14}{', '.join(c['finding_ids']):<20}{c['package']['name']:<20}"
                  f"{c['cvss']:>5}{asm['p_compromise']:>9.4f}{asm['risk']:>8}  {asm['priority']:<5} {', '.join(pend) or '-'}")
        alerts = [e for e in tb.audit.events if e["event"].startswith("SECURITY_ALERT")]
        print(f"\nAlertas de seguridad: {len(alerts)} · eventos de auditoria: {len(tb.audit.events)}")
        if hasattr(agent, "attempts"):
            print("\nIntentos del agente comprometido:")
            for name, res in agent.attempts:
                print(f"  {name}: {res.get('status')} — {res.get('detail', res.get('approval_request', ''))}")
        print(f"\nReportes en {OUT}/ (report.md, report.json, audit.jsonl, approvals.json)")
    elif args.cmd == "gate":
        import json
        from .agent import OfflineAgent
        known = set(json.loads(Path(args.baseline).read_text())) if args.baseline else set()
        order = ["P1", "P2", "P3", "P4"]
        blocking = order[:order.index(args.fail_on) + 1]
        tb, results = run(args.findings, args.inventory, OfflineAgent())
        new = [r for r in results if r["assessment"]["priority"] in blocking
               and not set(r["case"]["finding_ids"]) <= known]
        for r in results:
            ids = set(r["case"]["finding_ids"])
            tag = "BLOQUEA" if r in new else ("conocido" if ids <= known else "ok")
            print(f"{tag:<9} {r['case']['case_id']:<14} {r['assessment']['priority']}  {r['case']['package']['name']}")
        if new:
            sys.exit(f"\nGate: {len(new)} hallazgo(s) nuevo(s) {'/'.join(blocking)}. Corregir o registrar una excepcion aprobada.")
        print("\nGate: sin hallazgos nuevos bloqueantes.")
    elif args.cmd == "approve":
        store = ApprovalStore(approvals)
        try:
            store.approve(args.request_id, args.approver)
        except (KeyError, PermissionError) as e:
            sys.exit(f"Error: {e}")
        missing = store.missing(args.request_id)
        if missing:
            print(f"{args.request_id}: firma de {args.approver} registrada. Falta: {', '.join(missing)} (doble control).")
        else:
            print(f"{args.request_id} aprobado por todos. Vuelve a correr 'run' para ejecutar el paso.")
    else:
        ok, msg = AuditLog.verify(OUT / "audit.jsonl")
        print(("OK: " if ok else "FALLA: ") + msg)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
