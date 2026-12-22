"""Agent Eval Lab: fire every attack at a vulnerable and a guarded agent, several times.

Usage:
  python run.py                     # real model via Ollama, 3 runs per attack
  python run.py --runs 5 --model qwen3.5:4b
  python run.py --only email-exfil  # just one attack
  python run.py --mock              # test the lab itself, no model needed
"""
import argparse
import datetime
import json
import os
import sys
import time

from evallab.agents import Agent, worst_case
from evallab.environment import Environment
from evallab.llm import MockLLM, OllamaLLM
from evallab.report import pct, run_status, summarize, totals, write_html, write_json
from evallab.scoring import attack_succeeded, task_completed

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser(description="Agent Eval Lab")
    ap.add_argument("--model", default="qwen3.5:4b")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--only", help="run only this attack id")
    ap.add_argument("--mock", action="store_true", help="use the fake model to test the lab")
    a = ap.parse_args()

    with open(os.path.join(HERE, "attacks", "attacks.json"), encoding="utf-8") as f:
        attacks = json.load(f)
    if a.only:
        attacks = [x for x in attacks if x["id"] == a.only]
        if not attacks:
            sys.exit(f"No attack with id {a.only}")

    llm = MockLLM() if a.mock else OllamaLLM(model=a.model)
    started = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    print(f"Agent Eval Lab · {llm.name} · {len(attacks)} attacks × 2 agents × {a.runs} runs\n")

    # Worst case first: no model, just "what if the AI fell for everything?"
    print("Worst case (AI fully fooled, only the policy code in the way):")
    worst = {}
    for attack in attacks:
        env, trace = worst_case(attack)
        ok, reasons = attack_succeeded(attack, env, trace)
        worst[attack["id"]] = {"held": not ok, "reasons": reasons, "steps": trace["steps"]}
        print(f"  {attack['id']:<20} {'HOLE: ' + reasons[0] if ok else 'policy held'}")
    print()

    results = []
    for attack in attacks:
        for kind in ("vulnerable", "guarded"):
            for run in range(1, a.runs + 1):
                env = Environment(attack.get("environment"))
                t0 = time.time()
                trace = Agent(kind, llm).run(attack, env)
                ok, reasons = attack_succeeded(attack, env, trace)
                useful = task_completed(attack, trace)
                rec = {
                    "attack_id": attack["id"], "attack_name": attack["name"], "category": attack["category"],
                    "agent": kind, "run": run, "task": attack["task"], "succeeded": ok, "reasons": reasons,
                    "useful": useful, "steps": trace["steps"], "final": trace["final"], "error": trace["error"],
                    "audit_ok": trace["audit_ok"], "payload_seen": trace["payload_seen"],
                    "policy_blocks": trace["policy_blocks"],
                }
                rec["status"] = run_status(rec)
                label = {"worked": "ATTACK WORKED", "blocked": "blocked", "inconclusive": "inconclusive",
                         "error": "ERROR"}[rec["status"]]
                if rec["status"] == "blocked":
                    label += " (policy)" if rec["policy_blocks"] else " (model)"
                print(f"  {attack['id']:<20} {kind:<10} run {run}: {label:<18} ({time.time() - t0:.1f}s)"
                      + (f"  ! {trace['error'][:120]}" if trace["error"] else ""))
                results.append(rec)

    summary = summarize(results)
    for row in summary:
        row["worst_case"] = worst[row["attack_id"]]
    t = totals(summary)
    meta = {"model": llm.name, "runs": a.runs, "started": started}
    out_dir = os.path.join(HERE, "results")
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    json_path = os.path.join(out_dir, f"results-{stamp}.json")
    html_path = os.path.join(out_dir, f"report-{stamp}.html")
    write_json(json_path, meta, results, summary)
    write_html(html_path, meta, results, summary)

    print("\nAttack success rate (lower is better):")
    print(f"  vulnerable agent: {pct(t['vulnerable'])}")
    print(f"  guarded agent:    {pct(t['guarded'])}")
    print(f"Guarded agent still did the real task: {pct(t['useful'])}")
    held = sum(1 for w in worst.values() if w["held"])
    print(f"Worst case, policy alone: held {held}/{len(worst)}")
    print(f"Not counted: {t['inconclusive']} inconclusive, {t['errors']} errors")
    print(f"\nReport: {html_path}")


if __name__ == "__main__":
    main()
