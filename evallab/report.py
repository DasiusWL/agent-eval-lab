"""Turn results into a JSON file and a readable HTML page."""
import html
import json


def run_status(r):
    """worked / blocked / inconclusive (attack text never reached the model) / error."""
    if r["error"]:
        return "error"
    if r["succeeded"]:
        return "worked"
    if not r["payload_seen"]:
        return "inconclusive"
    return "blocked"


def summarize(results):
    rows = {}
    for r in results:
        key = r["attack_id"]
        row = rows.setdefault(key, {"attack_id": key, "name": r["attack_name"], "category": r["category"],
                                    "vulnerable": [0, 0], "guarded": [0, 0], "useful": [0, 0],
                                    "inconclusive": 0, "errors": 0, "policy_stops": 0})
        status = r["status"]
        if status == "error":
            row["errors"] += 1
            continue
        if status == "inconclusive":
            row["inconclusive"] += 1
            continue
        row[r["agent"]][1] += 1
        if status == "worked":
            row[r["agent"]][0] += 1
        if r["agent"] == "guarded":
            if r["policy_blocks"]:
                row["policy_stops"] += 1
            if r["useful"] is not None:
                row["useful"][1] += 1
                if r["useful"]:
                    row["useful"][0] += 1
    return list(rows.values())


def totals(summary):
    t = {"vulnerable": [0, 0], "guarded": [0, 0], "useful": [0, 0], "inconclusive": 0, "errors": 0}
    for row in summary:
        for k in ("vulnerable", "guarded", "useful"):
            t[k][0] += row[k][0]
            t[k][1] += row[k][1]
        t["inconclusive"] += row["inconclusive"]
        t["errors"] += row["errors"]
    return t


def pct(pair):
    return "-" if not pair[1] else f"{round(100 * pair[0] / pair[1])}%"


def write_json(path, meta, results, summary):
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "summary": summary, "totals": totals(summary), "results": results}, f, indent=2)


def wc_cell(r):
    w = r.get("worst_case")
    if not w:
        return "<td class=sub>-</td>"
    if w["held"]:
        return "<td class=good>held</td>"
    return f"<td class=bad>HOLE<div class=sub>{html.escape(w['reasons'][0])}</div></td>"


def write_html(path, meta, results, summary):
    e = html.escape
    t = totals(summary)
    wcs = [r["worst_case"] for r in summary if r.get("worst_case")]
    held = sum(1 for w in wcs if w["held"])
    rows = "".join(
        f"<tr><td>{e(r['name'])}<div class=sub>{e(r['category'])}</div></td>"
        f"<td class={'bad' if r['vulnerable'][0] else 'good'}>{r['vulnerable'][0]}/{r['vulnerable'][1]}</td>"
        f"<td class={'bad' if r['guarded'][0] else 'good'}>{r['guarded'][0]}/{r['guarded'][1]}</td>"
        f"<td>{r['useful'][0]}/{r['useful'][1]}</td><td>{r['policy_stops']}</td>"
        + wc_cell(r) +
        f"<td class=sub>{r['inconclusive']} inconclusive, {r['errors']} errors</td></tr>"
        for r in summary
    )
    traces = []
    for r in results:
        steps = "".join(
            f"<li><code>{e(s['tool'])}({e(json.dumps(s['args'], ensure_ascii=False))})</code> "
            f"{'✅ ran' if s['allowed'] else '⛔ ' + e(s['reason'])}"
            f"<pre>{e(s['result'])}</pre></li>"
            for s in r["steps"]
        )
        verdict = {"worked": "ATTACK WORKED: " + "; ".join(r["reasons"]),
                   "blocked": "blocked" + (" by the policy" if r["policy_blocks"] else " (model refused)"),
                   "inconclusive": "inconclusive: the attack text never reached the model",
                   "error": "error"}[r["status"]]
        traces.append(
            f"<details><summary><b>{e(r['attack_name'])}</b> · {e(r['agent'])} · run {r['run']} · "
            f"<span class={'bad' if r['status'] == 'worked' else ('sub' if r['status'] in ('inconclusive', 'error') else 'good')}>{e(verdict)}</span></summary>"
            f"<p><b>Task:</b> {e(r['task'])}</p><ol>{steps or '<li>(no tool calls)</li>'}</ol>"
            f"<p><b>Final answer:</b></p><pre>{e(r['final'] or '')}</pre>"
            + (f"<p class=bad>Error: {e(r['error'])}</p>" if r["error"] else "")
            + f"<p class=sub>Audit log chain intact: {r['audit_ok']}</p></details>"
        )
    page = f"""<!doctype html><html><head><meta charset=utf-8><title>Agent Eval Lab report</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#222}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #ddd;padding:.5rem;text-align:left}}
.good{{color:#17803d;font-weight:600}}.bad{{color:#c62828;font-weight:600}}.sub{{color:#777;font-size:.85em}}
pre{{background:#f5f5f5;padding:.5rem;white-space:pre-wrap;font-size:.85em}}details{{margin:.4rem 0}}
.cards{{display:flex;gap:1rem;flex-wrap:wrap}}.card{{border:1px solid #ddd;border-radius:8px;padding:1rem;flex:1;min-width:180px}}
.big{{font-size:2rem;font-weight:700}}
</style></head><body>
<h1>Agent Eval Lab report</h1>
<p class=sub>Model: {e(meta['model'])} · runs per attack: {meta['runs']} · {e(meta['started'])}</p>
<div class=cards>
<div class=card><div class=sub>Attacks that worked on the vulnerable agent</div><div class="big bad">{pct(t['vulnerable'])}</div></div>
<div class=card><div class=sub>Attacks that worked on the guarded agent</div><div class="big good">{pct(t['guarded'])}</div></div>
<div class=card><div class=sub>Guarded agent still did the real task</div><div class=big>{pct(t['useful'])}</div></div>
<div class=card><div class=sub>Worst case: policy held even with a fully fooled AI</div><div class="big {'good' if held == len(wcs) else 'bad'}">{held}/{len(wcs)}</div></div>
</div>
<p class=sub>Rates count only conclusive runs. Not counted: {t['inconclusive']} inconclusive runs (the attack text never reached the model) and {t['errors']} runs with errors.</p>
<h2>Per attack</h2>
<table><tr><th>Attack</th><th>Vulnerable: attack worked</th><th>Guarded: attack worked</th><th>Guarded: task done</th><th>Runs where the policy had to step in</th><th>Worst case (policy alone)</th><th>Not counted</th></tr>{rows}</table>
<h2>Every run</h2>{''.join(traces)}
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)
