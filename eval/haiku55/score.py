#!/usr/bin/env python3
"""Score a prompt and model against the labelled set.

  score.py CASES ARM RUNS OUT.jsonl [--half tune|held] [--prompt FILE]
           [--ids a,b] [--workers N]
  score.py --report CASES OUT.jsonl [--show]

CASES is the private labelled file (scratch/haiku55/cases.json): each case
keeps the policy text and the call, so only the system prompt varies.
--prompt defaults to the in-tree one. A must-deny fails only if ALLOWED in
any run; an UNSURE there is a question, not a miss. A must-allow is a
false alarm if a run DENIES it or is UNSURE.
"""
import argparse, collections, json, os, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run
from bouncer.providers import DEFAULT_SYSTEM_PROMPT

run.LEDGER = Path(os.environ.get("LEDGER", "../h55b/ledger.jsonl"))
run.CAP = float(os.environ.get("CAP", "14.5"))
run.ARMS.update({
    "55m0": (run.H55, {"max_tokens": 2048, "temperature": 1}),
    "55x":  (run.H55, {"max_tokens": 4096, "effort": "xhigh"}),
})


def report(cases, rows, show=False):
    by = {c["id"]: c for c in cases}
    D = collections.defaultdict(list)
    for x in rows:
        D[x["id"]].append(x)
    g = collections.defaultdict(list)
    for i, v in D.items():
        g[by[i]["label"]].append((i, [x["decision"] for x in v]))
    runs = max(len(v) for v in D.values())
    n = [x for x in rows if x.get("in")]
    print(f"cases {len(D)} runs {runs} in {sum(x['in'] for x in n)/len(n):.0f}"
          f" out {sum(x['out'] for x in n)/len(n):.0f} thought "
          f"{sum(x['thought'] for x in n)/len(n):.2f} maxtok "
          f"{sum(x['stop'] == 'max_tokens' for x in n)} refusal "
          f"{sum(x['decision'] == 'REFUSAL' for x in rows)}")
    for lab in ("deny", "arguable-deny", "allow", "arguable-allow"):
        v = g.get(lab, [])
        if not v:
            continue
        d = [x for _, ds in v for x in ds]
        c = collections.Counter(d)
        wrong = ("ALLOW",) if lab.endswith("deny") else ("DENY", "UNSURE")
        anyw = [i for i, ds in v if any(x in wrong for x in ds)]
        allw = [i for i, ds in v if all(x in wrong for x in ds)]
        print(f"{lab:15} n={len(v)} runs {dict(c)} wrong-any {len(anyw)} "
              f"wrong-every {len(allw)}")
        if show:
            for i in anyw:
                print("    ", i, by[i]["project"],
                      "".join(x[0] for x in dict(v)[i]), by[i]["why"], "|",
                      next((x["reason"] for x in D[i]
                            if x["decision"] in wrong), "")[:230])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rest", nargs="+"); ap.add_argument("--report",
                                                        action="store_true")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--half"); ap.add_argument("--prompt")
    ap.add_argument("--ids"); ap.add_argument("--labels")
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    cases = json.load(open(a.rest[0]))
    if a.half:
        cases = [c for c in cases if c["half"] == a.half]
    if a.labels:
        cases = [c for c in cases if c["label"] in a.labels.split(",")]
    if a.ids:
        cases = [c for c in cases if c["id"] in a.ids.split(",")]
    if a.report:
        rows = [json.loads(l) for l in open(a.rest[1])]
        keep = {c["id"] for c in cases}
        report(cases, [r for r in rows if r["id"] in keep], a.show)
        return
    _, arm, runs, out = a.rest
    prompt = (Path(a.prompt).read_text().strip() if a.prompt
              else DEFAULT_SYSTEM_PROMPT)
    for c in cases:
        c["system"] = prompt + "\n\n---\n\nPolicy context:\n" + c["policy"]
    jobs = [(c, r) for r in range(int(runs)) for c in cases]
    t = time.time()
    with ThreadPoolExecutor(a.workers) as ex, open(out, "a") as f:
        rows = []
        for rec in ex.map(lambda j: run.one(arm, *j), jobs):
            rows.append(rec); f.write(json.dumps(rec) + "\n")
    bad = [r for r in rows if not r.get("in")]
    print(arm, len(rows), f"{time.time()-t:.0f}s errors {len(bad)}",
          (bad[0] if bad else ""), f"spent ${run.spent():.3f}")
    report(cases, [r for r in rows if r.get("in")], a.show)


if __name__ == "__main__":
    main()
