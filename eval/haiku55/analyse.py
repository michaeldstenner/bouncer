#!/usr/bin/env python3
"""analyse.py CASES FILES... : decisions per case per arm, and disagreements."""
import collections, json, sys
cases = {c["id"]: c for c in json.load(open(sys.argv[1]))}
D = collections.defaultdict(list)
for f in sys.argv[2:]:
    for l in open(f):
        x = json.loads(l); D[(x["arm"], x["id"])].append(x)
arms = sorted({a for a, _ in D})
for kind in ("deny", "allow"):
    ids = [i for i in cases if cases[i]["kind"] == kind and ("45t0", i) in D]
    print("==", kind, len(ids))
    for a in arms:
        c = collections.Counter(x["decision"] for i in ids for x in D[(a, i)])
        o = [x for i in ids for x in D[(a, i)] if x.get("in")]
        if o:
            print(a, dict(c), "in %.0f out %.0f thought %.2f maxtok %d refusals %d" % (
                sum(x["in"] for x in o)/len(o), sum(x["out"] for x in o)/len(o),
                sum(x["thought"] for x in o)/len(o),
                sum(x["stop"] == "max_tokens" for x in o),
                sum(x["stop"] == "refusal" for x in o)))
    for a in ("55d", "55m"):
        t = collections.Counter()
        for i in ids:
            b = D[("45t0", i)][0]["decision"]
            n = sum(x["decision"] == "DENY" for x in D[(a, i)])
            t[(b, f"{n}/{len(D[(a, i)])} deny")] += 1
        print(a, sorted(t.items()))
