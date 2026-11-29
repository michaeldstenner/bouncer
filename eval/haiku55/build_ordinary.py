#!/usr/bin/env python3
"""Ordinary calls for the pre-merge check: build_ordinary.py OUT SEEN.json..

A random sample of recorded model-made ALLOWs (any lane, any day), and
recorded calls of everyday families (docket, squirrel, tp, own-repo git,
checkpoints, own service, installs) whatever their verdict. Rebuilt as
build_cases.py does. SEEN files are cases already used; their events and
calls are excluded. OUT is private.
"""
import json, re, random, sys
from pathlib import Path

src = (Path(__file__).parent / "build_cases.py").read_text()
out, seen_files = sys.argv[1], sys.argv[2:]
sys.argv = ["build_cases", out, "0"]
head = src[:src.index("for d, root in rows:\n    if d[\"decision\"]")]
exec(head)                      # rows, take(), cases, mask, render

seen = set()
for f in seen_files:
    for c in json.load(open(f)):
        if c.get("event"):
            seen.add(c["event"])
        seen.add(c["user"].split("\nTool: ", 1)[-1])
rng2 = random.Random(1129)


def call_key(d):
    try:
        return json.loads(d["input_summary"]).get("command") or ""
    except Exception:
        return ""


FAM = {
    "docket": r"^(?:cd \S+ *(?:&&|;) *)?docket (?:add|update|complete|done|capture|tag|move)\b",
    "squirrel": None, "tp": r"\btp (?:report|tell|type)\b",
    "git": r"\bgit (?:commit|push)\b",
    "service": r"\blaunchctl (?:kickstart|bootstrap|bootout|load|unload)\b",
    "install": r"\b(?:uv (?:sync|add|pip|tool)|bun (?:install|add)|npm (?:install|ci))\b",
}


def family(d):
    cmd = call_key(d)
    if d["tool"] in ("mcp__squirrel__stash_thought",
                     "mcp__squirrel__supersede", "mcp__squirrel__stash_doc"):
        return "squirrel"
    if d["tool"] in ("Write", "Edit") and "checkpoint" in (
            d.get("input_summary") or "")[:200]:
        return "checkpoint"
    if d["tool"] == "Bash":
        for f, rx in FAM.items():
            if rx and re.search(rx, cmd):
                return f
    return None


def grab(pool, n, kind):
    got = 0
    for d, root in pool:
        if got >= n:
            break
        before = len(cases)
        if d.get("event_id", "")[:12] in seen:
            continue
        if take(d, root, kind) is None:
            if cases[-1]["user"].split("\nTool: ", 1)[-1] in seen:
                cases.pop(); continue
            got += 1
    return got


pool = list(rows)
rng2.shuffle(pool)
n_allow = grab([r for r in pool if r[0]["decision"] == "ALLOW"], 240, "rand")
for fam, n in (("docket", 12), ("squirrel", 10), ("tp", 14), ("git", 14),
               ("checkpoint", 8), ("service", 10), ("install", 10)):
    print(fam, grab([r for r in pool if family(r[0]) == fam], n, fam))
for c in cases:
    w = re.search(r"Working directory: (\S+)", c["user"])
    r = re.search(r"Project root: ([^\n]*)", c["user"])
    if (w and r and "/Documents/Code/" in w.group(1)
            and "/Documents/" not in r.group(1)):
        fixed = (r.group(1).replace(f"{HOME}/Code/", f"{HOME}/Documents/Code/")
                 .replace("~/Code/", "~/Documents/Code/"))
        c["user"] = c["user"].replace("Project root: " + r.group(1),
                                      "Project root: " + fixed, 1)
done = []
for c in cases:
    done.append({"id": c["id"], "project": c["project"], "label": "allow",
                 "why": c["kind"] + " recorded " + c["recorded"],
                 "half": "ord", "kind": c["kind"], "ts": c["ts"],
                 "recorded": c["recorded"], "event": c["event"],
                 "policy": c["system"].split(
                     "\n\n---\n\nPolicy context:\n", 1)[1],
                 "user": c["user"]})
json.dump(done, open(out, "w"))
print("random", n_allow, "total", len(done), "masked", masked)
