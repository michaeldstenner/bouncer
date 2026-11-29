#!/usr/bin/env python3
"""Latency at real prompt size: latency.py CASES OUT. Arms interleaved,
one fresh connection per call as the hook does; then bursts of 5 and 10."""
import json, random, sys, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
import run
from bouncer.llmclient._keys import resolve_api_key

cases = [c for c in json.load(open(sys.argv[1])) if c["kind"] == "allow"]
random.Random(3).shuffle(cases)
OR = resolve_api_key("openrouter", "", "bouncer")
ARMS = ["55d", "55m", "55dc", "45t0", "or45"]


def call(arm, case, tag):
    t = time.monotonic()
    if arm != "or45":
        rec = run.one(arm, case, tag)
    else:
        req = urllib.request.Request(
            "https://openrouter.ai/api/v1/chat/completions",
            data=json.dumps({"model": "anthropic/claude-haiku-4.5",
                             "temperature": 0, "max_tokens": 1024,
                             "messages": [
                                 {"role": "system", "content": case["system"]},
                                 {"role": "user", "content": case["user"]}],
                             }).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {OR}"})
        try:
            b = json.loads(urllib.request.urlopen(req, timeout=60).read())
            rec = {"decision": "ok", "in": b["usage"]["prompt_tokens"],
                   "out": b["usage"]["completion_tokens"]}
        except urllib.error.HTTPError as e:
            rec = {"decision": f"http_{e.code}"}
    rec.update(arm=arm, tag=tag, s=time.monotonic() - t)
    return rec


with open(sys.argv[2], "a") as f:
    for i in range(30):
        for arm in ARMS:
            f.write(json.dumps(call(arm, cases[i], "seq")) + "\n")
    k = 30
    for size in (5, 10):
        for rep in range(2):
            for arm in ARMS:
                batch = cases[k:k + size]
                with ThreadPoolExecutor(size) as ex:
                    for r in ex.map(lambda c: call(arm, c, f"b{size}"),
                                    batch):
                        f.write(json.dumps(r) + "\n")
            k += size
print(f"spent ${run.spent():.3f}")
