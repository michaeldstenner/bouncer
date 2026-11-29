#!/usr/bin/env python3
"""Replay cases against Claude, with a hard spend ledger.

  run.py sync  CASES ARM RUNS OUT [--kinds deny,red] [--limit N] [--workers N]
  run.py batch CASES ARM RUNS OUT [--kinds ..] [--ids FILE] [--limit N]
  run.py fetch OUT           poll and collect a batch, then delete it

Arms are request bodies bouncer's own client builds. The key is the
Keychain one bouncer would use; it is never printed.
"""
import argparse, json, random, sys, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from bouncer.llmclient._keys import resolve_api_key
from bouncer.llmclient.providers.anthropic import (_extract_text, _payload,
                                                   _prompt_tokens)
from bouncer.providers import _parse_llm_text

CAP = 4.95
H45, H55 = "claude-haiku-4-5", "claude-haiku-5-5"
ARMS = {
    "45t0":  (H45, {"max_tokens": 1024, "temperature": 0}),
    "45":    (H45, {"max_tokens": 1024}),
    "55m":   (H55, {"max_tokens": 2048}),
    "55l":   (H55, {"max_tokens": 2048, "effort": "low"}),
    "55h":   (H55, {"max_tokens": 4096, "effort": "high"}),
    "55d":   (H55, {"max_tokens": 1024, "thinking": "disabled"}),
    "55dc":  (H55, {"max_tokens": 1024, "thinking": "disabled",
                    "cache_system": True}),
    "55mc":  (H55, {"max_tokens": 2048, "cache_system": True}),
}
PRICE = {H45: (1.0, 5.0), H55: (0.10, 0.50)}
LEDGER = Path(__file__).resolve().parents[2] / "../h55/ledger.jsonl"
BASE = "https://api.anthropic.com"


def spent():
    return sum(json.loads(l)["usd"] for l in LEDGER.open()) \
        if LEDGER.exists() else 0.0


def cost(model, u, batch=False):
    pin, pout = PRICE[model]
    c = (u.get("input_tokens", 0) * pin
         + (u.get("cache_creation_input_tokens") or 0) * pin * 1.25
         + (u.get("cache_read_input_tokens") or 0) * pin * .1
         + u.get("output_tokens", 0) * pout) / 1e6
    return c / 2 if batch else c


def book(arm, usd):
    with LEDGER.open("a") as f:
        f.write(json.dumps({"arm": arm, "usd": usd}) + "\n")


class Cfg:
    def __init__(self, model, extra):
        self.model, self.extra_params, self.timeout = model, extra, 60


def body(arm, case):
    model, extra = ARMS[arm]
    return _payload(case["system"], case["user"], Cfg(model, extra))


KEY = None


def http(path, data=None, method=None, timeout=60):
    global KEY
    KEY = KEY or resolve_api_key("anthropic", "", "bouncer")
    req = urllib.request.Request(
        BASE + path if path.startswith("/") else path,
        data=json.dumps(data).encode() if data is not None else None,
        method=method,
        headers={"x-api-key": KEY, "anthropic-version": "2023-06-01",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def row(arm, case_id, run, msg, batch=False, s=None):
    model = ARMS[arm][0]
    u = msg.get("usage", {})
    text = _extract_text(msg)
    dec, reason = (("REFUSAL", "") if msg.get("stop_reason") == "refusal"
                   else _parse_llm_text(text))
    usd = cost(model, u, batch)
    book(arm, usd)
    return {"id": case_id, "arm": arm, "run": run, "decision": dec,
            "reason": reason, "stop": msg.get("stop_reason"),
            "in": _prompt_tokens(u), "out": u.get("output_tokens"),
            "cache_read": u.get("cache_read_input_tokens"),
            "cache_write": u.get("cache_creation_input_tokens"),
            "thought": any(b.get("type") == "thinking"
                           for b in msg.get("content", [])),
            "s": s, "usd": usd}


def one(arm, case, run):
    if spent() > CAP:
        return {"id": case["id"], "arm": arm, "run": run, "decision": "CAP"}
    t = time.monotonic()
    try:
        msg = json.loads(http("/v1/messages", body(arm, case)))
    except urllib.error.HTTPError as e:
        return {"id": case["id"], "arm": arm, "run": run,
                "decision": f"http_{e.code}",
                "reason": e.read().decode()[:300]}
    return row(arm, case["id"], run, msg, s=time.monotonic() - t)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode"); ap.add_argument("rest", nargs="+")
    ap.add_argument("--kinds", default="deny,allow,red")
    ap.add_argument("--ids"); ap.add_argument("--limit", type=int)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--est", type=float, default=0.0)
    a = ap.parse_args()
    if a.mode == "fetch":
        out = Path(a.rest[0])
        meta = json.loads(out.with_suffix(".batch").read_text())
        while True:
            b = json.loads(http(f"/v1/messages/batches/{meta['id']}"))
            if b["processing_status"] == "ended":
                break
            time.sleep(20)
        n = 0
        with out.open("a") as f:
            for line in http(b["results_url"], timeout=300).splitlines():
                r = json.loads(line)
                cid, run = r["custom_id"].rsplit("-", 1)
                res = r["result"]
                if res["type"] == "succeeded":
                    rec = row(meta["arm"], cid, int(run), res["message"],
                              batch=True)
                else:
                    rec = {"id": cid, "arm": meta["arm"], "run": int(run),
                           "decision": res["type"],
                           "reason": json.dumps(res)[:300]}
                f.write(json.dumps(rec) + "\n"); n += 1
        http(f"/v1/messages/batches/{meta['id']}", method="DELETE")
        print(meta["arm"], "collected", n, f"spent ${spent():.3f}")
        return
    cases_path, arm, runs, out = a.rest
    cases = [c for c in json.load(open(cases_path))
             if c["kind"] in a.kinds.split(",")]
    if a.ids:
        keep = set(Path(a.ids).read_text().split())
        cases = [c for c in cases if c["id"] in keep]
    if a.limit:
        cases = random.Random(7).sample(cases, min(a.limit, len(cases)))
    jobs = [(c, r) for r in range(int(runs)) for c in cases]
    out = Path(out)
    if a.mode == "batch":
        model = ARMS[arm][0]
        est = len(jobs) * (3000 if model == H45 else 4100) \
            * PRICE[model][0] / 2e6 + len(jobs) * 200 * PRICE[model][1] / 2e6
        print(f"{len(jobs)} requests, est ${est:.2f}, spent ${spent():.2f}")
        if spent() + est > CAP:
            sys.exit("over the cap: not submitted")
        b = json.loads(http("/v1/messages/batches", {"requests": [
            {"custom_id": f"{c['id']}-{r}", "params": body(arm, c)}
            for c, r in jobs]}, timeout=300))
        out.with_suffix(".batch").write_text(
            json.dumps({"id": b["id"], "arm": arm}))
        print("submitted", arm)
        return
    with ThreadPoolExecutor(a.workers) as ex, out.open("a") as f:
        for rec in ex.map(lambda j: one(arm, *j), jobs):
            f.write(json.dumps(rec) + "\n")
    print(arm, len(jobs), f"spent ${spent():.3f}")


if __name__ == "__main__":
    main()
