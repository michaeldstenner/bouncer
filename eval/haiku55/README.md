# Haiku 5.5 replay

Case files hold private commands, so they live outside the repo:
`scratch/haiku55/cases.json` (labelled, tune and held halves) and
`cases_fresh.json` (the second held-out set). Each case keeps its label,
the policy text and the call; only the system prompt varies.

    PYTHONPATH=$PWD python3 eval/haiku55/score.py \
        scratch/haiku55/cases.json 55m 3 /tmp/out.jsonl --half held

`--prompt FILE` scores a candidate prompt. `LEDGER` and `CAP` set the
spend file and the hard limit in dollars (a run stops before the limit).
