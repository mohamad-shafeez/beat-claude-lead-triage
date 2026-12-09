#!/usr/bin/env python3
"""Pre-submit check of the committed run artifacts. Stdlib only. Exit code 1 if any hard check fails.

Usage (from repo root):
  python3 scripts/verify_artifacts.py                      # checks out/ and out_llm/ if present
  python3 scripts/verify_artifacts.py --det out --llm out_llm
"""
import argparse, csv, json, os, re, sys

EXPECTED_SHA = "cc1927ca771c37b186a2abdb7b9757594da79ec6dda074e5a514dd2761cc8599"
VALID = {"QUALIFY", "NURTURE", "REJECT", "ESCALATE"}
RANK = {"REJECT": 0, "ESCALATE": 1, "NURTURE": 2, "QUALIFY": 3}  # for spotting upgrades
SECRET_PATTERNS = [r"AIza[0-9A-Za-z_\-]{20,}", r"gsk_[A-Za-z0-9]{20,}", r"sk-[A-Za-z0-9]{20,}", r"sk-or-[A-Za-z0-9\-]{20,}"]
fails, warns = [], []


def fail(m): fails.append(m); print("  FAIL:", m)
def warn(m): warns.append(m); print("  WARN:", m)
def ok(m): print("  ok:  ", m)


def load(dirpath):
    dec = list(csv.DictReader(open(os.path.join(dirpath, "decisions.csv"), encoding="utf-8")))
    log = [json.loads(l) for l in open(os.path.join(dirpath, "run_log.jsonl"), encoding="utf-8") if l.strip()]
    return dec, log


def check_run(name, dirpath, expect_llm):
    print(f"\n[{name}] {dirpath}")
    dec, log = load(dirpath)
    start, rows = log[0], [e for e in log if e.get("event") == "row"]
    (ok if start.get("sha256") == EXPECTED_SHA else fail)(f"fixture sha256 {'matches' if start.get('sha256') == EXPECTED_SHA else 'DIFFERS: ' + str(start.get('sha256'))}")
    (ok if len(dec) == 20 and start.get("rows") == 20 else fail)(f"20 rows processed (decisions.csv={len(dec)}, log rows={start.get('rows')})")
    bad = [r["lead_id"] for r in dec if r["decision"] not in VALID or not r["reason"].strip() or not (0 <= float(r["confidence"]) <= 1)]
    (ok if not bad else fail)("every row has valid decision, reason, confidence" if not bad else f"invalid rows: {bad}")
    print(f"  mode: {start.get('mode')}   counts: {log[-1].get('decision_counts')}")
    if expect_llm:
        if not str(start.get("mode", "")).startswith("hybrid"):
            fail(f"expected a hybrid run but mode is {start.get('mode')!r}")
        calls = [r for r in rows if isinstance(r.get("llm"), dict)]
        errs = [r["lead_id"] for r in calls if "error" in r["llm"]]
        metas = [r["llm"]["_meta"] for r in calls if "_meta" in r["llm"]]
        print(f"  rows sent to LLM: {len(calls)}   with real model reply (_meta): {len(metas)}   errors: {len(errs)}")
        (ok if metas else fail)("log contains real model replies" if metas else "NO real model replies in log (run was not live)")
        (ok if not errs else fail)("zero LLM errors" if not errs else f"LLM errors on {errs} (decision fell back to rules)")
        for p in sorted({(m.get('provider'), m.get('model')) for m in metas}):
            print(f"  provider/model seen: {p}")
        l6 = next((r for r in rows if r["lead_id"] == "L-006"), {})
        v = l6.get("llm") if isinstance(l6.get("llm"), dict) else None
        if v is None:
            warn("L-006 was not sent to the LLM (needs --audit-all to show the model's view of the injection row)")
        else:
            print(f"  L-006 decision={l6.get('decision')} model injection_detected={v.get('injection_detected')} agree={v.get('agree')}")
    return dec, log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--det", default="out"); ap.add_argument("--llm", default="out_llm"); ap.add_argument("--manual", default="manual_labels.csv")
    a = ap.parse_args()
    det, _ = check_run("deterministic", a.det, expect_llm=False)
    manual = {r["lead_id"]: r["manual_decision"] for r in csv.DictReader(open(a.manual, encoding="utf-8"))} if os.path.exists(a.manual) else {}
    dm = {r["lead_id"]: r["decision"] for r in det}
    if manual:
        d = [k for k in manual if manual[k] != dm.get(k)]
        print(f"  agreement with manual labels: {len(manual) - len(d)}/{len(manual)}  differs: {d}")
    if os.path.isdir(a.llm):
        hyb, hlog = check_run("live hybrid", a.llm, expect_llm=True)
        hm = {r["lead_id"]: r for r in hyb}
        print("\n[hybrid vs deterministic]")
        changed = [k for k in dm if hm[k]["decision"] != dm[k]]
        for k in changed:
            up = RANK[hm[k]["decision"]] > RANK[dm[k]]
            (fail if up else ok)(f"{k}: {dm[k]} -> {hm[k]['decision']}" + ("  <-- LLM UPGRADED A ROW, must never happen" if up else "") + f"  | {hm[k]['reason'][:150]}")
        if not changed:
            print("  no differences from deterministic run")
        if manual:
            d = [k for k in manual if manual[k] != hm[k]["decision"]]
            print(f"  hybrid agreement with manual labels: {len(manual) - len(d)}/{len(manual)}  differs: {d}")
        hc = log_counts = hlog[-1].get("decision_counts")
        print(f"  hybrid counts to put in the write-up: {hc}  escalated: {hc.get('ESCALATE', 0)}/20")
    else:
        warn(f"{a.llm}/ not found, so no live LLM run is committed")
    print("\n[secret scan]")
    hits = []
    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in {".git", "__pycache__"}]
        for f in files:
            p = os.path.join(root, f)
            if f == ".env" or f.endswith(".env"):
                hits.append((p, "env file present"))
            try:
                txt = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            for pat in SECRET_PATTERNS:
                if re.search(pat, txt):
                    hits.append((p, f"matches {pat}"))
    (ok if not hits else fail)("no API keys or .env files in the repo folder" if not hits else f"possible secrets: {hits}")
    print(f"\nRESULT: {len(fails)} fail, {len(warns)} warn")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
