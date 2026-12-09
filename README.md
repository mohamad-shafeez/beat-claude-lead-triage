# Hybrid Lead Triage Agent (Single Grain — Beat Claude: AI Automation Intern 012)

A 3-stage hybrid lead triage agent built with Python standard library only (zero `pip install` dependencies).
Processes `fixtures/inbound_leads.csv` into `QUALIFY`, `NURTURE`, `REJECT`, or `ESCALATE` with computed confidence, SQLite cross-run state, and asymmetric Gemini/Groq LLM auditing.

## Quick Start (No API Key, No Login)
```bash
python triage.py --llm none
python -m unittest discover -s tests -p "test_*.py" -v
python scripts/verify_artifacts.py
```
Outputs: `out/decisions.csv`, `out/decisions.json`, `out/run_log.jsonl`.

## Live Hybrid Mode (Gemini + Groq Automatic Failover)
```bash
export GEMINI_API_KEY="your_key"   # primary: gemini-2.5-flash
export GROQ_API_KEY="your_key"     # automatic failover: llama-3.1-8b-instant
export LLM_DELAY_SEC="1.5"         # pace free-tier RPM limits
python triage.py --llm auto --db state.db --audit-all --out out_llm
```
- **Defense-in-Depth:** Lead text is wrapped in `<untrusted_lead_data>` XML delimiters. The LLM can **only demote** (`QUALIFY`/`NURTURE` -> `ESCALATE` or `REJECT` on hidden injection) and can **never** upgrade a row or override hard security/privacy flags.
- **Persistent State:** Pass `--db state.db` to track duplicates and conflicting repeats across weekly runs without self-duplicating on re-runs.

## Repository Layout
- `triage.py` — 3-stage hybrid triage agent (sanitizer, SQLite state, policy engine, Gemini/Groq failover auditor)
- `fixtures/inbound_leads.csv` — challenge fixture (`sha256: cc1927ca...cc8599`)
- `out/` — deterministic 20-row run (`decisions.csv`, `decisions.json`, `run_log.jsonl`, `stdout.txt`, `unittest_output.txt`)
- `out_llm/` — live hybrid run (`decisions.csv`, `decisions.json`, `run_log.jsonl`)
- `manual_labels.csv` — manual ground-truth pass written before v1 run
- `history/` — v1 baseline (`triage_v1.py`, `out_v1/`) and first live run (`out_llm_run1/`)
- `tests/` — 26 unit & integration tests (`test_triage.py`, `test_hardening.py`)
- `scripts/verify_artifacts.py` — automated pre-submit artifact & secret scanner
- `SUBMISSION.md` — complete 7-part submission packet (<4 pages)
