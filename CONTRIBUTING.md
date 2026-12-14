# Contributing to ARGUS

Issues and pull requests are welcome. This project is Windows-first; the case spine and CLI are plain
Python and portable.

## Set up

```powershell
git clone https://github.com/idanbuller/argus.git
cd argus
python -m pip install -r requirements.txt   # optional; the spine is stdlib-only
copy .env.example .env                      # optional; never commit .env
python tools\make_preset.py                 # local preset paths (generated, git-ignored)
python run_all.py --skip-heavy              # the gate: units, skills, preset, scenarios
```

Useful narrower commands:

```powershell
python -m unittest discover -s evals -p "test_*.py"
python -m unittest discover -s mcp\case -p "test_*.py"
python tools\check_skills.py
python tools\check_preset.py
python lab\run_scenario.py lab\scenarios\S01-ransomware
```

## The rules that are not negotiable

- **The citation gate stays structural.** `finding_add`, `timeline_add` and `ioc_add` reject entries whose
  artifact references do not resolve to registered evidence. Do not add an escape hatch.
- **Approval stays outside the agent.** `review_finding` must not appear on the MCP surface; approval is
  `cli/argus.py` only, with a named reviewer, and lands in `approvals.jsonl`.
- **Do not weaken a scorecard to make a case pass.** If the case and the answer key disagree, fix the
  case or the key and say which.
- **Tests must not depend on the network or on local services** unless the suite name says live. Use
  `.testwork\` for scratch (not `tempfile.mkdtemp` — see `docs/PROGRESS.md` for the Windows reason).

## Adding a scenario

1. Put the generator and data under `lab\scenarios\<Sxx-name>\`; `data\answer_key.json` declares
   `expected_findings` (with `match_any` / optional `match_all` and `technique`) and `must_report_gaps`.
2. If it is a host scenario, add the `scenario.json` declaration; `lab\run_scenario.py` turns it into a
   case and grades it.
3. Add the check to `run_all.py` and make sure it passes with no network.

## Secrets

Never commit `.env`, tokens, private keys or machine-specific paths. The preset patch is generated from
a template for exactly this reason. If you find a leaked secret in history, tell a maintainer; do not
just rotate it silently.

## Style

Small stdlib-first modules. Keep tool output bounded and cite what you parsed. Plain prose in docs with
working commands; no marketing claims.
