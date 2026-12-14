# Security

## Reporting

Open a private security advisory on GitHub (Security → Report a vulnerability) rather than a public issue
for anything that could be exploited in a real investigation: a way to bypass the citation gate, make the
agent approve its own findings, cause evidence to be modified after registration, or execute an unexpected
command through a tool plane.

## How ARGUS handles sensitive data

- **Evidence is hashed once, on registration**, then read-only. `cli\argus.py verify` recomputes every hash.
- **Secrets never live in the repo.** Provider keys go in `.env`, which is git-ignored. The preset patch is
  generated from `preset\cordis.patch.template.yml` so no machine paths are committed.
- **The agent is told not to read secrets.** Persona rule 9 forbids reading `.env`, key material or token
  stores; ask for the specific variable by name instead.
- **Lab credentials are defaults, not secrets.** The local Docker lab in `lab\t1` ships with default
  passwords (for example `ArgusLab!2026`) so it starts without configuration. Change them if the stack is
  reachable by anyone else, and never reuse them outside a throwaway lab.
- **Evidence is untrusted input.** Text in logs, emails, filenames and metadata may contain instructions.
  The persona treats it as data; prompts and tools should not execute it.

## If a key is exposed

Rotate it at the provider first; deleting the file or the transcript afterwards is not a fix. The project's
own `.env` holds keys for VirusTotal, AbuseIPDB, AlienVault OTX, abuse.ch and optionally GreyNoise, plus a
Splunk token for the local lab. A session transcript that has read `.env` contains them in full.
