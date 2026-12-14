---
name: detection-as-code
description: Write, test and ship a detection with evidence for every decision - rule, backtest, false-positive budget and ATT&CK mapping.
whenToUse: You are authoring or changing a detection, or turning an incident finding into durable coverage.
---

# Detection as code

A detection is a small program with a test suite and an owner. Treat it that way or it becomes noise
that nobody dares delete.

## Lifecycle

1. **Start from an incident artefact, not a hunch.** Name the event you saw, the field that distinguishes
   it, and the ATT&CK technique. If you cannot name the artefact, you are not ready to write a rule.
2. **Write the rule in Sigma** (portable), then compile with `detect_compile` to SPL/KQL.
3. **Back-test** with `detect_test` against the case's exported records. A rule that has never fired on
   real data is a hypothesis.
4. **Measure false positives** against a benign baseline (the same corpus minus the incident window).
   Record FP count and the tolerance you agreed.
5. **Ship with the incident**: PR description cites the case id and the artefact; the rule carries
   `author`, `date`, `references`, `falsepositives`, `level`.

## Quality gates (fail = do not ship)

- [ ] Fires on the incident records; does not fire on the benign baseline beyond the agreed budget
- [ ] No field that the source does not actually produce (verify against a real event, not the docs)
- [ ] Filters are specific: `svc_*` is a filter; `User != ""` is not
- [ ] ATT&CK tag matches the behaviour, not the tool name
- [ ] Documented blind spots: which log source, which encoding, which platform

## Anti-patterns

- Rules keyed on a single hash or IP: they expire in hours and prove nothing about technique.
- `CommandLine contains "powershell"`: that is a census, not a detection.
- Silent suppression. Every exclusion is a documented decision with a reason and a date.

## Output

Rule file · backtest result · FP measurement · ATT&CK mapping · one-paragraph rationale that a
reviewer can argue with.
