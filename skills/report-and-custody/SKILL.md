---
name: report-and-custody
description: Write an investigation report that survives review, and keep the evidence chain intact while you do it.
whenToUse: Before writing any finding into a deliverable, and at case close or handover.
---

# Report and custody

Two audiences read the same case: a decision-maker who needs the answer in 30 seconds, and an opposing expert who wants to dismantle it. Serve both without contradicting yourself.

## Custody rules (non-negotiable)

- Register evidence **before** parsing it. `evidence_register` records the hash; a hash computed later proves nothing about the original.
- Never modify a file under `evidence/`. Work from `extractions/` and record which tool produced each extraction.
- Every export goes through `bundle_export`, and the bundle is verified with `verify-bundle` before it leaves your hands. Report the root hash in the handover note.
- If a hash fails, stop and escalate. Do not "re-register" a mismatched artifact to make it pass.

## Findings that survive review

Each finding needs four things:

1. **A claim in one sentence**, with the actor, the action, the object, and the time.
2. **Citations** that resolve to a registered artifact, precise enough that a reviewer lands on the record (file + record id/offset).
3. **A confidence statement** that names what would change your mind.
4. **A counter-hypothesis**: the most plausible benign explanation, and why you rejected it.

If you cannot write (4), the finding is not ready — mark it low confidence and say so.

## Report structure

- **Summary** (≤200 words): what happened, when, how far, what is still unknown.
- **Scope and limitations**: hosts, time range, sources available, sources missing. The limitations section is not boilerplate; it is what protects the report when the missing log turns out to matter.
- **Timeline of pivots**: 10–15 entries, cited.
- **Findings**: ordered by severity, each with citations and confidence.
- **Indicators**: deduplicated, typed, each traceable to an artifact.
- **Containment and remediation**: what to do, in order, with the evidence that justifies each action.
- **Appendix**: evidence register, tool versions, method notes.

## Language

- Past tense for events, present tense for state. "The attacker created…", not "the attacker is creating…".
- No adjectives doing evidentiary work: "massive exfiltration" → "4.2 GB across 11 requests".
- Distinguish **observed**, **inferred**, and **assessed**. Never let an inference wear the clothes of an observation.
- Attribute uncertainty to the evidence, not to yourself. "The available logs do not record process command lines" is stronger than "I could not determine".

## Before you deliver

- [ ] Every finding is `APPROVED` by a named human, or clearly marked DRAFT.
- [ ] Every citation resolves; run `verify` and paste the result.
- [ ] The limitations section names every gap from `coverage_set`.
- [ ] The bundle verifies offline, root hash recorded.
- [ ] No sentence asserts a fact that no tool call in this case produced.
