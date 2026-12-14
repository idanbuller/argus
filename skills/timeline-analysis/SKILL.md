---
name: timeline-analysis
description: Build a defensible timeline from mixed sources, decide what belongs in it, and read attacker behaviour out of the gaps between events.
whenToUse: Two or more evidence sources must be correlated in time, or a scoped question needs a sequence rather than a list.
---

# Timeline analysis

A timeline is an argument, not a CSV. Every row answers "so what?", and the interesting part is usually the interval between rows.

## Before building

1. **Fix the clock model.** Every source has its own: UTC in cloud audit logs, local time in many Windows logs, epoch in Unix logs, and a timezone in the file metadata. Write the mapping down. A timeline with mixed clocks is worse than no timeline.
2. **Bound it.** Start = earliest credible attacker action (or initial-access vector), end = detection or containment. Anything outside the bounds is context, kept separately.
3. **Choose granularity by question.** "Did they touch this file?" needs seconds. "What was the campaign arc?" needs hours.

## Build

- One row per event: `utc_timestamp | host | source | actor | action | object | result | evidence_ref`.
- Keep **source-native fields** alongside the normalised ones — normalisation loses the detail that resolves contradictions.
- Prefer **record-level citations**: `E-003#Security.evtx/EventRecordID=41822`, not just the file.
- Add derived rows explicitly marked as derived (e.g. "session duration 41m"), never silently interleaved.

## Read

- **Order beats content.** The same 4624 is benign or damning depending on what precedes it.
- **Look for the missing step.** Execution with no delivery, exfil with no staging, persistence with no privilege escalation — a gap means an uncollected source, not a skipped step.
- **Compress aggressively in the report**: the full timeline is an exhibit; the narrative is 10–15 pivots with citations.
- **Distrust precision.** Millisecond timestamps across hosts imply a synchronisation you probably do not have. State the uncertainty (±N seconds) when it matters.

## Anti-forensics in timelines

- Files whose `$SI` timestamps cluster unnaturally, or sit earlier than the install date of the OS/tool that created them.
- A large gap in a high-volume log (Security, Sysmon) with activity either side — check 1102/104 and log file creation time.
- Event records with IDs that jump — records were deleted from the middle.

## Deliverable

1. Bounded, clock-normalised timeline (exhibit).
2. A narrative of 10–15 pivots, each with citation and ATT&CK technique where clear.
3. A short list of what the timeline *cannot* establish, tied to coverage gaps.

`timeline_add` each pivot as you go — do not batch them at the end, or you will lose which artifact supported which row.
