---
name: threat-hunt
description: Run a hypothesis-driven hunt across a dataset without an alert, and report a defensible negative as clearly as a positive.
whenToUse: No alert is given, or you need to find compromised hosts that detection did not flag.
---

# Threat hunting

A hunt is an experiment with a stated hypothesis, a population and a decision rule. "I looked around"
is not a hunt.

## Structure

1. **Hypothesis**, falsifiable and narrow: *"An actor using stolen service-account tokens would show a
   service account authenticating from a host that never runs workloads for it."*
2. **Population**: which hosts/accounts/events. Say how many, and why that set.
3. **Data**: which source, which fields, what retention. If the source cannot answer the hypothesis,
   the hunt is unanswerable — say so before spending the time.
4. **Decision rule**: what pattern confirms, what refutes, what is inconclusive.
5. **Execute with counting first.** `detect_aggregate` on the field, look at the rare tail, then pivot
   into individual events. Do not start with full-text search unless the indicator is exact.
6. **Result**: hits triaged individually, each with a citation or dismissed with a reason.

## Analytic techniques that scale

- **Stack counting**: rare values of a field are where anomalies live (parent processes per host).
- **First-seen**: a process/account pair that appears for the first time in the window.
- **Baseline deviation**: compare a host against its own history, not against the fleet average.
- **Identity mismatch**: a credential used from a context it has never been used from.
- **Missing expected event**: an account that usually logs on daily is silent — also a signal.

## The negative result

Most hunts find nothing. That is a valid outcome if you can state: hypothesis, population, data
coverage, decision rule, and why the negative is trustworthy *given the gaps*. A negative from a
dataset missing the relevant source is not a negative; it is a gap.

## Output

Hypothesis · population size · queries used (with counts) · findings with citations · coverage limits ·
recommended new detections derived from the hunt.
