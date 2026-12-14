---
name: knowledge-retrieval
description: Ground a claim in ATT&CK (and local notes) with a citation instead of guessing - search the local knowledge index before naming a technique or explaining an actor behaviour.
whenToUse: You are about to write a technique ID, a tactic name, or an explanation of why a behaviour matters, and want the authoritative wording with a source.
---

# Knowledge retrieval

Guessing a technique ID is a small lie that compounds: it propagates into detection coverage, reports and
metrics. Search first, cite the result.

## Procedure

1. `knowledge_status` — is the index built, how many documents.
2. `knowledge_search` with the behaviour, not the ID: *"service ticket cracked offline"*, not *"T1558"*.
3. Read the excerpt. If the top hit is only loosely related, search again with different words — the index
   ranks by term overlap, not by understanding.
4. In the finding, write `T1558.003 (Kerberoasting — MITRE ATT&CK)` and put the URL in the report. If the
   technique matters to the case, also cite the evidence that showed the behaviour.

## What the index is and is not

| Is | Is not |
|---|---|
| ATT&CK enterprise techniques with descriptions and detection notes | an analyst's judgement |
| keyword/BM25 ranking over that text | semantic search (no embeddings) |
| local, offline, fast | a substitute for reading the technique page when it decides a finding |

## Rules

- **Never invent a technique ID.** If the search returns nothing usable, write the behaviour in words and
  say the technique is unconfirmed.
- A citation to ATT&CK explains the *class* of behaviour; it is never evidence that the behaviour happened.
  Evidence comes from the case.
- Keep excerpts short; quote the sentence, not the page.
