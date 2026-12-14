---
name: timesketch-timelines
description: Push a case timeline into Timesketch and open it as a sketch, so a human can review a million-row supertimeline in a browser.
whenToUse: A case has a timeline CSV/JSONL that is too large to read in the transcript, or a reviewer needs to explore it interactively.
---

# Timesketch

Timesketch is where the **human** looks at a big timeline. ARGUS should use it for scale and review, not as
its own source of truth: findings still cite the case's evidence ids.

## Procedure

1. `ts_status` - reachable, authenticated, how many sketches exist.
2. `ts_sketch_create` - one sketch per case or per question, named so a stranger can find it:
   `<CASE-ID> — <question>`. Put the scope in the description.
3. Export the timeline as CSV with at least `datetime` and `message` columns (Timesketch infers the rest:
   `timestamp_desc`, `hostname`, `user`).
4. `ts_upload` with a `timeline_name` that states its origin, e.g. `mft-ntfs-ws01`.
5. Wait for the timeline status to become `ready` before telling a reviewer it is there. `processing` means
   the Celery worker is still indexing.

## What each failure means

| Symptom | Meaning |
|---|---|
| `auth rejected` | wrong `TIMESKETCH_USER` / `TIMESKETCH_PASSWORD` |
| `Unable to upload file. File is empty` | the `total_file_size` field was missing/stale; the client sends it |
| timeline stuck `processing` | no Celery worker, or it cannot see the upload folder |
| `UnsupportedDatastoreVersionError` | OpenSearch is older than Timesketch requires (>= 2.19.5) |

## Rules

- **Additive only.** Create sketches and upload timelines; never delete a sketch or a timeline - a reviewer
  may be mid-analysis.
- Do not paste the whole timeline into the report. Link the sketch URL and cite the case evidence ids.
- One timeline per source file, named after the source. Merging sources silently destroys the provenance the
  case depends on.
