---
name: ntfs-and-antiforensics
description: Recover deleted content, detect timestamp manipulation, and read the filesystem's own flight recorder.
whenToUse: Files were deleted, timestamps look wrong, or you need to prove something existed that is no longer there.
---

# NTFS and anti-forensics

NTFS keeps its own log of change. Attackers delete files and edit timestamps; they rarely rewrite `$LogFile`
or `$UsnJrnl` coherently.

## The four artefacts

| Artefact | Answers | Notes |
|---|---|---|
| `$MFT` | what existed, sizes, both timestamp sets | `$STANDARD_INFORMATION` is user-writable, `$FILE_NAME` is not |
| `$UsnJrnl:$J` | create/delete/rename with sequence numbers | sparse; carve it, parse with MFTECmd |
| `$LogFile` | metadata operations, order of events | LSN ordering resolves "which happened first" |
| `$I30` (directory index) | names of deleted entries in slack | recovers filenames after MFT reuse |

## Timestomping detection

- `SI` earlier than `FN` beyond what a copy would explain; both earlier than the volume creation date.
- Nanosecond precision in `SI` where the source filesystem had none (a Linux-authored timestamp on a Windows file).
- A cluster of files sharing an identical suspicious timestamp — tool signatures do this.
- `$UsnJrnl` showing a write to the file's metadata after the claimed modification time.

## Deleted-file recovery

1. Read `$MFT` for records marked not-in-use; check the sequence number in `$UsnJrnl` to see if the record was reused.
2. Carve from unallocated space when the record is gone (file headers, `FILE` magic, `$I30` slack).
3. Hash every recovered artefact before analysis, and record the offset it came from — a carved file without a location is not evidence.
4. State the recovery method; "recovered" without a method invites challenge.

## Anti-forensics checklist

VSS deletion (`vssadmin delete shadows`), `$UsnJrnl` deletion, log clearing (1102), wiper markers
(overwritten headers, patterned fills), privacy cleaners, encrypted containers. Each is also a detection
opportunity: record the event id and the tool's artefacts.

## Rule

Do not assert a negative from a filesystem you could not parse. If the volume is BitLocker-encrypted or the
image is incomplete, that is a coverage gap, stated as such.
