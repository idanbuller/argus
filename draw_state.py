"""Render the current-state ARGUS diagram (what is built, as of round 20)."""

from PIL import Image, ImageDraw, ImageFont
import os
from pathlib import Path

W, H = 1600, 1000
BG, BAND, BORDER = "#0E1116", "#141A21", "#2A323C"
ACC, ACC2, ACC3, ACC4 = "#4CC9F0", "#F4A261", "#90BE6D", "#B5179E"
TXT, MUT = "#E6EDF3", "#9BA7B4"

img = Image.new("RGB", (W, H), BG)
d = ImageDraw.Draw(img)


def font(sz, bold=False):
    c = r"C:\Windows\Fonts\segoeuib.ttf" if bold else r"C:\Windows\Fonts\segoeui.ttf"
    if not os.path.exists(c):
        c = r"C:\Windows\Fonts\arialbd.ttf" if bold else r"C:\Windows\Fonts\arial.ttf"
    return ImageFont.truetype(c, sz)


F_TITLE, F_SUB = font(36, True), font(15)
F_BAND, F_BOX, F_SM, F_TINY = font(17, True), font(14, True), font(12), font(11)

d.text((44, 26), "ARGUS", font=F_TITLE, fill=TXT)
d.text((44 + d.textlength("ARGUS ", font=F_TITLE), 38),
       "IR · DFIR · detection engineering · threat hunting — as built", font=F_SUB, fill=ACC)
d.text((46, 74), "5 MCP planes · 15 skills · 16 graded exercises · 72 unit tests · SQLite and OpenSearch backends",
       font=F_TINY, fill=MUT)


def box(xy, fill, outline, r=10, w=2):
    d.rounded_rectangle(xy, radius=r, fill=fill, outline=outline, width=w)


# ---------- agent ----------
y = 104
box((36, y, W - 36, y + 150), BAND, ACC)
d.text((54, y + 10), "1 · AGENT  —  DSH preset `argus` (installed, active)", font=F_BAND, fill=ACC)
planes = [
    ("argus_case", "case · evidence hash\nfindings · timeline\ncoverage · bundle"),
    ("argus_index", "SQLite or OpenSearch\nsearch · aggregate\nhost inventory"),
    ("argus_host", "pytsk3 image access\nEVTX query\nbounded BFS find"),
    ("argus_cloud", "5 providers normalized\nidentity chain\nevidence-debt audit"),
    ("argus_detect", "Sigma subset → SPL/KQL\nback-test · ATT&CK\ncoverage"),
]
x = 54
for name, desc in planes:
    box((x, y + 40, x + 290, y + 136), "#171E26", BORDER, 8, 1)
    d.text((x + 10, y + 46), name, font=F_BOX, fill=ACC)
    for i, line in enumerate(desc.split("\n")):
        d.text((x + 10, y + 68 + i * 18), line, font=F_TINY, fill=MUT)
    x += 300
d.text((54, y + 140 - 12), "26 tools · append-only audit · citations enforced by the tool, not the prompt",
       font=F_TINY, fill=MUT)

# ---------- custody ----------
y2 = 272
box((36, y2, 760, y2 + 210), BAND, ACC2)
d.text((54, y2 + 10), "2 · CUSTODY  —  what makes a finding usable", font=F_BAND, fill=ACC2)
rows = [
    ("evidence.json", "SHA-256 at register; verify detects change"),
    ("findings.json", "F-<examiner>-NNN · DRAFT until a human approves"),
    ("approvals.jsonl", "written only by the CLI, never by the agent"),
    ("coverage.json", "the gaps, stated in the report"),
    ("bundle.manifest", "portable export + root hash, offline verify"),
]
for i, (k, v) in enumerate(rows):
    d.text((54, y2 + 40 + i * 30), k, font=F_SM, fill=ACC2)
    d.text((54 + 190, y2 + 40 + i * 30), v, font=F_TINY, fill=MUT)
d.text((54, y2 + 192), "the approval gate is a CLI the model cannot call", font=F_TINY, fill=ACC2)

# ---------- lab ----------
box((776, y2, W - 36, y2 + 210), BAND, ACC3)
d.text((794, y2 + 10), "3 · LAB  —  16 graded exercises", font=F_BAND, fill=ACC3)
lab = [
    ("real evidence (NIST)", "CFReDS ownership 13/13 · comms 6/6 · recycle 2/2", ACC3),
    ("host (synthetic)", "S01 ransomware · S02 Kerberoast · S03 fileless · S05 wiper", ACC3),
    ("cloud", "S06 M365 · S07 Azure · S08 AWS · S09 K8s · S10 GCP · S11 multi", ACC3),
    ("detection & hunt", "S13 4/4 rules · S14 50-host hunt (0 FP)", ACC3),
    ("evidence debt", "S12 flight recorder: 50 pp closed by arming", ACC3),
]
for i, (k, v, c) in enumerate(lab):
    d.text((794, y2 + 40 + i * 32), k, font=F_BOX, fill=c)
    d.text((794 + 172, y2 + 42 + i * 32), v, font=F_TINY, fill=MUT)

# ---------- not verified ----------
y3 = y2 + 226
box((36, y3, W - 36, y3 + 118), "#1B1520", ACC4)
d.text((54, y3 + 10), "4 · NOT VERIFIED  —  say it plainly", font=F_BAND, fill=ACC4)
items = [
    ("agent never executed", "no headless CLI; needs one GUI session on the preset"),
    ("T1 never started", "WSL refused by policy, Docker absent: SIFT/OpenSearch/Timesketch unrun"),
    ("cloud range authored only", "Terraform never planned or applied"),
]
for i, (k, v) in enumerate(items):
    d.text((54 + i * 500, y3 + 42), k, font=F_BOX, fill=TXT)
    d.text((54 + i * 500, y3 + 66), v[:64], font=F_TINY, fill=MUT)
    if len(v) > 64:
        d.text((54 + i * 500, y3 + 84), v[64:], font=F_TINY, fill=MUT)

# ---------- scorecard ----------
y4 = y3 + 134
box((36, y4, W - 36, y4 + 92), "#151020", ACC)
d.text((54, y4 + 10), "5 · CURRENT SCORECARD", font=F_BAND, fill=ACC)
metrics = [("run_all.py", "23/23"), ("unit tests", "72"), ("skills", "15/15"),
           ("citation validity", "1.00"), ("hallucinated ids", "0")]
x = 54
for k, v in metrics:
    box((x, y4 + 40, x + 288, y4 + 80), "#1D1524", BORDER, 6, 1)
    d.text((x + 10, y4 + 46), k, font=F_TINY, fill=MUT)
    d.text((x + 10, y4 + 60), v, font=F_BOX, fill=TXT)
    x += 300

d.text((44, H - 30), "Everything above is reproducible offline except the four boxes in section 4.",
       font=F_TINY, fill=MUT)

out = str(Path(__file__).resolve().parent / "argus-architecture-built.png")
img.save(out)
print(out)
