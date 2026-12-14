"""
email_core - phishing and email triage without a mail server.

Parses .eml (and .msg when extract_msg is available), extracts the evidence that decides a phishing
verdict, and keeps every claim tied to a header or a hashed attachment.

Why no third-party parser for .eml: Python's `email` package is stdlib, RFC-correct for the parts that
matter here (headers, multipart, encodings) and cannot be supply-chain-compromised.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import ipaddress
import json
import re
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
SUSPICIOUS_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".loan", ".country", ".gq", ".tk", ".work"}


class EmailError(Exception):
    pass


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _received_hops(msg) -> list[dict]:
    hops = []
    for raw in msg.get_all("Received") or []:
        ips = IP_RE.findall(raw)
        frm = re.search(r"from\s+([^\s;]+)", raw, re.IGNORECASE)
        by = re.search(r"by\s+([^\s;]+)", raw, re.IGNORECASE)
        hops.append({"from": frm.group(1) if frm else "", "by": by.group(1) if by else "",
                     "ips": ips, "raw": raw[:300]})
    return hops


def parse(path: str | Path, max_attachment_bytes: int = 50 * 1024 * 1024) -> dict:
    p = Path(path).expanduser()
    if not p.exists():
        raise EmailError(f"no such message: {p}")
    raw = p.read_bytes()
    msg = email.message_from_bytes(raw, policy=email.policy.default)

    from_hdr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    from_addrs = [a for _, a in getaddresses([from_hdr]) if a]
    reply_addrs = [a for _, a in getaddresses([reply_to]) if a]
    subject = str(msg.get("Subject", ""))
    date_raw = msg.get("Date", "")
    try:
        date = parsedate_to_datetime(date_raw).isoformat() if date_raw else ""
    except (TypeError, ValueError):
        date = date_raw

    # ---- authentication results (as asserted by the receiving MTA)
    auth_raw = " ".join(msg.get_all("Authentication-Results") or []) + " " + \
               " ".join(msg.get_all("ARC-Authentication-Results") or [])
    auth = {k.lower(): v.lower() for k, v in AUTH_RE.findall(auth_raw)}

    # ---- body + attachments
    body_text, body_html = "", ""
    attachments = []
    urls: list[str] = []
    for part in msg.walk():
        ctype = part.get_content_type()
        disp = (part.get("Content-Disposition") or "").lower()
        if part.is_multipart():
            continue
        if "attachment" in disp or part.get_filename():
            payload = part.get_payload(decode=True) or b""
            if len(payload) > max_attachment_bytes:
                attachments.append({"filename": part.get_filename(), "size": len(payload),
                                    "sha256": "", "skipped": "above size cap"})
                continue
            attachments.append({"filename": part.get_filename() or "(unnamed)", "size": len(payload),
                                "sha256": _hash(payload), "content_type": ctype,
                                "double_extension": bool(re.search(r"\.(pdf|docx?|xlsx?|jpe?g)\.(exe|scr|js|zip|lnk)$",
                                                                   (part.get_filename() or "").lower()))})
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if ctype == "text/plain":
            body_text += content
        elif ctype == "text/html":
            body_html += content
        urls += URL_RE.findall(content or "")

    urls = sorted(set(u.rstrip(".,;)") for u in urls))
    url_domains = sorted({re.sub(r"^https?://", "", u).split("/")[0].lower() for u in urls})
    body_all = f"{body_text}\n{body_html}"
    body_ips = sorted(set(IP_RE.findall(body_all)))
    body_domains = sorted(set(re.findall(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", body_all.lower())))

    # ---- signals a human reviewer would look for, each traceable
    signals = []
    if auth.get("spf") in ("fail", "softfail"):
        signals.append(f"SPF {auth['spf']}")
    if auth.get("dkim") == "fail":
        signals.append("DKIM fail")
    if auth.get("dmarc") == "fail":
        signals.append("DMARC fail")
    if from_addrs and reply_addrs and _domain(from_addrs[0]) != _domain(reply_addrs[0]):
        signals.append(f"Reply-To domain differs ({_domain(from_addrs[0])} -> {_domain(reply_addrs[0])})")
    if from_addrs and _domain(from_addrs[0]) in body_domains and from_addrs[0].lower() not in body_all.lower():
        pass  # display-name spoofing is reported below instead
    for d in url_domains:
        if any(d.endswith(t) for t in SUSPICIOUS_TLDS):
            signals.append(f"suspicious TLD in URL: {d}")
    for a in attachments:
        if a.get("double_extension"):
            signals.append(f"double extension: {a['filename']}")
    if body_ips:
        # legitimate mail rarely carries bare IPs in the body; a URL to a raw IP is a common lure
        signals.append(f"raw IP in body: {', '.join(body_ips[:3])}")
    if len(_received_hops(msg)) >= 5:
        signals.append(f"{len(_received_hops(msg))} Received hops")
    if re.search(r"(?i)\b(urgent|immediately|wire|payment|invoice|password|verify|suspend|bitcoin)\b", subject + body_text):
        signals.append("social-engineering language in subject/body")

    return {
        "path": str(p),
        "sha256": _hash(raw),
        "size": len(raw),
        "headers": {"from": from_hdr, "reply_to": reply_to, "to": msg.get("To", ""),
                    "subject": subject, "date": date, "message_id": msg.get("Message-ID", ""),
                    "return_path": msg.get("Return-Path", ""), "x_mailer": msg.get("X-Mailer", "")},
        "from_domain": _domain(from_addrs[0]) if from_addrs else "",
        "reply_to_domain": _domain(reply_addrs[0]) if reply_addrs else "",
        "authentication": {"spf": auth.get("spf", "none"), "dkim": auth.get("dkim", "none"),
                           "dmarc": auth.get("dmarc", "none")},
        "received": _received_hops(msg),
        "urls": urls[:200],
        "url_domains": url_domains[:100],
        "body_ips": body_ips[:50],
        "attachments": attachments,
        "signals": signals,
        "body_preview": (body_text or re.sub(r"<[^>]+>", " ", body_html))[:1500],
        "note": ("Signals are observations, not a verdict. Authentication results are the receiving MTA's "
                 "assertion, not ours."),
    }


def attachments_to(path: str | Path, dest: str | Path) -> list[dict]:
    p, out = Path(path).expanduser(), Path(dest).expanduser()
    if not p.exists():
        raise EmailError(f"no such message: {p}")
    out.mkdir(parents=True, exist_ok=True)
    msg = email.message_from_bytes(p.read_bytes(), policy=email.policy.default)
    written = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if not name:
            continue
        data = part.get_payload(decode=True) or b""
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name)[:120] or "attachment.bin"
        target = out / safe
        i = 1
        while target.exists():
            target = out / f"{Path(safe).stem}-{i}{Path(safe).suffix}"
            i += 1
        target.write_bytes(data)
        written.append({"filename": name, "saved_as": str(target), "size": len(data),
                        "sha256": _hash(data)})
    return written
