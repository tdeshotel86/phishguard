"""Rule-based phishing detector.

Give it a raw email (bytes or str) and it returns a score from 0 to 100,
a verdict, and a plain-English list of reasons. Uses only the Python
standard library.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Word lists and lookups (easy to extend)
# --------------------------------------------------------------------------

URGENCY_PHRASES = [
    "urgent", "immediately", "within 24 hours", "within 48 hours",
    "act now", "action required", "final notice", "last warning",
    "account will be suspended", "account has been suspended",
    "account will be closed", "account has been locked", "unusual activity",
    "suspicious activity", "unauthorized login", "verify your account",
    "verify your identity", "confirm your identity", "update your payment",
    "payment failed", "your password expires", "password will expire",
    "limited time", "expires today", "failure to comply",
]

CREDENTIAL_PHRASES = [
    # Phrased as requests, so articles that merely mention a topic
    # (e.g. a news digest about Social Security) don't trigger them.
    "enter your password", "confirm your password", "verify your password",
    "verify your login", "provide your credentials", "confirm your credentials",
    "enter your ssn", "provide your ssn", "confirm your ssn", "verify your ssn",
    "enter your social security number", "provide your social security number",
    "confirm your social security number", "verify your social security number",
    "enter your credit card", "update your credit card", "confirm your credit card",
    "update your billing information", "confirm your billing information",
    "confirm your bank account", "verify your bank account", "provide your bank account",
    "enter your routing number", "click here to verify", "click here to unlock",
    "click here to restore", "purchase gift cards", "buy gift cards", "buy some gift cards",
    "send the gift card", "pay with gift cards", "send bitcoin", "pay in bitcoin",
    "process a wire transfer", "make a wire transfer",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear client", "dear account holder",
    "dear valued customer", "dear member", "hello user", "dear sir/madam",
]

# Brand name -> domains that legitimately send mail for it.
BRANDS = {
    "paypal": ["paypal.com"],
    "apple": ["apple.com", "icloud.com", "me.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "outlook.com", "office.com", "office365.com", "live.com"],
    "office365": ["microsoft.com", "office.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazonses.com", "amazonaws.com", "aws.amazon.com"],
    "netflix": ["netflix.com"],
    "google": ["google.com", "googleapis.com", "gmail.com", "googlemail.com", "googlegroups.com", "youtube.com", "google.co.uk", "google.ca"],
    "facebook": ["facebook.com", "facebookmail.com", "meta.com"],
    "instagram": ["instagram.com", "facebookmail.com"],
    "chase": ["chase.com", "jpmorgan.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com", "bofa.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"],
    "irs": ["irs.gov"],
    "coinbase": ["coinbase.com"],
    "dropbox": ["dropbox.com"],
    "linkedin": ["linkedin.com", "linkedinmobileapp.com", "licdn.com", "lnkd.in"],
}

# Free hosting services where anyone can upload a page. Scammers use them so
# the link shows a trusted company's domain (e.g. Google) instead of their own.
FREE_HOSTING = {
    "storage.googleapis.com", "firebasestorage.googleapis.com", "storage.cloud.google.com",
    "sites.google.com", "web.app", "firebaseapp.com", "blob.core.windows.net",
    "s3.amazonaws.com", "r2.dev", "pages.dev", "workers.dev", "netlify.app",
    "vercel.app", "github.io", "glitch.me", "000webhostapp.com", "weebly.com",
    "wixsite.com", "ipfs.io", "dweb.link", "onrender.com", "replit.app",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf",
    "ga", "work", "support", "rest", "fit", "cam", "icu", "buzz", "monster",
}

RISKY_ATTACHMENTS = {
    "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe", "wsf",
    "hta", "msi", "jar", "ps1", "lnk", "iso", "img", "html", "htm", "shtml",
    "docm", "xlsm", "pptm", "one",
}

# Common lookalike character swaps used in fake domains.
LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t"})

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)


# --------------------------------------------------------------------------
# Result types
# --------------------------------------------------------------------------

@dataclass
class Finding:
    points: int
    reason: str


@dataclass
class Result:
    subject: str
    sender: str
    score: int
    verdict: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "subject": self.subject,
            "sender": self.sender,
            "score": self.score,
            "verdict": self.verdict,
            "reasons": [f.reason for f in self.findings],
        }


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

class _LinkCollector(HTMLParser):
    """Collects (href, visible text) pairs and plain text from HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self.text_parts: list[str] = []
        self.forms = 0
        self._href: str | None = None
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self._href = attrs["href"]
            self._anchor_text = []
        elif tag == "form":
            self.forms += 1

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._anchor_text).strip()))
            self._href = None

    def handle_data(self, data):
        self.text_parts.append(data)
        if self._href is not None:
            self._anchor_text.append(data)


def domain_of_address(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    return email_addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in email_addr else ""


def host_of_url(url: str) -> str:
    try:
        return (urlparse(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


def registered_domain(host: str) -> str:
    """Rough 'example.com' from 'mail.login.example.com' (good enough for v1)."""
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _domain_matches(domain: str, allowed: list[str]) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in allowed)


def mentions_brand(text: str, brand: str) -> bool:
    """True if `text` names `brand`. Short brands (ups, irs, dhl) must be a
    whole word so 'groups' or 'firstbank' don't match."""
    text = text.lower().translate(LOOKALIKES)
    tokens = [t for t in re.split(r"[^a-z0-9]+", text) if t]
    if len(brand) <= 4:
        return brand in tokens
    return brand in "".join(tokens) or brand in "".join(tokens).replace("rn", "m")


def _get_bodies(msg: EmailMessage) -> tuple[str, str, list[str]]:
    plain, html, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            attachments.append(filename or "(unnamed)")
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, ValueError):
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        if not isinstance(content, str):
            continue
        if ctype == "text/html":
            html.append(content)
        elif ctype == "text/plain":
            plain.append(content)
    return "\n".join(plain), "\n".join(html), attachments


# --------------------------------------------------------------------------
# Main analysis
# --------------------------------------------------------------------------

VOWELS = set("aeiouy")


def _longest_consonant_run(label: str) -> int:
    run = longest = 0
    for ch in label.lower():
        if ch.isalpha() and ch not in VOWELS:
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    return longest


def random_looking_domain(domain: str) -> bool:
    """True for machine-generated names like 'ksdzlgveyznf.us' or
    'xiqlcb.eupxpk.fbyuhm.us'. Tuned to leave names like sendgrid,
    schwab or hrblock alone."""
    labels = [l for l in domain.lower().split(".")[:-1] if len(l) >= 4]
    if any(re.search(r"[a-z]\d[a-z]\d|\d[a-z]\d[a-z]", l) for l in labels):
        return True
    runs = [_longest_consonant_run(l) for l in labels]
    return any(r >= 6 for r in runs) or sum(r >= 4 for r in runs) >= 2


def _norm_name(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def parse_email(raw: bytes | str) -> EmailMessage:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    return BytesParser(policy=policy.default).parsebytes(raw)


def analyze(raw: bytes | str | EmailMessage, user_address: str | None = None) -> Result:
    """Score one email. `user_address` is the inbox owner's address, used to
    spot mail that uses your own name/username as the sender name."""
    msg = raw if isinstance(raw, EmailMessage) else parse_email(raw)
    findings: list[Finding] = []

    def add(points: int, reason: str) -> None:
        findings.append(Finding(points, reason))

    subject = str(msg.get("Subject", "") or "")
    from_header = str(msg.get("From", "") or "")
    display_name, from_addr = parseaddr(from_header)
    from_domain = domain_of_address(from_header)

    # 1. Sender authentication (Gmail and most providers add this header).
    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", []) or []).lower()
    for check in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{check}=(\w+)", auth)
        if m and m.group(1) in {"fail", "softfail", "permerror"}:
            add(25 if check == "dmarc" else 15,
                f"The sender failed the {check.upper()} check, so it may not really be from {from_domain or 'who it claims'}.")

    # Is this a verified message from a brand's own domain?
    dmarc_pass = re.search(r"\bdmarc=pass\b", auth) is not None
    verified_brand = None
    if dmarc_pass and from_domain:
        verified_brand = next((b for b, d in BRANDS.items() if _domain_matches(from_domain, d)), None)

    # 2. Reply-To / Return-Path pointing somewhere else.
    reply_domain = domain_of_address(str(msg.get("Reply-To", "") or ""))
    if reply_domain and from_domain and registered_domain(reply_domain) != registered_domain(from_domain):
        add(15, f"Replies go to {reply_domain}, not the sender's domain {from_domain}.")

    # 3. Display name pretends to be a brand or an email address.
    name_email_domain = domain_of_address(display_name) if "@" in display_name else ""
    if name_email_domain and from_domain and registered_domain(name_email_domain) != registered_domain(from_domain):
        add(20, f"The sender name shows {name_email_domain}, but the mail really came from {from_domain}.")
    for brand, domains in BRANDS.items():
        if from_domain and mentions_brand(display_name, brand) and not _domain_matches(from_domain, domains):
            add(20, f"The sender calls itself '{display_name}', but the address is at {from_domain}, not an official {brand} domain.")
            break

    # 3b. Sender name is YOUR OWN username/address but sent from elsewhere.
    owners = [user_address] if user_address else []
    owners += [parseaddr(str(a))[1] for a in (msg.get_all("To", []) or [])][:1]
    for owner in owners:
        if not owner or "@" not in owner:
            continue
        local = owner.split("@", 1)[0]
        name = _norm_name(display_name)
        if name and from_addr.lower() != owner.lower() and len(_norm_name(local)) >= 3 and name in {
            _norm_name(local), _norm_name(owner)
        }:
            add(35, f"The sender name is your own username ('{display_name}'), but it came from "
                    f"{from_addr}. Scammers do this to look like a system message about your account.")
            break

    # 3c. Machine-generated sender domain.
    if from_domain and random_looking_domain(from_domain) and not verified_brand:
        add(15, f"The sender domain {from_domain} looks randomly generated, which is common for throwaway scam domains.")

    # 4. Lookalike sender domain (e.g. paypa1.com, amazon-security.net).
    if from_domain:
        for brand, domains in BRANDS.items():
            if mentions_brand(from_domain, brand) and not _domain_matches(from_domain, domains):
                add(20, f"The sender domain {from_domain} looks like {brand}, but isn't an official {brand} domain.")
                break
        if "xn--" in from_domain:
            add(15, f"The sender domain {from_domain} uses special characters that can imitate other sites.")

    # 5. Body content.
    plain, html, attachments = _get_bodies(msg)
    collector = _LinkCollector()
    if html:
        try:
            collector.feed(html)
        except Exception:  # malformed HTML should not crash the scan
            pass
    text = (plain + "\n" + " ".join(collector.text_parts)).lower()
    text = re.sub(r"\s+", " ", text)
    full_text = subject.lower() + " " + text

    urgent = sorted({p for p in URGENCY_PHRASES if p in full_text})
    if urgent:
        add(min(10 + 5 * (len(urgent) - 1), 20),
            "Pressure or threat language: " + ", ".join(f'"{p}"' for p in urgent[:4]) + ".")

    creds = sorted({p for p in CREDENTIAL_PHRASES if p in full_text})
    if creds:
        add(min(10 + 5 * (len(creds) - 1), 20),
            "Asks for sensitive info or a click: " + ", ".join(f'"{p}"' for p in creds[:4]) + ".")

    greet = next((g for g in GENERIC_GREETINGS if g in text), None)
    if greet:
        add(5, f'Generic greeting ("{greet}") instead of your name.')

    if collector.forms:
        add(15, "The email contains a form that can submit data directly.")

    # 6. Links.
    links = list(collector.links)
    for url in URL_RE.findall(plain):
        links.append((url, ""))
    seen_hosts: set[str] = set()
    link_points = 0
    link_reasons: list[str] = []

    for href, anchor in links:
        host = host_of_url(href)
        if not host:
            continue
        seen_hosts.add(host)
        reg = registered_domain(host)
        if not verified_brand and any(host == h or host.endswith("." + h) for h in FREE_HOSTING):
            link_points += 15
            link_reasons.append(f"A link goes to a free hosting service ({host}) where anyone can "
                                "upload a page, a common way to hide scam sites.")
        anchor_hosts = [host_of_url(u) for u in URL_RE.findall(anchor)]
        if not anchor_hosts and re.fullmatch(r"(www\.)?([a-z0-9-]+\.)+[a-z]{2,}/?", anchor.strip().lower()):
            anchor_hosts = [anchor.strip().lower().rstrip("/")]
        for ah in anchor_hosts:
            if ah and registered_domain(ah) != reg:
                link_points += 25
                link_reasons.append(f"A link shows '{ah}' but actually goes to '{host}'.")
        if is_ip(host):
            link_points += 20
            link_reasons.append(f"A link goes to a raw IP address ({host}) instead of a website name.")
        if host in URL_SHORTENERS:
            link_points += 10
            link_reasons.append(f"A link uses a URL shortener ({host}) that hides where it goes.")
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            link_points += 10
            link_reasons.append(f"A link uses a domain ending often seen in scams ({host}).")
        if "xn--" in host:
            link_points += 15
            link_reasons.append(f"A link uses a disguised domain ({host}).")
        if "@" in urlparse(href).netloc:
            link_points += 20
            link_reasons.append("A link hides its real destination with an '@' trick.")
        if host.count(".") >= 4:
            link_points += 5
            link_reasons.append(f"A link has an unusually long web address ({host}).")
        for brand, domains in BRANDS.items():
            if brand == verified_brand:
                continue  # a verified brand linking to its own other sites is normal
            if mentions_brand(host, brand) and not _domain_matches(host, domains):
                link_points += 15
                link_reasons.append(f"A link to {host} uses the name {brand} but isn't an official {brand} site.")
                break

    if link_points:
        add(min(link_points, 40), " ".join(dict.fromkeys(link_reasons)))

    # 7. Attachments.
    risky = []
    for name in attachments:
        lower = name.lower()
        ext = lower.rsplit(".", 1)[-1] if "." in lower else ""
        if ext in RISKY_ATTACHMENTS or re.search(r"\.(pdf|docx?|xlsx?|jpg|png)\.\w+$", lower):
            risky.append(name)
    if risky:
        add(25, "Risky attachment type: " + ", ".join(risky) + ".")

    if verified_brand and findings:
        add(-15, f"Passed Gmail's sender checks as the real {from_domain}, so the score was lowered.")

    score = max(0, min(sum(f.points for f in findings), 100))
    if score >= 50:
        verdict = "LIKELY PHISHING"
    elif score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LOOKS SAFE"

    findings.sort(key=lambda f: -f.points)
    return Result(subject=subject, sender=from_header, score=score, verdict=verdict, findings=findings)
