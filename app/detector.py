import argparse
import ipaddress
import json
import mimetypes
import re
import sys
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import urlparse

import tldextract
from bs4 import BeautifulSoup

from parser import parse_email_bytes

URL_PATTERN = r"\b(?:https?://|www\.)[^\s<>\"']+"
LOOKS_LIKE_DOMAIN = r"^[a-z0-9-]+(\.[a-z0-9-]+)+(/\S*)?$"
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
}
RISKY_TLDS = {
    "xyz",
    "top",
    "zip",
    "mov",
    "click",
    "tk",
    "ml",
    "gq",
    "cf",
    "work",
    "loan",
}
PAIRS = {")": "(", "]": "[", "}": "{"}
# brands people like to fake (written like in a domain) and their real domains
KNOWN_BRANDS = {
    "meridianbank": {"meridianbank.com", "meridianbank.co.il"},
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com"},
}
LOOKALIKE_SWAPS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l")]
CATEGORIES = ["Links", "Sender", "Wording", "Attachments", "History"]
AUTH_RULES = [
    (
        "spf",
        "fail",
        15,
        "Sending server isn't allowed to send for this domain (SPF fail)",
    ),
    (
        "spf",
        "softfail",
        10,
        "Sending server probably isn't allowed to send for this domain (SPF softfail)",
    ),
    ("dkim", "fail", 15, "Email signature is invalid (DKIM fail)"),
    ("dkim", "none", 5, "Email isn't signed (no DKIM)"),
    ("dmarc", "fail", 20, "Sender's domain couldn't be verified (DMARC fail)"),
]
# (indicator, points, phrases), one finding per line that matches
WORDING_RULES = [
    (
        "Urgent wording",
        15,
        [
            "urgent",
            "immediately",
            "within 24 hours",
            "act now",
            "final notice",
            "expires today",
        ],
    ),
    (
        "Threatening wording",
        15,
        ["suspended", "account closure", "locked", "unauthorized", "legal action"],
    ),
    (
        "Asks for a password or card details",
        25,
        [
            "password",
            "verify your identity",
            "confirm your identity",
            "card details",
            "login details",
        ],
    ),
    (
        "Talks about money or a prize",
        15,
        ["you have won", "lottery", "gift card", "wire transfer", "bitcoin", "refund"],
    ),
    ("Generic greeting", 5, ["dear customer", "dear user", "dear account holder"]),
]
DANGEROUS_EXTS = set(
    ".exe .scr .js .vbs .bat .cmd .ps1 .jar .msi .iso .img .hta .lnk .html .htm".split()
)
DOCUMENT_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}
MACRO_EXTS = {".docm", ".xlsm", ".pptm"}
MIME = mimetypes.MimeTypes()
SUSPICIOUS_FROM = 30
PHISHING_FROM = 60
EXTRACT = tldextract.TLDExtract(suffix_list_urls=())  # use the built-in list


# --- Shared helpers ---


def finding(category, indicator, points, evidence):
    """Build one finding dict."""
    return {
        "category": category,
        "indicator": indicator,
        "points": points,
        "evidence": evidence,
    }


def is_ip(host):
    """True if host is an IP address (IPv4 or IPv6), also the one number form."""
    try:
        if host.isdigit():
            # browsers open http://3405803821/ as 203.0.113.45
            ipaddress.IPv4Address(int(host))
        else:
            ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def safe_urlparse(url):
    """urlparse that returns None instead of crashing on a broken URL."""
    try:
        return urlparse(url)
    except ValueError:
        return None


def registered_domain(domain):
    """bounce.meridianbank.com -> meridianbank.com. IPs stay as they are."""
    if domain is None:
        return None
    domain = domain.lower()
    # if this returned None, links to an IP would never get compared
    if is_ip(domain):
        return domain
    return EXTRACT(domain).top_domain_under_public_suffix or None


def different_owners(domain_a, domain_b):
    """True if both exist and have different registered domains."""
    # so mail.x.com and secure.x.com count as the same company
    a = registered_domain(domain_a)
    b = registered_domain(domain_b)
    return a is not None and b is not None and a != b


# --- Links ---


def clean_url(url):
    """Remove trailing punctuation and unmatched closing brackets from a URL."""
    while url:
        last = url[-1]
        if last in ".,;:!?":
            url = url[:-1]
        # keep ")" if it has a "(" (wikipedia links)
        elif last in PAIRS and url.count(last) > url.count(PAIRS[last]):
            url = url[:-1]
        else:
            break
    return url


def extract_urls(text):
    """Find http(s):// and www. links in plain text."""
    if text is None:
        return []

    clean_urls = []
    for url in re.findall(URL_PATTERN, text, re.IGNORECASE):
        url = clean_url(url)
        if url.lower().startswith("www."):
            url = "http://" + url
        clean_urls.append(url)
    return clean_urls


def extract_html_links(html):
    """href and visible text of every <a> tag."""
    if html is None:
        return []

    soup = BeautifulSoup(html, "html.parser")
    links = []

    for a in soup.find_all("a", href=True):
        links.append({"href": a["href"], "text": a.get_text(strip=True)})

    return links


def get_host(text):
    """Hostname from a URL or from text that looks like a domain, or None."""
    if text is None:
        return None
    # urlparse needs the http:// part
    if re.match(LOOKS_LIKE_DOMAIN, text, re.IGNORECASE):
        text = "http://" + text
    parsed = safe_urlparse(text)
    if parsed is None:
        return None
    return parsed.hostname


def check_url(url):
    """Findings for a single URL."""
    findings = []
    parsed = safe_urlparse(url)
    if parsed is None:
        return [finding("Links", "Link could not be parsed", 10, [url])]
    host = parsed.hostname

    if host is None:
        return findings

    if is_ip(host):
        findings.append(finding("Links", "Link uses a raw IP address", 25, [url]))
    if parsed.scheme == "http":
        findings.append(finding("Links", "Link uses HTTP instead of HTTPS", 10, [url]))
    if registered_domain(host) in SHORTENERS:
        findings.append(finding("Links", "Link uses a known URL shortener", 15, [url]))
    if any(host.endswith("." + tld) for tld in RISKY_TLDS):
        findings.append(finding("Links", "Link uses a risky TLD", 15, [url]))
    if "@" in parsed.netloc:
        findings.append(
            finding("Links", "Link hides its real destination after an @", 25, [url])
        )
    if "xn--" in host or not host.isascii():
        findings.append(
            finding("Links", "Link uses lookalike characters (punycode)", 20, [url])
        )

    return findings


def check_link_text(link):
    """Finding if the visible text shows one host but the link goes to another."""
    findings = []
    text_host = get_host(link["text"])
    href_host = get_host(link["href"])

    if different_owners(text_host, href_host):
        evidence = f"text: {link['text']}, href: {link['href']}"
        findings.append(
            finding(
                "Links",
                "Link text shows one host but the link goes to another",
                30,
                [evidence],
            )
        )
    return findings


def check_links(email):
    """All link findings for a parsed email."""
    findings = []

    # set so the same link isn't checked twice
    urls = set(extract_urls(email["text_body"]))
    links = extract_html_links(email["html_body"])

    for link in links:
        urls.add(link["href"])
    # sorted so the findings come out in the same order every run
    for url in sorted(urls):
        findings.extend(check_url(url))
    for link in links:
        findings.extend(check_link_text(link))

    return findings


# --- Sender ---


def check_sender(email):
    """Sender spoofing findings for a parsed email."""
    findings = []

    if different_owners(email["from_domain"], email["reply_to_domain"]):
        evidence = f"From: {email['from_domain']}, Reply-To: {email['reply_to_domain']}"
        findings.append(
            finding(
                "Sender",
                "Replies go to a different domain than the sender",
                20,
                [evidence],
            )
        )

    if different_owners(email["from_domain"], email["return_path_domain"]):
        evidence = (
            f"From: {email['from_domain']}, Return-Path: {email['return_path_domain']}"
        )
        findings.append(
            finding(
                "Sender",
                "Return-Path on a different registered domain than From",
                10,
                [evidence],
            )
        )

    return findings


def check_brand_name(email):
    """Display name says a brand, but the address isn't the brand's."""
    # "Meridian-Bank Support" -> "meridianbanksupport"
    name = (email["from_name"] or "").lower().replace(" ", "").replace("-", "")
    domain = registered_domain(email["from_domain"])
    for brand, real_domains in KNOWN_BRANDS.items():
        if brand in name and domain not in real_domains:
            evidence = [f"{email['from_name']} <{domain or 'unknown'}>"]
            return [finding("Sender", "Display name fakes a brand", 25, evidence)]
    return []


def check_lookalike(email):
    """From domain looks like a brand's domain but isn't one."""
    domain = registered_domain(email["from_domain"])
    label = EXTRACT(domain or "").domain  # rneridianbank.com -> rneridianbank
    # paypa1 -> paypal, so it's compared to the brand it fakes
    for fake, real in LOOKALIKE_SWAPS:
        label = label.replace(fake, real)
    for brand, real_domains in KNOWN_BRANDS.items():
        # close to the brand (meridianbnk) or contains it (paypal-verify)
        similar = SequenceMatcher(None, label, brand).ratio() >= 0.85
        if (similar or brand in label) and domain not in real_domains:
            evidence = [f"{domain} looks like {brand}"]
            return [finding("Sender", "Sender domain is a lookalike", 30, evidence)]
    return []


def check_auth(email):
    """Findings from the SPF / DKIM / DMARC results."""
    findings = []
    if email["auth_results"] is None:
        return findings
    auth = email["auth_results"].lower()
    for method, result, points, message in AUTH_RULES:
        token = f"{method}={result}"
        # \b so "spf=fail" doesn't match inside "spf=failed" or "xspf=fail"
        if re.search(rf"\b{token}\b", auth):
            findings.append(finding("Sender", message, points, [token]))
    return findings


# --- Wording ---


def check_wording(email):
    """One finding per wording rule, with the phrases that matched."""
    parts = [email["subject"], email["text_body"]]
    if email["html_body"] is not None:
        parts.append(BeautifulSoup(email["html_body"], "html.parser").get_text(" "))
    # lowercase and single spaces, so "verify your\nidentity" still matches
    text = " ".join(" ".join(p for p in parts if p).lower().split())
    findings = []
    for indicator, points, phrases in WORDING_RULES:
        # "in" first: a plain search is much faster than a regex over a big email
        found = [
            p for p in phrases if p in text and re.search(rf"\b{re.escape(p)}\b", text)
        ]
        if found:
            findings.append(finding("Wording", indicator, points, found))
    return findings


# --- Attachments ---


def check_attachments(email):
    """Findings for attachments that are programs or lie about their type."""
    findings = []
    for att in email["attachments"]:
        if att["filename"] is None:
            continue
        path = Path(att["filename"].lower().rstrip(". "))
        # "statement.pdf.exe" -> [".pdf", ".exe"] and ".exe"
        exts, last = path.suffixes, path.suffix
        hits = []
        if last in DANGEROUS_EXTS:
            hits.append(("Attachment is a program or script", 30))
            if len(exts) > 1 and exts[-2] in DOCUMENT_EXTS:
                hits.append(("Program hidden behind a document name", 20))
        if last in MACRO_EXTS:
            hits.append(("Office file with macros", 20))
        # "application/pdf" -> [".pdf"]; octet-stream just means "some file"
        declared = att["content_type"]
        expected = MIME.guess_all_extensions(declared)
        if declared != "application/octet-stream" and expected and last not in expected:
            hits.append(("File type doesn't match its name", 15))
        for indicator, points in hits:
            evidence = [f"{att['filename']} ({declared})"]
            findings.append(finding("Attachments", indicator, points, evidence))
    return findings


# --- History ---


def check_history(email, history):
    """Finding if the sender's domain was flagged as phishing in earlier scans."""
    # history is history.count_flagged (or None), passed in so the checks need no database
    domain = registered_domain(email["from_domain"])
    if history is None or domain is None:
        return []
    count = history(domain)
    if count == 0:
        return []
    evidence = [f"{domain}: flagged in {count} earlier scan(s)"]
    return [
        finding("History", "Sender domain was flagged as phishing before", 20, evidence)
    ]


# --- Scoring ---


def verdict_for(score):
    """0-29 Low risk, 30-59 Suspicious, 60+ Likely phishing."""
    if score >= PHISHING_FROM:
        return "Likely phishing"
    if score >= SUSPICIOUS_FROM:
        return "Suspicious"
    return "Low risk"


def merge_findings(findings):
    """One finding per rule: points count once, evidence is joined."""
    # else 8 plain http links would add 80 points for one rule
    merged = {}
    for f in findings:
        key = (f["category"], f["indicator"])
        if key in merged:
            merged[key]["evidence"] += f["evidence"]
        else:
            merged[key] = {**f, "evidence": list(f["evidence"])}
    for f in merged.values():
        f["evidence"] = sorted(set(f["evidence"]))
    return list(merged.values())


def content_report(email):
    """Every check except History (the app caches this)."""
    findings = merge_findings(
        check_links(email)
        + check_sender(email)
        + check_brand_name(email)
        + check_lookalike(email)
        + check_auth(email)
        + check_wording(email)
        + check_attachments(email)
    )
    return {
        "findings": findings,
        "subject": email["subject"],
        "from_name": email["from_name"],
        "from_domain": email["from_domain"],
    }


def finish_report(content, history=None):
    """Add History, the score and the verdict."""
    findings = list(content["findings"])

    if sum(f["points"] for f in findings) >= SUSPICIOUS_FROM:
        findings += check_history(content, history)
    findings.sort(key=lambda f: (-f["points"], f["category"], f["indicator"]))
    score = min(sum(f["points"] for f in findings), 100)
    return {
        "score": score,
        "verdict": verdict_for(score),
        "findings": findings,
        "subject": content["subject"],
        "from_name": content["from_name"],
        "from_domain": content["from_domain"],
    }


def analyze(email, history=None):
    """Run every check and build the report."""
    return finish_report(content_report(email), history)


# --- CLI ---


def print_report(report):
    """Verdict, sender, subject and every indicator, for the terminal."""
    sender = report["from_domain"] or "unknown"
    if report["from_name"]:
        sender = f"{report['from_name']} <{sender}>"
    print(f"Verdict: {report['verdict'].upper()}  (score {report['score']}/100)")
    print(f"From:    {sender}")
    print(f"Subject: {report['subject'] or '(no subject)'}")
    print()
    print(f"Indicators found ({len(report['findings'])}):")
    for f in report["findings"]:
        print(f"  +{f['points']:<4}{f['indicator']}")
        # "; " because some evidence already has a comma in it
        print(f"       {'; '.join(f['evidence'])}")


def print_history(rows):
    """The last scans as a small table."""
    print(
        f"{'Scanned (UTC)':<16}  {'Score':>5}  {'Verdict':<16}  "
        f"{'Sender':<24}  {'Source':<20}  Served by"
    )
    for row in rows:
        print(
            f"{row['scanned_at']:%Y-%m-%d %H:%M}  {row['score']:>5}  "
            f"{row['verdict']:<16}  {row['sender_domain'] or '-':<24}  "
            f"{row['source'] or '-':<20}  {row['served_by'] or '-'}"
        )


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument(
        "file", nargs="?", help="an .eml file, or a text file with a pasted email"
    )
    cli.add_argument("--json", action="store_true", help="print the report as JSON")
    cli.add_argument("--history", action="store_true", help="show the last scans")
    cli.add_argument(
        "--db",
        action="store_true",
        help="check the sender's history and save this scan",
    )
    args = cli.parse_args()
    if args.history:
        if args.file is not None or args.db or args.json:
            cli.error("use --history on its own")
    elif args.file is None:
        cli.error("give an email file, or --history")
    elif not Path(args.file).is_file():
        cli.error(f"no such file: {args.file}")
    else:
        data = Path(args.file).read_bytes()
        if not data.strip():
            cli.error(f"the email is empty: {args.file}")
        email = parse_email_bytes(data)

    if not (args.db or args.history):
        report = analyze(email)
    else:
        # history imports this file, so it can't be imported at the top
        import history

        try:
            history.check_config()
        except RuntimeError as e:
            cli.error(str(e))
        if args.history:
            try:
                print_history(history.load_history())
            except history.DB_ERRORS as e:
                sys.exit(f"could not read the history: {e}")
            return
        report = analyze(email, history=history.count_flagged)
        try:
            history.save_scan(report, Path(args.file).name, "cli")
        except history.DB_ERRORS:
            print("warning: could not save the scan", file=sys.stderr)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
        if not args.db:
            print("\nHistory not checked (use --db)")


if __name__ == "__main__":
    main()
