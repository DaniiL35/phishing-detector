import ipaddress
import re
from urllib.parse import urlparse

import tldextract
from bs4 import BeautifulSoup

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


def analyze(email):
    """Run every check and build the report."""
    findings = merge_findings(
        check_links(email) + check_sender(email) + check_auth(email)
    )
    findings.sort(key=lambda f: (-f["points"], f["category"], f["indicator"]))
    score = min(sum(f["points"] for f in findings), 100)
    return {
        "score": score,
        "verdict": verdict_for(score),
        "findings": findings,
        "subject": email["subject"],
        "from_name": email["from_name"],
        "from_domain": email["from_domain"],
    }
