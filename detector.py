import ipaddress
import re
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from parser import parse_email


def finding(indicator, points, evidence):
    return {"indicator": indicator, "points": points, "evidence": evidence}


# --- Links ---

URL_PATTERN = r"https?://[^\s<>\"']+"
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly"}
RISKY_TLDS = {"xyz", "top", "zip", "mov", "click", "tk", "ml", "gq", "cf", "work", "loan"}
PAIRS = {")": "(", "]": "[", "}": "{"}


def clean_url(url):
    """Remove trailing punctuation and unmatched closing brackets from a URL."""
    while url:
        last = url[-1]
        if last in ".,;:!?":
            url = url[:-1]
        elif last in PAIRS and url.count(last) > url.count(PAIRS[last]):
            url = url[:-1]
        else:
            break
    return url


def extract_urls(text):
    if text is None:
        return []

    clean_urls = []
    for url in re.findall(URL_PATTERN, text):
        url = clean_url(url)
        clean_urls.append(url)
    return clean_urls

def extract_html_links(html):
    if html is None:
        return []

    soup = BeautifulSoup(html, "html.parser")
    links = []

    for a in soup.find_all("a", href=True):
        links.append({"href": a["href"], "text": a.get_text(strip=True)})

    return links    
    

def is_ip(host):
    """True if host is an IP address (IPv4 or IPv6)."""
    try:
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


def get_host(text):
    """Hostname if text looks like a URL, otherwise None. Removes a leading 'www.'."""
    if text is None:
        return None
    if text.startswith("www."):
        text = "http://" + text
    parsed = safe_urlparse(text)
    if parsed is None:
        return None
    host = parsed.hostname
    if host is None:
        return None
    if host.startswith("www."):
        host = host[4:]
    return host



def check_url(url):
    """Findings for a single URL."""
    findings = []
    parsed = safe_urlparse(url)
    if parsed is None:
        return findings
    host = parsed.hostname

    if host is None:          # broken URL like "http://", nothing to check
        return findings

    if is_ip(host):
        findings.append(finding("Link uses a raw IP address", 25, url))
    if parsed.scheme == "http":
        findings.append(finding("Link uses HTTP instead of HTTPS", 10, url))
    if host in SHORTENERS:
        findings.append(finding("Link uses a known URL shortener", 15, url))
    if any(host.endswith("." + tld) for tld in RISKY_TLDS):
        findings.append(finding("Link uses a risky TLD", 15, url))
    if "@" in parsed.netloc:
        findings.append(finding("Link hides its real destination after an @", 25, url))
    if "xn--" in host or not host.isascii():
        findings.append(finding("Link uses lookalike characters (punycode)", 20, url))

    return findings


def check_link_text(link):
    """Finding if the visible text shows one host but the link goes to another."""
    findings = []
    text_host = get_host(link["text"])
    href_host = get_host(link["href"])

    if text_host != href_host and text_host is not None and href_host is not None:
        evidence = f"text: {link['text']}, href: {link['href']}"
        findings.append(finding("Link text shows one host but the link goes to another", 30, evidence))
    return findings


def check_links(email):
    """All link findings for a parsed email."""
    findings = []

    urls = set(extract_urls(email["text_body"]))
    links = extract_html_links(email["html_body"])

    for link in links:
        urls.add(link["href"])
    for url in urls:
        findings.extend(check_url(url))
    for link in links:
        findings.extend(check_link_text(link))

    return findings


if __name__ == "__main__":
    email = parse_email("samples/phish_01.eml")
    results = check_links(email)
    for f in results:
        print(f["points"], f["indicator"], "|", f["evidence"])
    print("Total:", sum(f["points"] for f in results))
