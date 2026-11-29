from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

from bs4 import BeautifulSoup

REAL_HEADERS = ["From", "To", "Subject", "Date", "Received", "Message-ID"]


def get_address(header):
    """First address in an address header (an Address object), or None if missing or empty."""
    if header is None or not header.addresses:
        return None
    return header.addresses[0]


def get_domain(header):
    """Domain of the first address in an address header, or None if missing."""
    address = get_address(header)
    if address is None:
        return None
    return address.domain or None  # "security@" gives ''


def get_return_path_domain(header):
    """Domain from the Return-Path header, or None if missing."""
    if header is None:
        return None
    address = parseaddr(header)[1]  # '<bounce@x.com>' -> 'bounce@x.com'
    if "@" not in address:
        return None
    return address.split("@")[1] or None  # 'bounce@x.com' -> 'x.com'


def get_body_text(msg, kind):
    """Body as a string, kind is 'plain' or 'html'. None if the email has no such part."""
    part = msg.get_body(preferencelist=(kind,))
    if part is None:
        return None
    try:
        return part.get_content()
    except (LookupError, UnicodeError):
        # unknown charset like "x-foo", or one that can't skip bad bytes like "idna"
        raw = part.get_payload(decode=True) or b""
        return raw.decode("utf-8", errors="replace")


def get_html(msg):
    """<a> links (href and text) and visible text of the html body, or ([], None)."""
    html = get_body_text(msg, "html")
    if html is None:
        return [], None
    # parsed once here, the links and the wording checks both need it
    soup = BeautifulSoup(html, "html.parser")
    links = [
        {"href": a["href"], "text": a.get_text(strip=True)}
        for a in soup.find_all("a", href=True)
    ]
    return links, soup.get_text(" ")


def get_attachments(msg):
    """List of attachments, one small dict per file."""
    return [
        {"filename": att.get_filename(), "content_type": att.get_content_type()}
        for att in msg.iter_attachments()
    ]


def looks_like_email(msg):
    """False for pasted text, where the parser may have read the first line as a header."""
    return any(msg[h] is not None for h in REAL_HEADERS)


def pasted_text(data):
    """Result for text with no email headers: all of it is the body."""
    return {
        "from_name": None,
        "from_domain": None,
        "reply_to_domain": None,
        "return_path_domain": None,
        "subject": None,
        "auth_results": None,
        "text_body": data.decode("utf-8", errors="replace"),
        "html_links": [],
        "html_text": None,
        "attachments": [],
    }


def parse_email_bytes(data):
    """Parse raw email bytes (from a file or a web upload) into a dict."""
    msg = BytesParser(policy=policy.default).parsebytes(data)

    if not looks_like_email(msg):
        return pasted_text(data)

    sender = get_address(msg["From"])
    subject = msg["Subject"]
    auth = msg["Authentication-Results"]
    html_links, html_text = get_html(msg)

    return {
        "from_name": sender.display_name if sender is not None else None,
        "from_domain": get_domain(msg["From"]),
        "reply_to_domain": get_domain(msg["Reply-To"]),
        "return_path_domain": get_return_path_domain(msg["Return-Path"]),
        # str() so it's a plain string and not a header object
        "subject": str(subject) if subject is not None else None,
        "auth_results": " ".join(auth.split()) if auth else None,
        "text_body": get_body_text(msg, "plain"),
        "html_links": html_links,
        "html_text": html_text,
        "attachments": get_attachments(msg),
    }


def parse_email(path):
    """Parse an email file from disk into a dict."""
    with open(path, "rb") as f:
        return parse_email_bytes(f.read())
