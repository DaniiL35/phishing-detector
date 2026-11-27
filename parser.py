from email import policy
from email.parser import BytesParser
from email.utils import parseaddr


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
    return address.domain


def get_return_path_domain(header):
    """Domain from the Return-Path header, or None if missing."""
    if header is None:
        return None
    address = parseaddr(header)[1]          # '<bounce@x.com>' -> 'bounce@x.com'
    if "@" not in address:
        return None
    return address.split("@")[1]            # 'bounce@x.com' -> 'x.com'


def get_body_text(msg, kind):
    """Body as a string, kind is 'plain' or 'html'. None if the email has no such part."""
    part = msg.get_body(preferencelist=(kind,))
    if part is None:
        return None
    return part.get_content()


def get_attachments(msg):
    """List of attachments, one small dict per file."""
    attachments = []
    for att in msg.iter_attachments():
        attachments.append({
            "filename": att.get_filename(),
            "content_type": att.get_content_type(),
            "size": len(att.get_content()),
        })
    return attachments


def parse_email_bytes(data):
    """Parse raw email bytes (from a file or a web upload) into a dict."""
    msg = BytesParser(policy=policy.default).parsebytes(data)

    sender = get_address(msg["From"])
    auth = msg["Authentication-Results"]

    return {
        "from_name": sender.display_name if sender is not None else None,
        "from_domain": sender.domain if sender is not None else None,
        "reply_to_domain": get_domain(msg["Reply-To"]),
        "return_path_domain": get_return_path_domain(msg["Return-Path"]),
        "subject": msg["Subject"],
        "auth_results": " ".join(auth.split()) if auth else None,
        "text_body": get_body_text(msg, "plain"),
        "html_body": get_body_text(msg, "html"),
        "attachments": get_attachments(msg),
    }


def parse_email(path):
    """Parse an email file from disk into a dict."""
    with open(path, "rb") as f:
        return parse_email_bytes(f.read())


if __name__ == "__main__":
    import sys
    from pprint import pprint

    path = sys.argv[1] if len(sys.argv) > 1 else "samples/phish_01.eml"
    pprint(parse_email(path))