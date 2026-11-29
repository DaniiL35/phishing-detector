from pathlib import Path

import history
from detector import (
    check_attachments,
    check_brand_name,
    check_links,
    check_lookalike,
    check_url,
    registered_domain,
)
from parser import parse_email_bytes


def total(findings):
    return sum(f["points"] for f in findings)


def indicators(findings):
    return [f["indicator"] for f in findings]


def email_from(sender):
    return parse_email_bytes(b"From: " + sender.encode() + b"\n\nhi\n")


def email_with_text(text):
    return parse_email_bytes(b"From: a@example.org\n\n" + text.encode() + b"\n")


def email_with_attachment(disposition, content_type):
    return parse_email_bytes(
        b"From: a@meridianbank.com\n"
        b"MIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="B"\n'
        b"\n"
        b"--B\n"
        b"Content-Type: text/plain\n"
        b"\n"
        b"see attached\n"
        b"--B\n"
        b"Content-Type: " + content_type + b"\n"
        b"Content-Disposition: " + disposition + b"\n"
        b"\n"
        b"AAAA\n"
        b"--B--\n"
    )


# --- Parser ---


def test_parser_edge_cases():
    # x-foo doesn't exist, idna can't skip bad bytes, \xff isn't valid utf-8
    for charset in [b"x-foo", b"idna", b"utf-8"]:
        email = parse_email_bytes(
            b"From: a@example.org\n"
            b'Content-Type: text/plain; charset="' + charset + b'"\n'
            b"\n"
            b"hello \xff http://203.0.113.45/\n"
        )
        assert "203.0.113.45" in email["text_body"], charset

    # an attachment that is multipart itself has no bytes to decode
    email = parse_email_bytes(
        b"From: a@example.org\n"
        b"MIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="B"\n'
        b"\n"
        b"--B\n"
        b"Content-Type: text/plain\n"
        b"\n"
        b"body\n"
        b"--B\n"
        b'Content-Type: multipart/mixed; boundary="C"\n'
        b"Content-Disposition: attachment\n"
        b"\n"
        b"--C\n"
        b"Content-Type: text/plain\n"
        b"\n"
        b"inner\n"
        b"--C--\n"
        b"--B--\n"
    )
    assert "body" in email["text_body"]

    # "security@" has no domain
    assert email_from('"PayPal" <security@>')["from_domain"] is None

    # pasted text whose first line looks like a header keeps that line
    email = parse_email_bytes(
        b"Note: your account is locked.\n"
        b"Verify now: http://203.0.113.45/login\n"
        b"\n"
        b"Thanks\n"
    )
    assert "your account is locked" in email["text_body"]


# --- Links ---


def test_links_edge_cases():
    # upper case HTTP and www without a scheme are still found
    findings = check_links(email_with_text("Go here: HTTP://203.0.113.45/login"))
    assert total(findings) == 35  # raw ip + http
    findings = check_links(email_with_text("Go to www.evil-login.top/verify now"))
    assert "Link uses a risky TLD" in indicators(findings)

    # (url, indicator, flagged)
    cases = [
        # 3405803821 = 203.0.113.45, browsers still open it
        ("http://3405803821/login", "Link uses a raw IP address", True),
        ("https://1password.com/", "Link uses a raw IP address", False),
        ("https://www.bit.ly/3xYzAbc", "Link uses a known URL shortener", True),
        ("https://notbit.ly/abc", "Link uses a known URL shortener", False),
    ]
    for url, indicator, flagged in cases:
        assert (indicator in indicators(check_url(url))) == flagged, url
    # a broken link is reported, not a crash
    assert total(check_url("http://[203.0.113.45/login")) == 10


# --- Brands ---


def test_sender_brands():
    # (sender, points)
    cases = [
        # brand with an extra word, or with lookalike letters
        ('"Support" <help@meridianbank-security.com>', 30),
        ('"Support" <help@paypal-verify.com>', 30),
        ('"Support" <help@paypa1.com>', 30),
        ('"Support" <help@rnicrosoft.com>', 30),
        # brand without a space or with a dash
        ('"MeridianBank" <alerts@evil-mail.com>', 25),
        ('"Meridian-Bank Support" <alerts@evil-mail.com>', 25),
        # the brand's real domain is ok
        ('"MeridianBank" <alerts@meridianbank.com>', 0),
    ]
    for sender, points in cases:
        email = email_from(sender)
        assert total(check_brand_name(email) + check_lookalike(email)) == points, sender

    # a brand name with no domain says "unknown", not "None"
    evidence = check_brand_name(email_from("PayPal <security>"))[0]["evidence"]
    assert evidence == ["PayPal <unknown>"]


# --- Attachments ---


def test_attachments():
    # (content disposition, declared type, points)
    cases = [
        (b"attachment", b"application/octet-stream", 0),  # no filename
        (b'attachment; filename="photo.jpg"', b"image/jpg", 0),
        # python doesn't know x-msdownload: only the dangerous extension
        (b'attachment; filename="setup.exe"', b"application/x-msdownload", 30),
        (b'attachment; filename="report.docm"', b"application/octet-stream", 20),
        # windows drops the trailing dot, so this is still a .pdf.exe
        (b'attachment; filename="invoice.pdf.exe."', b"application/octet-stream", 50),
    ]
    for disposition, content_type, points in cases:
        email = email_with_attachment(disposition, content_type)
        assert total(check_attachments(email)) == points, disposition


# --- Web page ---


def test_page_does_not_use_innerhtml():
    # stored xss: the page must use textContent
    assert "innerHTML" not in Path("static/index.html").read_text()


# --- History ---


def test_history_matches_senders(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/test.db")
    monkeypatch.setattr(history, "_engine", None)
    phishing = {
        "subject": None,
        "score": 100,
        "verdict": "Likely phishing",
        "findings": [],
    }

    # pasted emails have no sender, so they never match each other
    history.save_scan({**phishing, "from_domain": None}, "pasted", "test")
    assert history.count_flagged(None) == 0

    # upper case and another subdomain are the same sender
    history.save_scan({**phishing, "from_domain": "A.EVIL.XYZ"}, "a.eml", "test")
    assert history.count_flagged(registered_domain("b.evil.xyz")) == 1
