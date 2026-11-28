from pathlib import Path

import pytest

import detector
from detector import check_links, check_sender, check_url
from parser import parse_email_bytes

# skipped tests turn on once that check exists

needs_brands = pytest.mark.skipif(
    not hasattr(detector, "KNOWN_BRANDS"), reason="brand check not added yet"
)
needs_wording = pytest.mark.skipif(
    not hasattr(detector, "check_wording"), reason="wording check not added yet"
)
needs_attachments = pytest.mark.skipif(
    not hasattr(detector, "check_attachments"), reason="attachment check not added yet"
)


def total(findings):
    return sum(f["points"] for f in findings)


def indicators(findings):
    return [f["indicator"] for f in findings]


def email_from(sender):
    return parse_email_bytes(b"From: " + sender.encode() + b"\n\nhi\n")


def email_with_text(text):
    return parse_email_bytes(b"From: a@example.org\n\n" + text.encode() + b"\n")


def utf8_email(body):
    return parse_email_bytes(
        b"From: a@example.org\n"
        b"MIME-Version: 1.0\n"
        b'Content-Type: text/plain; charset="utf-8"\n'
        b"\n" + body.encode("utf-8") + b"\n"
    )


def email_with_attachment(disposition, content_type=b"application/octet-stream"):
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


@needs_brands
def test_sender_brands():
    # (sender, points)
    cases = [
        # brand with an extra word
        ('"Support" <help@meridianbank-security.com>', 30),
        ('"Support" <help@paypal-verify.com>', 30),
        # an address in the display name
        ('"billing@acme-corp.com" <alerts@evil-mail.com>', 25),
        # brand without a space or with a dash
        ('"MeridianBank" <alerts@evil-mail.com>', 25),
        ('"Meridian-Bank Support" <alerts@evil-mail.com>', 25),
    ]
    for sender, points in cases:
        assert total(check_sender(email_from(sender))) == points, sender
    # the brand's real domain is ok
    email = email_from('"alerts@meridianbank.com" <alerts@meridianbank.com>')
    assert check_sender(email) == []
    email = email_from('"MeridianBank" <alerts@meridianbank.com>')
    assert check_sender(email) == []


@needs_brands
def test_links_brands():
    # brand on someone else's domain, and a lookalike (rn instead of m)
    assert check_url("https://meridianbank.com.secure-check.com/login") != []
    assert check_url("https://rneridianbank.com/login") != []
    # the real ones
    assert check_url("https://www.meridianbank.com/login") == []
    assert check_url("https://secure.meridianbank.co.il/") == []


# --- Wording ---


@needs_wording
def test_wording_zero_width_space_does_not_hide_password():
    assert total(detector.check_wording(utf8_email("Enter your pass​word here"))) == 25


# --- Attachments ---


@needs_attachments
def test_attachments():
    # no filename, and a jpg declared as image/jpg, are ok
    assert detector.check_attachments(email_with_attachment(b"attachment")) == []
    email = email_with_attachment(b'attachment; filename="photo.jpg"', b"image/jpg")
    assert detector.check_attachments(email) == []

    # mimetypes guesses octet-stream for .exe, that's not a real mismatch,
    # so only the dangerous extension
    email = email_with_attachment(
        b'attachment; filename="setup.exe"', b"application/x-msdownload"
    )
    assert total(detector.check_attachments(email)) == 30
    # windows drops the trailing dot and runs it anyway: dangerous + double extension
    email = email_with_attachment(b'attachment; filename="invoice.pdf.exe."')
    assert total(detector.check_attachments(email)) == 50
    # shows up as "invoiceexe.pdf" in the mail client: dangerous extension + the trick
    email = email_with_attachment(
        b"attachment; filename*=utf-8''invoice%E2%80%AEfdp.exe"
    )
    assert len(detector.check_attachments(email)) == 2


# --- Web page ---


def test_page_does_not_use_innerhtml():
    # stored xss: the page must use textContent
    assert "innerHTML" not in Path("static/index.html").read_text()


# TODO history check:
# - count_flagged(None) should be 0, or every pasted email "matches" every other pasted email
# - A.EVIL.XYZ and b.evil.xyz should count as the same sender
