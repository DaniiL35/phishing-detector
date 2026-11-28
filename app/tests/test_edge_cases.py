from pathlib import Path

import pytest

import detector
from detector import check_link_text, check_links, check_sender, check_url
from parser import parse_email_bytes

# edge cases we found that the code doesn't handle yet.
# some of these fail on purpose until I fix them, the rest are skipped
# until that lesson is written.

needs_brands = pytest.mark.skipif(
    not hasattr(detector, "KNOWN_BRANDS"), reason="lesson 3 brands not done yet"
)
needs_wording = pytest.mark.skipif(
    not hasattr(detector, "check_wording"), reason="lesson 4 not done yet"
)
needs_attachments = pytest.mark.skipif(
    not hasattr(detector, "check_attachments"), reason="lesson 5 not done yet"
)


def total(findings):
    return sum(f["points"] for f in findings)


def indicators(findings):
    return [f["indicator"] for f in findings]


def link_flagged(text, href):
    return check_link_text({"text": text, "href": href}) != []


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


def test_parser_unknown_charset_does_not_crash():
    email = parse_email_bytes(
        b"From: a@example.org\n"
        b'Content-Type: text/plain; charset="x-foo"\n'
        b"\n"
        b"hello http://203.0.113.45/\n"
    )
    assert "203.0.113.45" in email["text_body"]


def test_parser_multipart_attachment_does_not_crash():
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


def test_parser_from_without_domain_gives_none():
    # was '' instead of None, so the "is None" checks missed it
    assert email_from('"PayPal" <security@>')["from_domain"] is None


def test_parser_pasted_text_with_colon_keeps_first_line():
    # "Note:" looks like a header so the parser was eating this line
    email = parse_email_bytes(
        b"Note: your account is locked.\n"
        b"Verify now: http://203.0.113.45/login\n"
        b"\n"
        b"Thanks\n"
    )
    assert "your account is locked" in email["text_body"]


# --- Links ---


def test_links_uppercase_http_is_found():
    findings = check_links(email_with_text("Go here: HTTP://203.0.113.45/login"))
    assert total(findings) == 35  # raw ip + http


def test_links_www_without_scheme_is_found():
    findings = check_links(email_with_text("Go to www.evil-login.top/verify now"))
    assert "Link uses a risky TLD" in indicators(findings)


def test_links_decimal_ip_is_flagged():
    # 3405803821 = 203.0.113.45, browsers still open it
    assert "Link uses a raw IP address" in indicators(
        check_url("http://3405803821/login")
    )


def test_links_domain_starting_with_number_is_not_ip():
    assert "Link uses a raw IP address" not in indicators(
        check_url("https://1password.com/")
    )


def test_links_shortener_with_www_is_flagged():
    assert "Link uses a known URL shortener" in indicators(
        check_url("https://www.bit.ly/3xYzAbc")
    )


def test_links_domain_ending_in_shortener_name_is_not_flagged():
    assert "Link uses a known URL shortener" not in indicators(
        check_url("https://notbit.ly/abc")
    )


def test_links_broken_link_is_reported():
    # a link that breaks urlparse is suspicious by itself (10 points)
    assert total(check_url("http://[203.0.113.45/login")) == 10


def test_link_text_without_www_is_flagged():
    assert link_flagged("meridianbank.com/login", "https://login-check.net/x")


def test_link_text_normal_sentence_is_not_flagged():
    assert not link_flagged("View your statement.", "https://login-check.net/x")


def test_link_text_bare_domain_same_company_is_not_flagged():
    assert not link_flagged("meridianbank.com", "https://www.meridianbank.com/login")


# --- Sender (brands) ---


@needs_brands
def test_sender_brand_with_extra_word_is_lookalike():
    assert (
        total(check_sender(email_from('"Support" <help@meridianbank-security.com>')))
        == 30
    )


@needs_brands
def test_sender_paypal_with_extra_word_is_lookalike():
    assert total(check_sender(email_from('"Support" <help@paypal-verify.com>'))) == 30


@needs_brands
def test_sender_address_in_display_name_is_flagged():
    # the name shows a real looking address but the mail comes from somewhere else
    assert (
        total(
            check_sender(email_from('"billing@acme-corp.com" <alerts@evil-mail.com>'))
        )
        == 25
    )


@needs_brands
def test_sender_address_in_display_name_same_domain_is_ok():
    assert (
        check_sender(email_from('"alerts@meridianbank.com" <alerts@meridianbank.com>'))
        == []
    )


@needs_brands
def test_sender_brand_without_space_is_flagged():
    assert (
        total(check_sender(email_from('"MeridianBank" <alerts@evil-mail.com>'))) == 25
    )


@needs_brands
def test_sender_brand_with_dash_is_flagged():
    assert (
        total(
            check_sender(email_from('"Meridian-Bank Support" <alerts@evil-mail.com>'))
        )
        == 25
    )


@needs_brands
def test_sender_brand_without_space_real_domain_is_ok():
    assert check_sender(email_from('"MeridianBank" <alerts@meridianbank.com>')) == []


@needs_brands
def test_links_brand_on_someone_elses_domain_is_flagged():
    assert check_url("https://meridianbank.com.secure-check.com/login") != []


@needs_brands
def test_links_lookalike_domain_is_flagged():
    assert check_url("https://rneridianbank.com/login") != []


@needs_brands
def test_links_real_brand_domains_are_ok():
    assert check_url("https://www.meridianbank.com/login") == []
    assert check_url("https://secure.meridianbank.co.il/") == []


# --- Wording ---


@needs_wording
def test_wording_zero_width_space_does_not_hide_password():
    assert total(detector.check_wording(utf8_email("Enter your pass​word here"))) == 25


@needs_wording
def test_wording_soft_hyphen_does_not_hide_password():
    assert total(detector.check_wording(utf8_email("Enter your pass­word here"))) == 25


# --- Attachments ---


@needs_attachments
def test_attachments_no_filename_does_not_crash():
    assert detector.check_attachments(email_with_attachment(b"attachment")) == []


@needs_attachments
def test_attachments_exe_with_its_real_type_is_not_a_mismatch():
    # mimetypes guesses octet-stream for .exe, that's not a real mismatch
    email = email_with_attachment(
        b'attachment; filename="setup.exe"', b"application/x-msdownload"
    )
    assert (
        total(detector.check_attachments(email)) == 30
    )  # only the dangerous extension


@needs_attachments
def test_attachments_jpg_declared_as_image_jpg_is_ok():
    email = email_with_attachment(b'attachment; filename="photo.jpg"', b"image/jpg")
    assert detector.check_attachments(email) == []


@needs_attachments
def test_attachments_right_to_left_trick():
    # shows up as "invoiceexe.pdf" in the mail client
    email = email_with_attachment(
        b"attachment; filename*=utf-8''invoice%E2%80%AEfdp.exe"
    )
    assert (
        len(detector.check_attachments(email)) == 2
    )  # dangerous extension + the trick


@needs_attachments
def test_attachments_trailing_dot_still_exe():
    # windows drops the trailing dot and runs it anyway
    email = email_with_attachment(b'attachment; filename="invoice.pdf.exe."')
    assert (
        total(detector.check_attachments(email)) == 50
    )  # dangerous + double extension


@needs_attachments
def test_attachments_trailing_dot_and_space_still_exe():
    email = email_with_attachment(b'attachment; filename="invoice.pdf.exe. ."')
    assert total(detector.check_attachments(email)) == 50


# --- Web page ---


@pytest.mark.skipif(
    not Path("static/index.html").exists(), reason="page not written yet"
)
def test_page_does_not_use_innerhtml():
    # subject, filenames etc come from the attacker and get saved in the db,
    # so innerHTML would be stored xss. use textContent
    assert "innerHTML" not in Path("static/index.html").read_text()


# TODO history (lesson 7), add once save_scan() exists:
# - count_flagged(None) should be 0, or every pasted email "matches" every other pasted email
# - save the sender as lowercase registered domain so A.EVIL.XYZ and b.evil.xyz count together
