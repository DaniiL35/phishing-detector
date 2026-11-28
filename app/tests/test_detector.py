from detector import CATEGORIES, check_auth, check_link_text, check_links, check_sender
from parser import parse_email, parse_email_bytes


def total(findings):
    return sum(f["points"] for f in findings)


def link_flagged(text, href):
    return check_link_text({"text": text, "href": href}) != []


def email_with_auth(header):
    return parse_email_bytes(
        b"From: a@meridianbank.com\n"
        + b"Authentication-Results: "
        + header
        + b"\n"
        + b"\n"
        + b"hi\n"
    )


def evidence(findings):
    return sorted(e for f in findings for e in f["evidence"])


# --- Link text vs href ---


def test_link_text_bank_url_hiding_ip_is_flagged():
    assert link_flagged(
        "https://www.meridianbank.com/secure", "http://203.0.113.45/meridian/login"
    )


def test_link_text_click_here_is_not_flagged():
    assert not link_flagged("click here", "https://bit.ly/3xYzAbc")


def test_link_text_www_vs_bare_domain_is_not_flagged():
    assert not link_flagged("www.meridianbank.com", "https://meridianbank.com/login")


def test_link_text_same_url_is_not_flagged():
    assert not link_flagged(
        "https://www.meridianbank.com/a", "https://www.meridianbank.com/a"
    )


def test_link_text_www_text_with_ip_href_is_flagged():
    assert link_flagged("www.meridianbank.com", "http://203.0.113.45/login")


def test_link_text_other_subdomain_same_company_is_not_flagged():
    assert not link_flagged(
        "www.meridianbank.com", "https://secure.meridianbank.com/login"
    )


# --- Links on a full email ---


def test_links_phish_01():
    findings = check_links(parse_email("samples/phish_01.eml"))
    assert len(findings) == 4
    assert total(findings) == 80


# --- Sender ---


def test_sender_phish_01():
    findings = check_sender(parse_email("samples/phish_01.eml"))
    assert len(findings) == 2
    assert total(findings) == 30


def test_sender_no_reply_to_only_flags_return_path():
    findings = check_sender(parse_email("samples/no_reply_to.eml"))
    assert len(findings) == 1
    assert "Return-Path" in findings[0]["indicator"]
    assert findings[0]["points"] == 10


def test_sender_pasted_body_has_no_findings():
    assert check_sender(parse_email("samples/pasted_body.txt")) == []


def test_sender_legit_same_company():
    email = parse_email_bytes(
        b"From: Meridian Bank <notifications@meridianbank.com>\n"
        b"Return-Path: <bounce@bounce.meridianbank.com>\n"
        b"\n"
        b"Your statement is ready.\n"
    )
    assert check_sender(email) == []


# --- Auth (SPF / DKIM / DMARC) ---


def test_auth_phish_01():
    findings = check_auth(parse_email("samples/phish_01.eml"))
    assert evidence(findings) == ["dkim=none", "dmarc=fail", "spf=fail"]


def test_auth_all_pass():
    email = email_with_auth(b"mx.example.org; spf=pass; dkim=pass; dmarc=pass")
    assert check_auth(email) == []


def test_auth_softfail_is_not_fail():
    email = email_with_auth(
        b"mx.example.org; spf=softfail smtp.mailfrom=x.com; dkim=pass; dmarc=pass"
    )
    assert evidence(check_auth(email)) == ["spf=softfail"]


def test_auth_uppercase():
    email = email_with_auth(b"mx.example.org; SPF=FAIL; dkim=pass")
    assert evidence(check_auth(email)) == ["spf=fail"]


def test_auth_no_header():
    email = parse_email_bytes(b"From: a@meridianbank.com\n\nhi\n")
    assert check_auth(email) == []


# --- Findings shape ---


def test_findings_have_known_category_and_list_evidence():
    # a typo like "sender" would make a 6th group on the page
    email = parse_email("samples/phish_01.eml")
    findings = check_links(email) + check_sender(email) + check_auth(email)
    assert findings != []
    for f in findings:
        assert f["category"] in CATEGORIES
        assert isinstance(f["evidence"], list)
