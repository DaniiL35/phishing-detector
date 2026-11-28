from detector import (
    CATEGORIES,
    analyze,
    check_attachments,
    check_auth,
    check_brand_name,
    check_link_text,
    check_links,
    check_lookalike,
    check_sender,
    check_wording,
)
from parser import parse_email, parse_email_bytes


def total(findings):
    return sum(f["points"] for f in findings)


def link_flagged(text, href):
    return check_link_text({"text": text, "href": href}) != []


def email_with_auth(header):
    return parse_email_bytes(
        b"From: a@meridianbank.com\nAuthentication-Results: " + header + b"\n\nhi\n"
    )


def evidence(findings):
    return sorted(e for f in findings for e in f["evidence"])


# --- Link text vs href ---


def test_link_text_vs_href():
    # (visible text, href, flagged)
    cases = [
        # bank url in the text, an ip in the href
        (
            "https://www.meridianbank.com/secure",
            "http://203.0.113.45/meridian/login",
            True,
        ),
        ("www.meridianbank.com", "http://203.0.113.45/login", True),
        # no www is still a domain
        ("meridianbank.com/login", "https://login-check.net/x", True),
        ("click here", "https://bit.ly/3xYzAbc", False),
        # a sentence ending in a dot isn't a domain
        ("View your statement.", "https://login-check.net/x", False),
        ("www.meridianbank.com", "https://meridianbank.com/login", False),
        ("meridianbank.com", "https://www.meridianbank.com/login", False),
        ("https://www.meridianbank.com/a", "https://www.meridianbank.com/a", False),
        # other subdomain, same company
        ("www.meridianbank.com", "https://secure.meridianbank.com/login", False),
    ]
    for text, href, flagged in cases:
        assert link_flagged(text, href) == flagged, (text, href)


# --- Full sample emails ---


def test_samples():
    email = parse_email("samples/phish_01.eml")
    # (check, findings, points)
    cases = [
        (check_links, 4, 80),
        (check_sender, 2, 30),  # reply-to 20 + return-path 10
        (check_brand_name, 1, 25),
        (check_lookalike, 1, 30),
        (check_wording, 4, 60),  # urgency, threat, password, "dear customer"
        (check_attachments, 3, 65),  # .exe, .pdf.exe, sent as application/pdf
    ]
    for check, count, points in cases:
        found = check(email)
        assert (len(found), total(found)) == (count, points), check.__name__
    assert evidence(check_auth(email)) == ["dkim=none", "dmarc=fail", "spf=fail"]

    # the full report, with 2 more http links in the body
    email["text_body"] += "\nhttp://b.example.org http://a.example.org\n"
    findings = analyze(email)["findings"]
    assert total(findings) == 330
    for f in findings:
        assert f["category"] in CATEGORIES
        assert isinstance(f["evidence"], list)
    # 3 http links are one finding, the points count once
    http = [f for f in findings if f["indicator"] == "Link uses HTTP instead of HTTPS"]
    assert len(http) == 1
    assert http[0]["points"] == 10
    assert http[0]["evidence"] == sorted(http[0]["evidence"])
    assert len(http[0]["evidence"]) == 3

    # the other two samples, end to end
    # borderline: reply-to on zendesk 20 + bit.ly 15 = 35, history adds 20
    # legit stays 0 even if flagged before, history only adds to other signs
    cases = [
        ("samples/legit_01.eml", 0, "Low risk", 0),
        ("samples/borderline_01.eml", 35, "Suspicious", 55),
    ]
    for path, score, verdict, with_history in cases:
        report = analyze(parse_email(path))
        assert (report["score"], report["verdict"]) == (score, verdict), path
        report = analyze(parse_email(path), history=lambda domain: 5)
        assert report["score"] == with_history, path


# --- Sender ---


def test_sender():
    # no Reply-To: only the Return-Path is flagged
    email = parse_email("samples/no_reply_to.eml")
    assert email["reply_to_domain"] is None
    findings = check_sender(email)
    assert len(findings) == 1
    assert "Return-Path" in findings[0]["indicator"]
    assert findings[0]["points"] == 10

    # pasted text has no sender, all of it is the body
    email = parse_email("samples/pasted_body.txt")
    assert email["from_domain"] is None
    assert "Verify now" in email["text_body"]
    assert check_sender(email) == []

    # a bounce subdomain is the same company
    assert check_sender(parse_email("samples/legit_01.eml")) == []


# --- Auth (SPF / DKIM / DMARC) ---


def test_auth_results():
    # (Authentication-Results header, what gets flagged)
    cases = [
        (b"mx.example.org; spf=pass; dkim=pass; dmarc=pass", []),
        # softfail isn't fail
        (
            b"mx.example.org; spf=softfail smtp.mailfrom=x.com; dkim=pass; dmarc=pass",
            ["spf=softfail"],
        ),
        (b"mx.example.org; SPF=FAIL; dkim=pass", ["spf=fail"]),
    ]
    for header, expected in cases:
        assert evidence(check_auth(email_with_auth(header))) == expected, header
    # no header at all
    assert check_auth(parse_email_bytes(b"From: a@meridianbank.com\n\nhi\n")) == []
