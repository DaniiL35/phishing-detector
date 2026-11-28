from parser import parse_email


def test_no_reply_to_gives_none():
    email = parse_email("samples/no_reply_to.eml")
    assert email["reply_to_domain"] is None


def test_pasted_body_has_no_sender_but_has_text():
    email = parse_email("samples/pasted_body.txt")
    assert email["from_domain"] is None
    assert "Verify now" in email["text_body"]
