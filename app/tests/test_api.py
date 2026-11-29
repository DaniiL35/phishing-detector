import os

import pytest
from fastapi.testclient import TestClient

# app reads these when it's imported
os.environ["SERVED_BY"] = "test"
os.environ["DATABASE_URL"] = "sqlite://"

import app as app_module  # noqa: E402
import history  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/test.db")
    monkeypatch.setattr(history, "_engine", None)
    return TestClient(app_module.app)


def scan_phish_01(client):
    with open("samples/phish_01.eml", "rb") as f:
        return client.post("/api/scan", files={"file": ("phish_01.eml", f)})


def test_scan_is_saved_and_shows_in_history(client):
    res = scan_phish_01(client)
    assert res.json()["verdict"] == "Likely phishing"
    assert res.json()["history_saved"] is True
    assert client.get("/api/history").json()[0]["sender_domain"] == "rneridianbank.com"
    # limit is clamped to 1..100 (a negative LIMIT is an error in postgres)
    assert len(client.get("/api/history?limit=0").json()) == 1

    # first scan: nothing in history yet. second scan: the sender was flagged once
    assert "History" not in [f["category"] for f in res.json()["findings"]]
    again = scan_phish_01(client).json()
    found = [f["evidence"] for f in again["findings"] if f["category"] == "History"]
    assert found == [["rneridianbank.com: flagged in 1 earlier scan(s)"]]


def test_requests_are_logged_with_their_time_except_health(client, caplog):
    caplog.set_level("INFO", logger="phishing-detector")
    scan_phish_01(client)
    client.get("/health")
    # a newline in the URL can't fake a log line like "could not save the scan"
    client.get("/x%0Acould not save the scan")
    lines = [
        r.getMessage() for r in caplog.records if r.getMessage().startswith("request ")
    ]
    assert len(lines) == 2
    assert lines[0].startswith("request method=POST path=/api/scan status=200 ms=")
    assert lines[1].startswith("request method=GET path=other status=404 ms=")


def test_scan_empty_is_400_and_too_big_is_413(client, monkeypatch):
    assert client.post("/api/scan", data={"text": "   "}).status_code == 400
    monkeypatch.setattr(app_module, "MAX_BYTES", 10)
    res = client.post("/api/scan", files={"file": ("big.eml", b"x" * 11)})
    assert res.status_code == 413


def test_scan_still_works_when_db_is_down(client, monkeypatch):
    # nothing listens on port 1
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:y@127.0.0.1:1/none")
    monkeypatch.setattr(history, "_engine", None)
    res = scan_phish_01(client)
    assert res.status_code == 200
    assert res.json()["history_saved"] is False


def test_missing_database_config_is_an_error(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("DB_SECRET_ARN", raising=False)
    with pytest.raises(RuntimeError):
        history.check_config()
    # on AWS terraform passes the region, the app doesn't guess it
    monkeypatch.setenv("DB_SECRET_ARN", "arn:aws:secretsmanager:eu-north-1:1:secret:x")
    monkeypatch.setenv("DB_HOST", "db.example.com")
    monkeypatch.setenv("DB_NAME", "phishing")
    monkeypatch.delenv("AWS_REGION", raising=False)
    with pytest.raises(RuntimeError, match="AWS_REGION"):
        history.check_config()
