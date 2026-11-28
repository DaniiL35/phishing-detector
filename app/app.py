import logging
import os
import urllib.request
from pathlib import Path
from typing import Annotated

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import FastAPI, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.exc import SQLAlchemyError

from detector import analyze
from history import check_config, load_history, save_scan
from parser import parse_email_bytes

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("phishing-detector")

MAX_BYTES = int(os.environ.get("MAX_UPLOAD_MB", "5")) * 1024 * 1024
DB_ERRORS = (SQLAlchemyError, BotoCoreError, ClientError)
PAGE = Path(__file__).parent / "static" / "index.html"


def instance_info():
    """'i-0abc... (eu-north-1a)' on EC2, 'local' anywhere else. Uses IMDSv2."""
    base = "http://169.254.169.254/latest"
    try:
        req = urllib.request.Request(
            f"{base}/api/token",
            method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
        )
        token = urllib.request.urlopen(req, timeout=1).read().decode()

        def get(path):
            req = urllib.request.Request(
                f"{base}/meta-data/{path}", headers={"X-aws-ec2-metadata-token": token}
            )
            return urllib.request.urlopen(req, timeout=1).read().decode()

        return f"{get('instance-id')} ({get('placement/availability-zone')})"
    except OSError:
        return "local"


# tests set SERVED_BY so there's no metadata call
SERVED_BY = os.environ.get("SERVED_BY") or instance_info()

check_config()
app = FastAPI(title="Phishing Detector")


@app.get("/")
def index():
    return FileResponse(PAGE)


@app.get("/health")
def health():
    # no database call: an RDS problem shouldn't fail the ALB health check
    return {"status": "ok"}


@app.post("/api/scan")
def scan(file: UploadFile | None = None, text: Annotated[str | None, Form()] = None):
    if file is not None:
        data = file.file.read(MAX_BYTES + 1)
        source = file.filename or "upload"
    elif text is not None:
        data = text.encode("utf-8")
        source = "pasted"
    else:
        raise HTTPException(400, "Upload a file or paste the email text")

    if len(data) > MAX_BYTES:
        raise HTTPException(
            413, f"The email is bigger than {MAX_BYTES // (1024 * 1024)} MB"
        )
    if not data.strip():
        raise HTTPException(400, "The email is empty")

    report = analyze(parse_email_bytes(data))
    report["served_by"] = SERVED_BY
    try:
        save_scan(report, source, SERVED_BY)
        report["history_saved"] = True
    except DB_ERRORS:
        log.exception("could not save the scan")
        report["history_saved"] = False

    # never log the email itself
    log.info(
        "scan verdict=%s score=%s served_by=%s",
        report["verdict"],
        report["score"],
        SERVED_BY,
    )
    return report


@app.get("/api/history")
def history(limit: int = 20):
    return load_history(min(limit, 100))
