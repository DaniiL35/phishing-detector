import logging
import os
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


# set by the EC2 user data (instance id + AZ), shows which instance answered
SERVED_BY = os.environ.get("SERVED_BY", "local")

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
    # an empty file field has no filename, then use the pasted text
    if file is not None and file.filename:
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
    # a negative LIMIT is an error in postgres
    return load_history(max(1, min(limit, 100)))
