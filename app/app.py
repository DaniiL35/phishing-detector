import logging
import os
import time
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse

from detector import content_report, finish_report
from history import (
    DB_ERRORS,
    cache_report,
    cached_report,
    check_config,
    count_flagged,
    load_history,
    save_scan,
)
from parser import parse_email_bytes

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("phishing-detector")

MAX_BYTES = int(os.environ.get("MAX_UPLOAD_MB", "5")) * 1024 * 1024
PAGE = Path(__file__).parent / "static" / "index.html"


# set by the EC2 user data (instance id + AZ), shows which instance answered
SERVED_BY = os.environ.get("SERVED_BY", "local")

check_config()
app = FastAPI(title="Phishing Detector")


@app.middleware("http")
async def log_request(request: Request, call_next):
    """One line per request with its time, for the dashboard's per-endpoint table."""
    start = time.perf_counter()
    response = await call_next(request)
    ms = (time.perf_counter() - start) * 1000

    route = request.scope.get("route")
    path = route.path if route else "other"
    # the ALB checks /health several times a minute, that would drown the rest
    if path != "/health":
        log.info(
            "request method=%s path=%s status=%s ms=%.1f",
            request.method,
            path,
            response.status_code,
            ms,
        )
    return response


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
        source = file.filename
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

    # a repeated email is only checked once
    content = cached_report(data)
    cached = content is not None
    if not cached:
        content = content_report(parse_email_bytes(data))
        cache_report(data, content)
    # history is never cached; runs before save_scan so only earlier scans count
    report = finish_report(content, history=count_flagged)
    report["served_by"] = SERVED_BY
    report["cached"] = cached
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
