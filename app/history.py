import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import boto3
import redis
import sqlalchemy as sa
from botocore.exceptions import BotoCoreError, ClientError
from redis.backoff import NoBackoff
from redis.retry import Retry
from sqlalchemy.exc import IntegrityError, ProgrammingError, SQLAlchemyError

from detector import registered_domain

# database or Secrets Manager can't be reached
DB_ERRORS = (SQLAlchemyError, BotoCoreError, ClientError)
log = logging.getLogger("phishing-detector")

# in the cache key, so changed rules never serve old reports
RULES = hashlib.sha256(
    b"".join(
        (Path(__file__).parent / name).read_bytes()
        for name in ("detector.py", "parser.py")
    )
).hexdigest()[:12]
CACHE_SECONDS = 3600

metadata = sa.MetaData()

scans = sa.Table(
    "scans",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("source", sa.String(255)),
    sa.Column("sender_domain", sa.String(255)),
    sa.Column("score", sa.Integer, nullable=False),
    sa.Column("verdict", sa.String(32), nullable=False),
    sa.Column("findings_count", sa.Integer, nullable=False),
    sa.Column("served_by", sa.String(64)),
)

_engine = None
_cache = None


def check_config():
    """Stop at startup if the database isn't set up, instead of quietly using a local file."""
    if os.environ.get("DATABASE_URL"):
        return
    if os.environ.get("DB_SECRET_ARN"):
        missing = [
            name
            for name in ("DB_HOST", "DB_NAME", "AWS_REGION")
            if not os.environ.get(name)
        ]
        if missing:
            raise RuntimeError(
                f"DB_SECRET_ARN is set but {', '.join(missing)} is missing"
            )
        return
    raise RuntimeError(
        "No database configured. Set DATABASE_URL (locally: sqlite:///history.db) "
        "or DB_SECRET_ARN, DB_HOST, DB_NAME and AWS_REGION (on AWS)."
    )


def database_url():
    """DATABASE_URL if it's set, otherwise RDS with the password from Secrets Manager."""
    if os.environ.get("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    client = boto3.client("secretsmanager", region_name=os.environ["AWS_REGION"])
    secret = json.loads(
        client.get_secret_value(SecretId=os.environ["DB_SECRET_ARN"])["SecretString"]
    )
    # URL.create and not an f-string: a generated password can have @ or / in it
    return sa.URL.create(
        "postgresql+psycopg",
        username=secret["username"],
        password=secret["password"],
        host=os.environ["DB_HOST"],
        port=5432,
        database=os.environ["DB_NAME"],
        query={"sslmode": "require"},
    )


def get_engine():
    """Connect once and create the table if it's missing."""
    global _engine
    if _engine is None:
        url = sa.make_url(database_url())
        connect_args = {}
        if url.get_backend_name() == "postgresql":
            # a dead database shouldn't hang the scan
            connect_args = {"connect_timeout": 3}

        engine = sa.create_engine(
            url, pool_pre_ping=True, hide_parameters=True, connect_args=connect_args
        )
        try:
            metadata.create_all(engine)
        except (ProgrammingError, IntegrityError):
            pass  # the other instance created it at the same moment
        _engine = engine
    return _engine


def save_scan(report, source, served_by):
    """Save one scan to the database."""
    with get_engine().begin() as conn:
        conn.execute(
            scans.insert().values(
                scanned_at=datetime.now(timezone.utc),
                source=source[:255],
                sender_domain=registered_domain(report["from_domain"]),
                score=report["score"],
                verdict=report["verdict"],
                findings_count=len(report["findings"]),
                served_by=served_by,
            )
        )


def count_flagged(sender_domain):
    """How many earlier scans from this domain were Likely phishing (0 if the database is down)."""
    # None would match every pasted email (sender_domain IS NULL)
    if sender_domain is None:
        return 0
    query = (
        sa.select(sa.func.count())
        .select_from(scans)
        .where(scans.c.sender_domain == sender_domain)
        .where(scans.c.verdict == "Likely phishing")
    )
    try:
        with get_engine().connect() as conn:
            return conn.execute(query).scalar()
    except DB_ERRORS as e:
        log.warning("could not read the history: %s", e)
        return 0


def load_history(limit=20):
    """Latest scans, newest first."""
    query = sa.select(scans).order_by(scans.c.id.desc()).limit(limit)
    with get_engine().connect() as conn:
        rows = [dict(row._mapping) for row in conn.execute(query)]
    for row in rows:
        # sqlite drops the timezone, it's utc
        if row["scanned_at"].tzinfo is None:
            row["scanned_at"] = row["scanned_at"].replace(tzinfo=timezone.utc)
    return rows


# --- Cache ---


def get_cache():
    """Connect once, or None without CACHE_URL."""
    global _cache
    if _cache is None and os.environ.get("CACHE_URL"):
        _cache = redis.Redis.from_url(
            os.environ["CACHE_URL"],
            # short timeouts, no retries: a dead cache adds at most 0.4 s per scan
            socket_connect_timeout=0.2,
            socket_timeout=0.2,
            retry=Retry(NoBackoff(), 0),
            decode_responses=True,
        )
    return _cache


def cache_key(data):
    return f"report:{RULES}:{hashlib.sha256(data).hexdigest()}"


def cached_report(data):
    """The cached content_report, or None."""
    cache = get_cache()
    if cache is None:
        return None
    try:
        value = cache.get(cache_key(data))
    except redis.RedisError as e:
        log.warning("cache unavailable: %s", e)
        return None
    return json.loads(value) if value else None


def cache_report(data, content):
    """Cache content_report for an hour."""
    cache = get_cache()
    if cache is None:
        return
    try:
        cache.set(cache_key(data), json.dumps(content), ex=CACHE_SECONDS)
    except redis.RedisError as e:
        log.warning("cache unavailable: %s", e)
