import json
import os
from datetime import datetime, timezone

import boto3
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError, ProgrammingError

from detector import registered_domain

metadata = sa.MetaData()

scans = sa.Table(
    "scans",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("source", sa.String(255)),
    sa.Column("subject", sa.Text),
    sa.Column("sender_domain", sa.String(255)),
    sa.Column("score", sa.Integer, nullable=False),
    sa.Column("verdict", sa.String(32), nullable=False),
    sa.Column("findings_count", sa.Integer, nullable=False),
    sa.Column("served_by", sa.String(64)),
)

_engine = None


def check_config():
    """Stop at startup if the database isn't set up, instead of quietly using a local file."""
    if os.environ.get("DATABASE_URL"):
        return
    if os.environ.get("DB_SECRET_ARN"):
        missing = [name for name in ("DB_HOST", "DB_NAME") if not os.environ.get(name)]
        if missing:
            raise RuntimeError(
                f"DB_SECRET_ARN is set but {', '.join(missing)} is missing"
            )
        return
    raise RuntimeError(
        "No database configured. Set DATABASE_URL (locally: sqlite:///history.db) "
        "or DB_SECRET_ARN, DB_HOST and DB_NAME (on AWS)."
    )


def database_url():
    """DATABASE_URL if it's set, otherwise RDS with the password from Secrets Manager."""
    check_config()
    if os.environ.get("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    client = boto3.client(
        "secretsmanager", region_name=os.environ.get("AWS_REGION", "eu-north-1")
    )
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
            connect_args = {
                "connect_timeout": 3
            }  # a dead database shouldn't hang the scan
        engine = sa.create_engine(url, pool_pre_ping=True, connect_args=connect_args)
        try:
            metadata.create_all(engine)
        except (ProgrammingError, IntegrityError):
            pass  # the other instance created it at the same moment
        _engine = engine
    return _engine


def save_scan(report, source, served_by):
    """Save one scan, returns its id."""
    subject = report["subject"]
    with get_engine().begin() as conn:
        result = conn.execute(
            scans.insert().values(
                scanned_at=datetime.now(timezone.utc),
                source=source,
                subject=None if subject is None else str(subject),
                sender_domain=registered_domain(report["from_domain"]),
                score=report["score"],
                verdict=report["verdict"],
                findings_count=len(report["findings"]),
                served_by=served_by,
            )
        )
        return result.inserted_primary_key[0]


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
