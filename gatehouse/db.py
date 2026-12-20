import pathlib
import psycopg
from psycopg.rows import dict_row
from . import config

SCHEMA = pathlib.Path(__file__).with_name("schema.sql").read_text()

def connect(dsn=None):
    return psycopg.connect(dsn or config.DSN, row_factory=dict_row)

def init_schema(dsn=None):
    with connect(dsn) as conn:
        conn.execute(SCHEMA)

def audit(conn, actor, event, subject=None, detail=None):
    import json
    conn.execute(
        "INSERT INTO audit_log(actor,event,subject,detail) VALUES (%s,%s,%s,%s::jsonb)",
        (actor, event, subject, json.dumps(detail or {})),
    )
