from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3

from pe_scan import AKIRA_HASHES, SOURCE

HERE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("PE_SCAN_DB", Path.home() / ".local/share/pe-review/scans.sqlite3"))
DEMO_SIGNATURES = (
    ("entry_import_demo.exe", "DEMO-01", None, "SHA-256 khớp DEMO-01. Đây là chữ ký mô phỏng cho một tệp lành đọc kích thước màn hình."),
    ("demo_trojan.exe", "DEMO-02", "Trojan", "SHA-256 khớp DEMO-02. Tệp lành này chỉ in một dòng chữ và được gắn nhãn Trojan để thử đối chiếu chữ ký."),
)


@contextmanager
def database(path=DB_PATH):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    connection = sqlite3.connect(path, timeout=8)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def prepare_store(path=DB_PATH):
    demo_entries = [
        (hashlib.sha256((HERE / "samples" / filename).read_bytes()).hexdigest(), label, None, malware_type, description, None, 1)
        for filename, label, malware_type, description in DEMO_SIGNATURES
    ]
    with database(path) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS signature (
                sha256 TEXT PRIMARY KEY, label TEXT NOT NULL, family TEXT, type TEXT,
                description TEXT NOT NULL, source TEXT, simulated INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan_record (
                id INTEGER PRIMARY KEY, visitor TEXT NOT NULL, scanned_at TEXT NOT NULL,
                filename TEXT NOT NULL, status TEXT NOT NULL, signature_hash TEXT REFERENCES signature(sha256),
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS scan_record_visitor ON scan_record(visitor, id DESC);
            CREATE TABLE IF NOT EXISTS survey_response (
                visitor TEXT PRIMARY KEY, first_version TEXT NOT NULL,
                answer_a TEXT NOT NULL, answer_b TEXT NOT NULL,
                clarity_a INTEGER NOT NULL, clarity_b INTEGER NOT NULL
            );
        """)
        db.executemany(
            "INSERT OR IGNORE INTO signature VALUES (?, ?, ?, ?, ?, ?, ?)",
            [(digest, "Akira", "Akira", "Ransomware", "SHA-256 trùng một mẫu Windows Akira được CISA công bố.", SOURCE, 0) for digest in sorted(AKIRA_HASHES)]
            + demo_entries,
        )


def lookup_signature(digest, path=DB_PATH):
    with database(path) as db:
        row = db.execute("SELECT * FROM signature WHERE sha256 = ?", (digest,)).fetchone()
        return dict(row) if row else None


def save_scan(visitor, filename, result, path=DB_PATH):
    signature_hash = result.get("signature", {}).get("sha256") if result.get("signature") else None
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with database(path) as db:
        db.execute(
            "INSERT INTO scan_record (visitor, scanned_at, filename, status, signature_hash, payload) VALUES (?, ?, ?, ?, ?, ?)",
            (visitor, timestamp, filename, result["status"], signature_hash, json.dumps(result, ensure_ascii=False)),
        )
        db.execute("DELETE FROM scan_record WHERE visitor = ? AND id NOT IN (SELECT id FROM scan_record WHERE visitor = ? ORDER BY id DESC LIMIT 30)", (visitor, visitor))


def list_scans(visitor, path=DB_PATH):
    with database(path) as db:
        return [dict(row) for row in db.execute(
            "SELECT id, scanned_at, filename, status FROM scan_record WHERE visitor = ? ORDER BY id DESC", (visitor,)
        )]


def load_scan(visitor, scan_id, path=DB_PATH):
    with database(path) as db:
        row = db.execute("SELECT filename, payload FROM scan_record WHERE visitor = ? AND id = ?", (visitor, scan_id)).fetchone()
        if row:
            return row["filename"], json.loads(row["payload"])


def save_survey(visitor, order, a_answer, b_answer, a_score, b_score, path=DB_PATH):
    with database(path) as db:
        db.execute("INSERT OR REPLACE INTO survey_response VALUES (?, ?, ?, ?, ?, ?)", (visitor, order, a_answer, b_answer, a_score, b_score))


def survey_summary(path=DB_PATH):
    with database(path) as db:
        return dict(db.execute("SELECT COUNT(*) AS total, AVG(clarity_a) AS a, AVG(clarity_b) AS b FROM survey_response").fetchone())
