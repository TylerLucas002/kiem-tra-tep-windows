from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3

from signatures import FAMILY_DEMOS, MALWARE_FAMILIES, TROJAN_DEMO_FILE, TROJAN_DEMO_LABEL

HERE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("PE_SCAN_DB", Path.home() / ".local/share/pe-review/scans.sqlite3"))
DEMO_SIGNATURES = (
    ("entry_import_demo.exe", "DEMO-01", None, None, "SHA-256 khớp DEMO-01. Đây là chữ ký mô phỏng cho một tệp lành đọc kích thước màn hình."),
    (TROJAN_DEMO_FILE, TROJAN_DEMO_LABEL, None, "Trojan", "SHA-256 khớp DEMO-02. Tệp lành này chỉ in một dòng chữ và được gắn nhãn Trojan để thử đối chiếu chữ ký."),
    *(
        (filename, label, family, MALWARE_FAMILIES[family].category, f"Tệp lành {label} chỉ in một dòng chữ và được gắn nhãn {family} để thử đối chiếu chữ ký.")
        for family, (filename, label) in FAMILY_DEMOS.items()
    ),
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


def published_signature(digest, family):
    info = MALWARE_FAMILIES[family]
    description = f"SHA-256 trùng một mẫu {family} do {info.publisher} công bố."
    if family == "Zip bomb":
        description = "SHA-256 của tệp trùng hoàn toàn với mẫu 42.zip (ZOD) đã được nhận diện là ZIP bomb."
    return {
        "sha256": digest, "label": family, "family": family, "type": info.category,
        "description": description, "source": info.source, "simulated": 0,
    }


def published_zip_bomb(digest):
    if digest in MALWARE_FAMILIES["Zip bomb"].hashes:
        return published_signature(digest, "Zip bomb")
    return None


def prepare_store(path=DB_PATH):
    published_entries = [
        published_signature(digest, family)
        for family, info in MALWARE_FAMILIES.items()
        for digest in info.hashes
    ]
    demo_entries = [
        (hashlib.sha256((HERE / "samples" / filename).read_bytes()).hexdigest(), label, family, malware_type, description, None, 1)
        for filename, label, family, malware_type, description in DEMO_SIGNATURES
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
        """)
        db.executemany(
            "INSERT INTO signature VALUES (:sha256, :label, :family, :type, :description, :source, :simulated) "
            "ON CONFLICT(sha256) DO UPDATE SET source = excluded.source WHERE signature.source IS NOT excluded.source",
            published_entries,
        )
        db.executemany("INSERT OR IGNORE INTO signature VALUES (?, ?, ?, ?, ?, ?, ?)", demo_entries)


def lookup_signature(digest, path=DB_PATH):
    with database(path) as db:
        row = db.execute("SELECT * FROM signature WHERE sha256 = ?", (digest,)).fetchone()
        return dict(row) if row else None


def lookup_signatures(digests, path=DB_PATH):
    keys = tuple(dict.fromkeys(digests))
    if not keys:
        return {}
    placeholders = ", ".join("?" for _ in keys)
    with database(path) as db:
        rows = db.execute(f"SELECT * FROM signature WHERE sha256 IN ({placeholders})", keys)
        return {row["sha256"]: dict(row) for row in rows}


def save_scan(visitor, filename, result, path=DB_PATH):
    signature_hash = result.get("signature", {}).get("sha256") if result.get("signature") else None
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with database(path) as db:
        record = db.execute(
            "INSERT INTO scan_record (visitor, scanned_at, filename, status, signature_hash, payload) VALUES (?, ?, ?, ?, ?, ?)",
            (visitor, timestamp, filename, result["status"], signature_hash, json.dumps(result, ensure_ascii=False)),
        )
        db.execute("DELETE FROM scan_record WHERE visitor = ? AND id NOT IN (SELECT id FROM scan_record WHERE visitor = ? ORDER BY id DESC LIMIT 30)", (visitor, visitor))
        return record.lastrowid


def list_scans(visitor, path=DB_PATH):
    with database(path) as db:
        return [dict(row) for row in db.execute(
            "SELECT id, scanned_at, filename, status FROM scan_record WHERE visitor = ? ORDER BY id DESC", (visitor,)
        )]


def save_cape_result(visitor, scan_id, result, path=DB_PATH):
    # A reopened tab can finish polling the same job. Only replace its pending record once.
    with database(path) as db:
        cursor = db.execute(
            "UPDATE scan_record SET payload = ? WHERE visitor = ? AND id = ? "
            "AND json_extract(payload, '$.cape.status') = 'pending' AND json_extract(payload, '$.sha256') = ?",
            (json.dumps(result, ensure_ascii=False), visitor, scan_id, result["sha256"]),
        )
        return cursor.rowcount == 1


def load_scan(visitor, scan_id, path=DB_PATH):
    with database(path) as db:
        row = db.execute("SELECT filename, payload FROM scan_record WHERE visitor = ? AND id = ?", (visitor, scan_id)).fetchone()
    if row:
        return row["filename"], local_scan_record(json.loads(row["payload"]))


def local_scan_record(result):
    result = {**result}
    for field in ("vendor_report", "vendor_lookup", "vendor_sandbox"):
        result.pop(field, None)
    if signature := published_zip_bomb(result.get("sha256")):
        result["signature"] = signature
    sandbox = result.get("sandbox") or {}
    external_sandbox = bool(sandbox) and sandbox.get("kind") not in {"demo", "windows_vm_demo"}
    if external_sandbox:
        result.pop("sandbox")
    external_ids = {"VT", "SANDBOX"} if external_sandbox else {"VT"}
    if "evidence" in result:
        result["evidence"] = [item for item in result["evidence"] if item["id"] not in external_ids]
    report = result.get("report") or {}
    if external_ids.intersection(report.get("evidence_ids") or []) or report.get("verdict") == "possible_false_positive":
        result["report"] = None
        result["report_notice"] = "Quét lại tệp để AI nhận định theo quy trình hiện tại."
    return result
