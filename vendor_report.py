from collections import Counter
import json
import re
from virustotal_client import SHA256, request_file_data


MAX_REPORT_BYTES = 512 * 1024
VENDOR_CATEGORIES = {
    "malicious": "Phát hiện mã độc", "suspicious": "Đáng ngờ", "undetected": "Chưa phát hiện",
    "harmless": "Đánh giá lành", "failure": "Lỗi quét", "timeout": "Quá thời gian",
    "confirmed-timeout": "Quá thời gian", "type-unsupported": "Không hỗ trợ định dạng",
    "unknown": "Chưa phân loại",
}
HEURISTIC = re.compile(r"(?<![a-z])(?:heur(?:istic)?|generic|gen|ml|ai)(?![a-z])", re.I)


def parse_vendor_report(data, digest, *, source):
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("Báo cáo JSON vượt quá 512 KB.")
    try:
        item = json.loads(data)["data"]
        attributes = item["attributes"]
        report_hash = attributes.get("sha256") or item["id"]
        raw = attributes["last_analysis_results"]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        raise ValueError("Cần báo cáo JSON tệp từ VirusTotal API v3 có kết quả của từng bộ quét.") from error
    if not isinstance(digest, str) or not SHA256.fullmatch(digest) or str(report_hash).lower() != digest:
        raise ValueError("SHA-256 của báo cáo khác với SHA-256 của tệp đang xem.")
    if not isinstance(raw, dict) or not raw or len(raw) > 250:
        raise ValueError("Báo cáo chưa có danh sách kết quả hợp lệ.")
    engines = []
    for name, analysis in raw.items():
        if not isinstance(analysis, dict):
            raise ValueError("Kết quả bộ quét không hợp lệ.")
        category = analysis.get("category")
        if not isinstance(category, str) or category not in VENDOR_CATEGORIES:
            category = "unknown"
        label = analysis.get("result")
        label = " ".join(label.split())[:120] if isinstance(label, str) else ""
        engines.append({"engine": " ".join(name.split())[:80], "category": category, "label": label})
    priority = {category: index for index, category in enumerate(("malicious", "suspicious", "failure", "timeout", "confirmed-timeout", "type-unsupported"))}
    engines.sort(key=lambda item: (priority.get(item["category"], 10), item["engine"].casefold()))
    date = attributes.get("last_analysis_date")
    report = {
        "source": source, "date": date if type(date) is int and 0 < date < 4_102_444_800 else None,
        "engines": engines, "counts": dict(Counter(engine["category"] for engine in engines)),
    }
    verdicts = attributes.get("sandbox_verdicts")
    if source == "VirusTotal API" and isinstance(verdicts, dict):
        report["sandbox_verdicts"] = {
            str(row.get("sandbox_name") or name).strip().casefold(): row["category"] for name, row in verdicts.items()
            if isinstance(row, dict) and row.get("category") in ("malicious", "suspicious", "harmless", "undetected")
        }
    return report


def lookup_vendor_report(digest, api_key):
    data = request_file_data(digest, api_key, max_bytes=MAX_REPORT_BYTES)
    return parse_vendor_report(data, digest, source="VirusTotal API")


def vendor_findings(report):
    flagged = [row for row in report["engines"] if row["category"] in {"malicious", "suspicious"}]
    counts = report["counts"]
    missing = sum(counts.get(key, 0) for key in ("failure", "timeout", "confirmed-timeout", "type-unsupported", "unknown"))
    return flagged, missing


def heuristic_only(flagged):
    return bool(flagged) and all(HEURISTIC.search(row["label"]) for row in flagged)
