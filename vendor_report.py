from collections import Counter
import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


MAX_REPORT_BYTES = 512 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
VENDOR_CATEGORIES = {
    "malicious": "Phát hiện mã độc", "suspicious": "Đáng ngờ", "undetected": "Chưa phát hiện",
    "harmless": "Đánh giá lành", "failure": "Lỗi quét", "timeout": "Quá thời gian",
    "confirmed-timeout": "Quá thời gian", "type-unsupported": "Không hỗ trợ định dạng",
    "unknown": "Chưa phân loại",
}
HEURISTIC = re.compile(r"(?<![a-z])(?:heur(?:istic)?|generic|gen|ml|ai)(?![a-z])", re.I)


class VendorReportNotFound(ValueError):
    pass


class VendorAccessDenied(ValueError):
    pass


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


def request_file_data(digest, api_key, *, suffix="", max_bytes=MAX_REPORT_BYTES):
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise ValueError("SHA-256 của tệp không hợp lệ.")
    request = Request(f"https://www.virustotal.com/api/v3/files/{digest}{suffix}", headers={"x-apikey": api_key}, method="GET")
    try:
        with urlopen(request, timeout=12) as response:
            return response.read(max_bytes + 1)
    except HTTPError as error:
        if error.code == 404:
            raise VendorReportNotFound("VirusTotal chưa có báo cáo cho SHA-256 của tệp này.") from error
        if error.code == 429:
            raise ValueError("VirusTotal đã chạm giới hạn lượt tra cứu. Hãy thử lại sau.") from error
        if error.code in {401, 403}:
            raise VendorAccessDenied("VirusTotal chưa chấp nhận khóa API của ứng dụng.") from error
        raise ValueError("VirusTotal chưa trả được báo cáo. Hãy thử lại sau.") from error
    except (URLError, TimeoutError, OSError) as error:
        raise ValueError("Chưa kết nối được với VirusTotal. Hãy thử lại sau.") from error


def lookup_vendor_report(digest, api_key):
    return parse_vendor_report(request_file_data(digest, api_key), digest, source="VirusTotal API")


def vendor_findings(report):
    flagged = [row for row in report["engines"] if row["category"] in {"malicious", "suspicious"}]
    counts = report["counts"]
    missing = sum(counts.get(key, 0) for key in ("failure", "timeout", "confirmed-timeout", "type-unsupported", "unknown"))
    return flagged, missing


def heuristic_only(flagged):
    return bool(flagged) and all(HEURISTIC.search(row["label"]) for row in flagged)
