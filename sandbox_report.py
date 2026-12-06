import json

from virustotal_client import VendorAccessDenied, VendorReportNotFound, request_file_data


MAX_BEHAVIOUR_BYTES = 2 * 1024 * 1024
MAX_SANDBOXES = 10
ACTIONS = {
    "processes_created": "tiến trình được tạo",
    "files_written": "tệp được ghi",
    "registry_keys_set": "mục Registry được thay đổi",
    "ip_traffic": "kết nối mạng được liệt kê",
    "dns_lookups": "truy vấn tên miền được liệt kê",
}


def parse_sandbox_report(data, digest, verdicts):
    if len(data) > MAX_BEHAVIOUR_BYTES:
        raise ValueError("Báo cáo hành vi vượt dung lượng mà web có thể đọc.")
    try:
        document = json.loads(data)
        entries = document["data"]
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        raise ValueError("VirusTotal trả báo cáo hành vi không đọc được.") from error
    if not isinstance(entries, list) or len(entries) > MAX_SANDBOXES:
        raise ValueError("VirusTotal trả danh sách sandbox không hợp lệ.")

    runs = []
    for entry in entries:
        if not isinstance(entry, dict) or not str(entry.get("id", "")).startswith(f"{digest}_"):
            raise ValueError("SHA-256 trong báo cáo sandbox không khớp tệp đã quét.")
        attributes = entry.get("attributes")
        if not isinstance(attributes, dict):
            raise ValueError("Báo cáo sandbox thiếu thông tin hành vi.")
        name = attributes.get("sandbox_name")
        name = " ".join(name.split())[:100] if isinstance(name, str) else ""
        counts = {key: len(attributes[key]) for key in ACTIONS if isinstance(attributes.get(key), list)}
        strong_alerts = 0
        for key, severity in (("sigma_analysis_results", "rule_level"), ("ids_alerts", "alert_severity")):
            alerts = attributes.get(key)
            if isinstance(alerts, list):
                strong_alerts += sum(
                    str(row.get(severity, "")).casefold() in {"high", "critical"}
                    for row in alerts if isinstance(row, dict)
                )
        verdict = verdicts.get(name.casefold(), "")
        if counts or strong_alerts or verdict:
            runs.append({"name": name or "Sandbox VirusTotal", "counts": counts, "alerts": strong_alerts, "verdict": verdict})

    if not runs:
        return {"status": "no_report", "detail": "VirusTotal chưa cung cấp dữ liệu hành vi có thể đọc cho SHA-256 này."}
    flagged = sum(run["alerts"] > 0 or run["verdict"] in {"suspicious", "malicious"} for run in runs)
    benign = sum(run["verdict"] == "harmless" for run in runs)
    detail = f"Có dữ liệu từ {len(runs)} báo cáo sandbox của đúng SHA-256."
    actions = [label for key, label in ACTIONS.items() if any(run["counts"].get(key, 0) for run in runs)]
    if actions:
        detail += " Nhật ký có ghi nhận " + ", ".join(actions) + "."
    if flagged:
        detail += f" {flagged} báo cáo có cảnh báo mức cao hoặc được sandbox đánh dấu đáng ngờ."
    else:
        detail += " Phần dữ liệu trả về chưa ghi nhận cảnh báo hành vi mức cao."
    if benign:
        detail += f" {benign} báo cáo có đánh giá lành từ sandbox."
    return {"status": "suspicious" if flagged else "completed", "detail": detail, "runs": runs,
            "flagged": flagged, "benign": benign}


def lookup_sandbox_report(digest, api_key, vendor_report):
    try:
        data = request_file_data(digest, api_key, suffix=f"/behaviours?limit={MAX_SANDBOXES}", max_bytes=MAX_BEHAVIOUR_BYTES)
        return parse_sandbox_report(data, digest, vendor_report.get("sandbox_verdicts", {}))
    except VendorReportNotFound:
        return {"status": "no_report", "detail": "VirusTotal chưa cung cấp báo cáo hành vi cho SHA-256 này."}
    except VendorAccessDenied:
        return {"status": "failure", "detail": "API VirusTotal hiện chưa cấp quyền đọc báo cáo hành vi cho ứng dụng."}
    except ValueError as error:
        return {"status": "failure", "detail": str(error)}
