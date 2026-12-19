from scanners.android.android_vm_report import ANDROID_RUN_LABEL
from scanners.antivirus import CLAMAV_LIMIT_REASONS, ENGINE_MESSAGES
from scanners.android.apk_scan import APK_SOURCE
from plugins.cape_sandbox import CAPE_LIMIT, CAPE_SOURCE
from core.behaviors import (
    DEBUG_NETWORK_LAUNCH_INDICATOR, DOWNLOAD_LAUNCH_INDICATOR, FORGE_SOURCE, PROCESS_INDICATOR,
    SECTION_INDICATOR, YARA_SOURCE, focused_ghidra_detail, installer_signature_match, zip_apk_warnings,
    zip_ghidra_warnings, zip_known_signature,
)
from scanners.documents.pdf_scan import PDF_SOURCE
from scanners.documents.python_scan import PYTHON_SOURCE
from scanners.windows.release_provenance import occt_purpose
from core.scan_limits import MAX_CLAMAV_FILES, MAX_CLAMAV_SCAN_MB, MAX_PE_ANALYSIS_MB, MAX_UPLOAD_MB
from database.signatures import ZIP_BOMB_TYPE
from scanners.archives.zip_labels import format_zip_member_detail


CHECK_LABELS = {
    "detected": "Phát hiện", "suspicious": "Đáng ngờ", "undetected": "Chưa phát hiện",
    "no_match": "Chưa khớp", "completed": "Đã phân tích", "test": "Mẫu kiểm thử",
    "partial": "Quét một phần", "failure": "Lỗi kiểm tra", "timeout": "Quá thời gian",
    "limited": "Vượt phạm vi", "unsupported": "Không áp dụng", "skipped": "Đã bỏ qua",
    "unknown": "Chưa có dữ liệu",
    "verified": "Đã xác minh",
    "no_report": "Chưa có báo cáo",
    "pending": "Đang chờ",
}
LIMITED_CHECKS = {"partial", "failure", "timeout", "limited", "unknown", "no_report"}
AV_REASON = {
    "timeout": "ClamAV hết thời gian, lượt quét thiếu dữ liệu.",
    "database": "Máy chủ chưa tải được cơ sở dữ liệu của ClamAV.",
    "runtime": "ClamAV chưa sẵn sàng hoặc đang phục vụ lượt quét khác.",
    "encrypted": "Tệp chứa nội dung bị khóa mà ClamAV chưa đọc được.",
    "scan_limit": "ClamAV gặp giới hạn dữ liệu hoặc độ sâu khi đọc nội dung bên trong.",
    "file_count": "ClamAV chạm giới hạn {file_count_limit} mục bên trong tệp. Phần còn lại chưa được quét.",
    "legacy_file_count": "ClamAV chạm giới hạn số mục bên trong tệp ở lượt này. Phần còn lại chưa được quét.",
    "file_size": f"Một mục bên trong chạm giới hạn {MAX_UPLOAD_MB} MB của ClamAV. Mục đó chưa được quét đầy đủ.",
    "scan_size": "Tổng dữ liệu xử lý chạm giới hạn {scan_limit_mb} MB. Phần còn lại chưa được quét.",
    "recursion": "Tệp chứa nhiều lớp lồng nhau hơn mức ClamAV kiểm tra. Các lớp sâu hơn chưa được quét.",
    "empty_scan": "ClamAV không ghi nhận đã quét tệp. Chưa có kết luận.",
}

SHORT_FINDINGS = {
    SECTION_INDICATOR: "Một phần của tệp có thể bị sửa rồi chạy.",
    PROCESS_INDICATOR: "Tệp có chức năng can thiệp vào chương trình khác.",
    DOWNLOAD_LAUNCH_INDICATOR: "Ghidra thấy chức năng tải dữ liệu và mở tệp hoặc chương trình.",
    DEBUG_NETWORK_LAUNCH_INDICATOR: "Ghidra thấy các chức năng kiểm tra gỡ lỗi, truy cập mạng và mở tệp hoặc chương trình.",
}
EVIDENCE_LABELS = {
    "SHA": "Dấu vân tay tệp", "GHIDRA": "Ghidra qua MCP", "PE": "Cấu trúc tệp",
    "CERT": "Chữ ký số", "WINGET": "Nguồn WinGet", "ZIP_SHA": "Chữ ký SHA-256 trong ZIP", "ANDROID": APK_SOURCE,
    "PYTHON": PYTHON_SOURCE, "INSTALLER": "Quét tệp trong bộ cài", "INSTALLER_SHA": "SHA-256 trong bộ cài",
    "PDF": PDF_SOURCE,
}
AV_FINDINGS = {
    "clear": "Đã quét và chưa phát hiện mã độc.",
    "detected": "Bộ quét đã báo mã độc.",
    "pua": "ClamAV cảnh báo ứng dụng có thể không mong muốn (PUA).",
    "test": "Nhận ra mẫu thử EICAR.",
    "partial": "Mới quét được một phần.",
    "unavailable": "Chưa có kết quả quét.",
    "skipped": "Bước quét được bỏ qua.",
}


def zip_ghidra_counts(result):
    completed = sum(entry["status"] == "completed" for entry in result.get("zip_ghidra", []))
    return completed, result.get("zip_pe_count", 0)


def zip_ghidra_incomplete(result):
    if "zip_ghidra" not in result:
        return False
    completed, total = zip_ghidra_counts(result)
    return completed < total


def zip_apk_row(result):
    batch = result.get("zip_apk")
    if not batch:
        return None
    total = batch["total"]
    files = batch["files"]
    checked = sum(not entry["apk"].get("incomplete", False) for entry in files)
    detail = f"Đã đọc đầy đủ quyền và mã của {checked}/{total} APK tìm thấy trong ZIP."
    if len(files) < total:
        detail += f" Còn {total - len(files)} APK chưa được đọc sâu trong giới hạn của lượt quét."
    if warnings := zip_apk_warnings(result):
        index, warning = warnings[0]
        detail += f" {result['zip_members'][index - 1]['name']} · {warning}"
    return {"source": "Phân tích APK trong ZIP", "status": "suspicious" if warnings else "completed" if checked == total else "partial",
            "detail": detail, "incomplete": checked < total}


def verified_apk_store(result):
    apk = result.get("apk") or {}
    installation = apk.get("installation") or {}
    return bool(
        installation.get("source") and apk.get("status") == "completed" and not apk.get("incomplete")
        and (result.get("antivirus") or {}).get("status") == "clear"
        and not result.get("lookup_failed") and not result.get("zip_hash_failed")
    )


def scan_summary(result):
    if result["status"] == "unavailable":
        return "error", "Chưa quét được tệp", result["error"], ""

    signature = result.get("signature")
    antivirus = result.get("antivirus") or {}
    status = antivirus.get("status")
    verdict = (result.get("report") or {}).get("verdict")
    if status == "test":
        return "info", "Đã phát hiện mẫu thử EICAR", "ClamAV đã nhận ra chữ ký của mẫu thử lành EICAR.", ""
    if signature and not signature["simulated"]:
        if signature["type"] == ZIP_BOMB_TYPE:
            return "error", "Tệp nén nguy hiểm", "Tệp trùng mẫu nén có thể làm máy quá tải.", "Đừng giải nén tệp."
        return "error", "Phát hiện tệp nguy hiểm", f"Tệp trùng mẫu {signature['family']} đã biết.", "Đừng mở tệp."
    if status == "detected":
        return "error", "Phát hiện mã độc", antivirus_detail(antivirus), "Đừng mở tệp."
    if member_signature := zip_known_signature(result):
        return (
            "error", "Phát hiện tệp nguy hiểm trong ZIP",
            f"Một tệp bên trong khớp dấu vân tay mẫu {member_signature['family']} đã biết.", "Đừng mở tệp ZIP.",
        )
    if match := installer_signature_match(result):
        index, member_signature = match
        name = result["installer"]["members"][index - 1]["name"]
        return "error", "Phát hiện tệp nguy hiểm trong bộ cài", f"{name} khớp mẫu {member_signature['family']} đã biết.", "Đừng mở tệp."
    if status == "pua":
        return "warning", "Ứng dụng cần xem xét", antivirus_detail(antivirus), "Khoan mở. Hãy kiểm tra nguồn tải."
    if (cape := result.get("cape")) and cape["status"] == "suspicious":
        return "warning", "Có dấu hiệu đáng ngờ", cape["detail"], "Khoan mở tệp."
    if signature and signature["simulated"]:
        if signature["type"] == "Trojan":
            return "info", "Mô phỏng Trojan", "Đây là tệp lành dùng để minh họa cảnh báo.", ""
        return "info", "Đã nhận ra tệp thử", "Đây là mẫu lành dùng để minh họa.", ""
    if (result.get("zip_profile") or {}).get("status") == "suspicious":
        return "warning", "Tệp nén cần kiểm tra", "Nội dung có thể làm máy quá tải khi giải nén.", "Khoan giải nén tệp."
    if indicators := result.get("indicators") or result.get("ghidra_indicators"):
        short_reason = SHORT_FINDINGS.get(indicators[0], indicators[0])
        return "warning", "Cần kiểm tra thêm", short_reason, "Khoan mở. Hãy kiểm tra nguồn gửi."
    if zip_indicators := zip_ghidra_warnings(result):
        index, detail = zip_indicators[0]
        member = result["zip_members"][index - 1]
        return "warning", "Cần kiểm tra thêm", f"{member['name']} · {detail}", "Khoan mở. Hãy kiểm tra nguồn gửi."
    yara_result = result.get("yara") or {}
    forge = yara_result.get("forge") or {}
    rule_alert = next((scan for scan in (yara_result, forge) if scan.get("status") == "suspicious"), None)
    if rule_alert:
        first = next(iter(rule_alert.get("findings", [])), {})
        detail = first.get("detail", rule_alert["detail"])
        if index := first.get("zip_member_index"):
            detail = f"{result['zip_members'][index - 1]['name']} · {first['detail']}"
        return "warning", "Cần kiểm tra thêm", detail, "Khoan mở. Hãy kiểm tra nguồn gửi."
    if findings := (result.get("installer") or {}).get("findings"):
        first = findings[0]
        name = result["installer"]["members"][first["installer_member_index"] - 1]["name"]
        return "warning", "Cần kiểm tra thêm", f"{name} · {first['detail']}", "Khoan mở. Hãy kiểm tra nguồn tải."
    apk = result.get("apk") or {}
    if apk.get("warnings"):
        return "warning", "Cần kiểm tra thêm", apk["warnings"][0], "Khoan cài. Hãy kiểm tra nguồn tải."
    if nested_warnings := zip_apk_warnings(result):
        index, warning = nested_warnings[0]
        return "warning", "Cần kiểm tra thêm", f"{result['zip_members'][index - 1]['name']} · {warning}", "Khoan cài APK trong ZIP."
    if python_warnings := (result.get("python") or {}).get("warnings"):
        return "warning", "Cần kiểm tra thêm", python_warnings[0], "Khoan chạy. Hãy kiểm tra nguồn tải."
    pdf = result.get("pdf") or {}
    if pdf.get("warnings"):
        return "warning", "Cần kiểm tra thêm", pdf["warnings"][0], "Khoan mở. Hãy kiểm tra nguồn gửi."
    if status != "clear":
        reason = "Bộ quét đã hết thời gian." if antivirus.get("reason") == "timeout" else antivirus_detail(antivirus)
        return "warning", "Chưa đủ dữ liệu", reason, "Thử quét lại trước khi mở."
    if verified_apk_store(result):
        return "success", "Chưa thấy dấu hiệu mã độc", apk["installation"]["detail"], ""
    if yara_result.get("archive_incomplete"):
        return "warning", "Chưa kiểm tra hết tệp ZIP", yara_result["archive_detail"], "Khoan mở. Hãy kiểm tra nguồn gửi."
    if zip_ghidra_incomplete(result):
        checked, total = zip_ghidra_counts(result)
        return "warning", "Chưa kiểm tra hết tệp ZIP", f"Ghidra mới đọc mã của {checked}/{total} tệp Windows.", "Khoan mở. Hãy kiểm tra nguồn gửi."
    if (nested := zip_apk_row(result)) and nested["incomplete"]:
        return "warning", "Chưa kiểm tra hết tệp ZIP", nested["detail"], "Khoan cài APK trong ZIP."
    if result.get("zip_hash_failed") or (result.get("ghidra_member") and not result.get("ghidra")):
        return "warning", "Chưa có đủ kết quả cho tệp ZIP", "Một bước kiểm tra tệp bên trong chưa hoàn tất.", "Thử quét lại trước khi mở."
    if apk.get("incomplete"):
        return "warning", "Chưa kiểm tra hết APK", apk["detail"], "Khoan cài nếu chưa rõ nguồn tải."
    if verdict in {"suspicious", "malware_likely"}:
        return "warning", "Cần kiểm tra thêm", "AI thấy có dấu hiệu cần xác minh.", "Khoan mở. Hãy kiểm tra nguồn gửi."
    if verdict == "test_sample":
        return "info", "Đã kiểm tra tệp thử", "Đây là mẫu lành dùng để minh họa.", ""
    if apk.get("status") == "completed":
        if apk.get("resource_overlay"):
            return "success", "Chưa thấy dấu hiệu mã độc", apk["detail"], "Chỉ cài ứng dụng từ nguồn bạn tin cậy."
        return "success", "Chưa thấy dấu hiệu mã độc", "Đã quét tệp và đọc thêm quyền, mã Android.", "Chỉ cài ứng dụng từ nguồn bạn tin cậy."
    if pdf.get("status") == "completed":
        return "success", "Chưa thấy dấu hiệu mã độc", pdf["detail"], "Chỉ mở tệp từ nguồn bạn tin cậy."
    return "success", "Chưa thấy dấu hiệu mã độc", "", "Chỉ mở tệp từ nguồn bạn tin cậy."


def detection_answer(result):
    level, title, reason, _ = scan_summary(result)
    if result["status"] == "unavailable":
        return level, title, reason
    rows = scan_rows(result)
    if any(row["status"] == "detected" for row in rows):
        return "error", title if level == "error" else "Phát hiện mã độc", reason or title + "."
    if (run := result.get("android_run")) and level == "success" and run["outcome"] == "confirmed_reset":
        return "success", "Không", "Máy ảo ghi nhận ứng dụng đặt lại dữ liệu sau khi bấm INJECTOR."
    apk = result.get("apk") or {}
    if apk.get("reset_from_button") and level == "success":
        return "success", "Không", "Lệnh xóa dữ liệu nằm trong chức năng đặt lại có nút bấm và thông báo trước."
    if level == "info":
        return level, title, reason
    missing = coverage_notes(result, rows=rows)
    warning = next((row for row in rows if row["status"] == "suspicious"), None)
    verdict = (result.get("report") or {}).get("verdict")
    if warning or verdict in {"suspicious", "malware_likely"}:
        summary = reason
        if warning and (level != "warning" or not reason):
            summary = warning["detail"]
        if missing:
            summary = "\n".join((summary, missing[0]))
        return "warning", "Có dấu hiệu đáng ngờ", summary.strip()
    if missing:
        antivirus = result.get("antivirus") or {}
        summary = [antivirus_detail(antivirus)] if antivirus.get("status") == "clear" else []
        summary.extend(missing[:2])
        if len(missing) > 2:
            summary.append("Xem các bước còn lại trong Chi tiết kỹ thuật.")
        return "warning", "Quét chưa đầy đủ", "\n".join(summary)
    if result.get("source_language"):
        return "success", "Chưa phát hiện mã độc", "ClamAV đã quét tệp. " + script_review_limit(result)
    if level == "warning":
        return "warning", "Chưa đủ dữ liệu", reason
    return "success", "Chưa phát hiện mã độc", reason or "Các bước đã chạy chưa ghi nhận cảnh báo trong lượt quét này."


def review_evidence(result):
    report = result.get("report") or {}
    cited = report.get("evidence_ids") or []
    antivirus = result.get("antivirus") or {}
    av_detail = "Bộ quét hết thời gian." if antivirus.get("reason") == "timeout" else AV_FINDINGS.get(antivirus.get("status"))
    if antivirus.get("cached"):
        av_detail = antivirus_detail(antivirus)
    if occt_purpose(result):
        release = result["winget"]
        rows = [("Nguồn tệp", f"Khớp OCCT {release['version']} trên WinGet, chữ ký OCBASE hợp lệ.")]
        if av_detail:
            rows.append(("ClamAV", av_detail))
        return rows
    facts = {item["id"]: item for item in result.get("evidence", [])}
    if not cited:
        cited = [
            code for code, item in facts.items()
            if code in {"ZIP_SHA", "INSTALLER_SHA", "INSTALLER", "ANDROID", "PYTHON"} or (
                code.startswith("FLAG") and (
                    item.get("label") in {YARA_SOURCE, FORGE_SOURCE, APK_SOURCE, PYTHON_SOURCE}
                    or (result.get("ghidra_member") and item.get("label") == "Ghidra qua MCP")
                    or "zip_member_index" in item or "installer_member_index" in item
                )
            )
        ]
        cited.append("AV")
    primary = report.get("supporting_evidence") or next(
        (code for code in cited if code in {"ZIP_SHA", "INSTALLER_SHA"} or code.startswith("FLAG")), None,
    )
    if primary is None:
        primary = next((code for code in ("ANDROID", "PYTHON") if code in cited), None)
    codes = dict.fromkeys((primary, "AV", *cited))
    rows = []
    if (cape := result.get("cape")) and cape["status"] in {"completed", "suspicious"}:
        rows.append((CAPE_SOURCE, cape["detail"]))
    for code in codes:
        if code not in cited or code == "CAPE":
            continue
        if code == "AV":
            if av_detail:
                rows.append(("ClamAV", av_detail))
        elif code == "SANDBOX" and (sandbox := result.get("sandbox")):
            rows.append(("Lần chạy mẫu", sandbox["detail"]))
        elif code == "ANDROID" and (apk := result.get("apk")):
            if apk.get("reset_from_button"):
                rows.append((APK_SOURCE, apk["exec_summary"]))
            elif installation := apk.get("installation"):
                rows.append((APK_SOURCE, installation["detail"]))
            else:
                rows.append((APK_SOURCE, apk["detail"]))
        elif code == "ANDROID_RUN" and (run := result.get("android_run")):
            rows.append((ANDROID_RUN_LABEL, run["environment"]))
        elif code == "PYTHON" and (python := result.get("python")):
            rows.append((PYTHON_SOURCE, python["detail"]))
        elif item := facts.get(code):
            detail = format_zip_member_detail(result, item.get("zip_member_index"), item["detail"])
            label = EVIDENCE_LABELS.get(code, "Dữ liệu từ tệp")
            summary, separator, finding = detail.partition(". ")
            if code.startswith("FLAG"):
                label = item.get("label") or "Cấu trúc tệp"
                if separator and (
                    (item.get("zip_member_index") and summary.endswith(" trong ZIP"))
                    or (label == APK_SOURCE and summary.startswith("Thư viện .so thứ "))
                ):
                    summary += " — " + finding.partition(". ")[0]
            if index := item.get("installer_member_index"):
                member = result["installer"]["members"][index - 1]
                summary = f"{member['name']} · {detail.partition('. ')[2] or detail}"
            elif code == "INSTALLER":
                summary = detail
            rows.append((label, SHORT_FINDINGS.get(detail, summary)))
        if len(rows) == 2:
            break
    return rows


def script_review_limit(result):
    if python := result.get("python"):
        if python["status"] in LIMITED_CHECKS:
            return python["detail"]
        return "Đã kiểm tra cú pháp và lời gọi Python. Chưa quan sát tệp khi chạy."
    return f"Đã quét theo các quy tắc hiện có. Web chưa có bước đọc sâu mã {result['source_language']}."


def review_gap(result):
    antivirus = result.get("antivirus") or {}
    signature = result.get("signature") or {}
    if cape := result.get("cape"):
        if cape["status"] in {"completed", "suspicious"}:
            return CAPE_LIMIT
        if cape["status"] == "pending":
            return "Chưa có báo cáo hành vi. AI mới xem bằng chứng tĩnh."
    if (result.get("report") or {}).get("installer_context"):
        return "Chưa quan sát DLL khi chạy để xác minh dữ liệu bàn phím có được thu thập và gửi đi hay không."
    if antivirus.get("status") == "test" or signature.get("simulated"):
        return "Mẫu lành này chỉ minh họa cách kiểm tra."
    if (result.get("sandbox") or {}).get("status") == "completed":
        return "Chỉ ghi nhận hành vi trong lần chạy mẫu này."
    if signature.get("type") == ZIP_BOMB_TYPE:
        return "Chưa đọc nội dung bên trong tệp nén."
    if run := result.get("android_run"):
        return run["limit"]
    if antivirus.get("status") in {"partial", "unavailable"}:
        if result.get("bits"):
            return "Chưa quét đủ và chưa quan sát tệp khi chạy."
        return "Một phần của tệp vẫn chưa được quét."
    if antivirus.get("status") == "pua":
        if antivirus.get("coverage_reason"):
            return "ClamAV chưa đọc được toàn bộ nội dung. Cần kiểm tra lại nguồn tải và mục đích của ứng dụng."
        return "Cần kiểm tra nguồn tải và mục đích của ứng dụng để biết cảnh báo có đáng lo hay không."
    yara_result = result.get("yara") or {}
    if yara_result.get("archive_incomplete"):
        return yara_result["archive_detail"]
    if yara_result.get("status") in LIMITED_CHECKS:
        return f"{YARA_SOURCE} · {yara_result['detail']}"
    if (forge := yara_result.get("forge")) and forge.get("incomplete"):
        return forge["detail"]
    if result.get("source_language"):
        return script_review_limit(result)
    if apk := result.get("apk"):
        if apk.get("incomplete"):
            return f"{apk['detail']} Chưa quan sát ứng dụng khi chạy trên Android."
        return "Chưa biết các chức năng này có thực sự được dùng khi chạy trên Android."
    if nested := zip_apk_row(result):
        if nested["incomplete"]:
            return "Chưa đọc hết quyền và mã của các APK bên trong ZIP."
        return "Chưa quan sát APK bên trong ZIP khi ứng dụng chạy trên Android."
    if zip_ghidra_incomplete(result):
        checked, total = zip_ghidra_counts(result)
        return f"Ghidra mới đọc mã của {checked}/{total} tệp Windows đã nhận diện trong ZIP."
    if result.get("zip_ghidra"):
        return "Ghidra đã đọc mã của các tệp Windows đã nhận diện. Chưa quan sát hành vi khi chạy."
    if result.get("ghidra_member") and result.get("ghidra"):
        return "Ghidra đã đọc mã của một tệp Windows trong ZIP. Chưa quan sát hành vi khi chạy."
    if yara_result.get("status") == "suspicious" or (forge and forge.get("status") == "suspicious"):
        return "Kết quả dựa trên phần đã đọc. Chưa quan sát hành vi khi mở tệp."
    ghidra = result.get("ghidra") or {}
    if "focused_functions" in ghidra:
        if ghidra["focused_functions"]:
            return "Ghidra đọc mã quanh điểm vào. Chưa xem hết các nhánh mã hoặc quan sát tệp khi chạy."
        return "Ghidra đã đọc bảng hàm nhập. Chưa đọc được mã từ điểm vào hoặc quan sát tệp khi chạy."
    if result.get("bits"):
        if result.get("pe_state") == "headers":
            return "Bước đọc cấu trúc chỉ xem phần đầu. Chưa quan sát tệp khi chạy."
        if (result.get("report") or {}).get("verdict") == "inconclusive":
            return "Kết quả chỉ dựa trên phần mã đã đọc. Chưa quan sát tệp thực sự làm gì khi chạy."
        return "Chưa quan sát tệp khi chạy."
    return "Bộ quét có thể bỏ sót mã độc chưa nhận diện được."


def antivirus_detail(antivirus):
    status = antivirus.get("status", "unavailable")
    if status == "clear" and antivirus.get("cached"):
        return "ClamAV chưa phát hiện mã độc ở lượt quét gần nhất. Web dùng lại kết quả vì nội dung tệp và bộ chữ ký trùng khớp."
    reason = antivirus.get("reason")
    # Older scan records kept the raw ClamAV flag and used a general limit reason.
    if reason == "scan_limit":
        limit_name = (antivirus.get("signature") or "").rsplit(".", 1)[-1].casefold()
        reason = "legacy_file_count" if limit_name == "maxfiles" else CLAMAV_LIMIT_REASONS.get(limit_name, reason)
    file_count_limit = antivirus.get("file_count_limit", MAX_CLAMAV_FILES)
    limits = {
        "file_count_limit": f"{file_count_limit:,}".replace(",", "."),
        "scan_limit_mb": antivirus.get("scan_limit_mb", MAX_CLAMAV_SCAN_MB),
    }
    av_detail = AV_REASON.get(reason, ENGINE_MESSAGES[status]).format(**limits)
    if status in {"detected", "test", "pua"} and antivirus.get("signature"):
        av_detail += f" Tên nhận diện {antivirus['signature']}."
    elif status == "partial" and antivirus.get("signature"):
        av_detail += f" Mã từ ClamAV {antivirus['signature']}."
    if coverage := AV_REASON.get(antivirus.get("coverage_reason")):
        av_detail += " " + coverage.format(**limits)
    return av_detail


def provenance_rows(result):
    rows = []
    if signature := result.get("authenticode"):
        state = signature["status"]
        if state == "valid":
            outcome = ("verified", f"Chữ ký Authenticode hợp lệ. Nhà phát hành {signature['publisher'] or 'không xác định'}.")
        else:
            outcome = {
                "unsigned": ("no_match", "Tệp chưa có chữ ký Authenticode nhúng."),
                "bad_digest": ("suspicious", "Dữ liệu tệp không khớp với chữ ký Authenticode."),
                "unverified": ("partial", "Chưa xác minh được chữ ký Authenticode."),
                "timeout": ("timeout", "Bước xác minh chữ ký hết thời gian."),
                "unavailable": ("failure", "Máy chủ chưa xác minh được chữ ký lần này."),
            }[state]
        rows.append({"id": "CERT", "source": "Chữ ký số", "status": outcome[0], "detail": outcome[1]})
    if release := result.get("winget"):
        scope = release.get("catalog_scope") or release.get("package", "các ứng dụng đang hỗ trợ")
        if release["status"] == "matched":
            outcome = ("verified", f"SHA-256 khớp chính xác gói {release['package']} phiên bản {release['version']} trong WinGet.")
        elif release["status"] == "no_match":
            outcome = ("no_match", f"Chưa khớp SHA-256 trong các phiên bản WinGet đã đối chiếu của {scope}.")
        else:
            outcome = ("failure", f"Chưa tải đủ manifest WinGet của {scope} để đối chiếu.")
        rows.append({"id": "WINGET", "source": "Nguồn WinGet", "status": outcome[0], "detail": outcome[1]})
    return rows


def scan_rows(result):
    antivirus = result.get("antivirus") or {}
    status = antivirus.get("status", "unavailable")
    av_label = {
        "clear": "undetected", "detected": "detected", "pua": "suspicious", "test": "test", "partial": "partial", "skipped": "skipped",
    }.get(status, "failure")
    if antivirus.get("reason") == "timeout":
        av_label = "timeout"
    av_detail = antivirus_detail(antivirus)
    signature = result.get("signature")
    hash_unavailable = any(
        item["id"] == "SHA" and item["detail"].startswith("Chưa đối chiếu được")
        for item in result.get("evidence", [])
    )
    if signature:
        sha = ("test" if signature["simulated"] else "detected", signature["description"])
    elif result.get("lookup_failed", hash_unavailable):
        sha = ("failure", "Kho chữ ký SHA-256 chưa trả kết quả đối chiếu.")
    else:
        sha = ("no_match", "Dấu vân tay của tệp chưa khớp mục nào trong kho chữ ký đang dùng.")

    if result.get("pe_state") == "headers":
        flagged = bool(result.get("indicators"))
        pe = (
            "suspicious" if flagged else "partial",
            "Đã đọc điểm vào và quyền của các vùng PE. Chưa đọc bảng hàm Windows."
            + (" Có quyền của vùng PE cần xem xét thêm." if flagged else ""),
        )
    elif result.get("bits"):
        pe = ("suspicious", "Bộ đọc PE ghi nhận dấu hiệu cần xem thêm.") if result.get("indicators") else ("completed", "Đã đọc cấu trúc tệp Windows; các quy tắc PE hiện có chưa ghi nhận dấu hiệu.")
    else:
        pe = {
            "unsupported": ("unsupported", "Bộ đọc PE dành cho chương trình Windows phù hợp."),
            "limited": ("limited", f"Phân tích sâu áp dụng cho tệp Windows tối đa {MAX_PE_ANALYSIS_MB} MB."),
            "skipped": ("skipped", "Quy trình kết thúc bước phân tích sâu sau nhận diện của ClamAV."),
            "timeout": ("timeout", "Bộ đọc cấu trúc PE hết thời gian xử lý."),
            "failure": ("failure", "Bộ đọc PE chưa phân tích được cấu trúc tệp."),
        }.get(result.get("pe_state"), ("unknown", "Chưa có dữ liệu về bước đọc cấu trúc tệp."))

    ghidra_data = result.get("ghidra") or {}
    if result.get("ghidra_indicators"):
        ghidra = ("suspicious", result["ghidra_indicators"][0])
    elif "focused_functions" in ghidra_data:
        ghidra = ("partial", focused_ghidra_detail(ghidra_data))
    elif ghidra_data.get("analysis_timed_out"):
        ghidra = ("partial", "Ghidra hết thời gian. Bảng hàm nhập và mã đã đọc vẫn có trong kết quả.")
    elif ghidra_data:
        ghidra = ("completed", "Ghidra qua MCP đã trả dữ liệu về mã và lời gọi hàm.")
    elif result.get("ghidra_state") == "limited":
        ghidra = ("limited", result.get("ghidra_notice") or f"Ghidra qua MCP nhận tệp Windows tới {MAX_UPLOAD_MB} MB.")
    elif result.get("ghidra_state") == "timeout":
        ghidra = ("timeout", "Ghidra qua MCP hết thời gian phân tích.")
    elif result.get("ghidra_state") == "failure" or result.get("bits"):
        ghidra = ("failure", result.get("ghidra_notice") or "Ghidra qua MCP chưa trả dữ liệu.")
    elif pe[0] in {"timeout", "failure"}:
        ghidra = ("skipped", "Chưa có cấu trúc PE hợp lệ để chuyển sang Ghidra.")
    else:
        ghidra = pe
    rows = [
        {"source": name, "status": value[0], "detail": value[1]}
        for name, value in (("ClamAV", (av_label, av_detail)), ("Chữ ký SHA-256", sha), ("Đọc cấu trúc PE", pe), ("Ghidra qua MCP", ghidra))
    ]
    if ghidra[0] == "suspicious" and result.get("ghidra_state") == "partial":
        rows[-1]["incomplete"] = True
        if "focused_functions" in ghidra_data:
            rows[-1]["detail"] += " " + focused_ghidra_detail(ghidra_data)
        elif ghidra_data.get("analysis_timed_out"):
            rows[-1]["detail"] += " Ghidra hết thời gian phân tích."
    if result.get("ghidra_member"):
        candidate_count = result["zip_pe_count"]
        scope = f"Ghidra được gọi cho 1/{candidate_count} tệp Windows đủ điều kiện trong ZIP."
        rows[-1]["detail"] = scope + " " + rows[-1]["detail"]
        rows[-1]["incomplete"] = candidate_count > 1
    if batch := result.get("zip_ghidra"):
        checked, total = zip_ghidra_counts(result)
        detail = f"Có kết quả Ghidra cho {checked}/{total} tệp Windows trong ZIP."
        reused = sum("reused_from_member_index" in entry for entry in batch)
        if reused:
            detail += f" {reused} tệp trùng SHA-256 dùng chung kết quả trong lượt này."
        if total > len(batch):
            detail += f" Còn {total - len(batch)} tệp vượt giới hạn của lượt này."
        state = "completed" if checked == total else "partial"
        if zip_indicators := zip_ghidra_warnings(result):
            state = "suspicious"
            detail += " " + zip_indicators[0][1]
        elif checked == 0:
            state = "timeout" if any(entry["status"] == "timeout" for entry in batch) else "failure"
            if notice := result.get("ghidra_notice"):
                detail += " " + notice
        rows[-1].update(status=state, detail=detail, incomplete=checked < total)
    if profile := result.get("zip_profile"):
        rows.insert(2, {"source": "Thông tin ZIP", **profile})
    if apk := result.get("apk"):
        rows.append({"source": APK_SOURCE, "status": apk["status"], "detail": apk["detail"], "incomplete": apk.get("incomplete", False)})
    if nested := zip_apk_row(result):
        rows.append(nested)
    if python := result.get("python"):
        rows.append({"source": PYTHON_SOURCE, "status": python["status"], "detail": python["detail"]})
    elif language := result.get("source_language"):
        rows.append({"source": f"Đọc mã {language}", "status": "unsupported", "detail": script_review_limit(result)})
    if pdf := result.get("pdf"):
        rows.append({"source": PDF_SOURCE, "status": pdf["status"], "detail": pdf["detail"], "incomplete": pdf.get("incomplete", False)})
    rows[2:2] = provenance_rows(result)
    if yara_result := result.get("yara"):
        detail = " ".join(filter(None, (yara_result["detail"], yara_result.get("archive_detail"))))
        if (elapsed := yara_result.get("root_seconds")) is not None:
            detail += f" Quét tệp tải lên trong {elapsed:.2f} giây."
        rows.insert(1, {
            "source": YARA_SOURCE, "status": yara_result["status"], "detail": detail,
            "incomplete": yara_result.get("archive_incomplete", False),
        })
        if forge := yara_result.get("forge"):
            rows.insert(2, {
                "source": FORGE_SOURCE, "status": forge["status"], "detail": forge["detail"],
                "incomplete": forge["incomplete"],
            })
    if (members := result.get("zip_members")) is not None:
        archive = result.get("yara") or {}
        hash_failed = result.get("zip_hash_failed", False)
        total = archive.get("archive_members_total")
        checked = sum(member.get("hash_checked", not hash_failed) for member in members)
        count = str(checked) if total is None else f"{checked}/{total}"
        incomplete = hash_failed or archive.get("archive_incomplete", False) or (total is not None and checked < total)
        detail = f"Đã đối chiếu {count} tệp trong các lớp ZIP đã đọc."
        simulated = sum(bool(member.get("signature") and member["signature"]["simulated"]) for member in members)
        if known := zip_known_signature(result):
            status = "detected"
            detail += f" Có tệp khớp dấu vân tay mẫu {known['family']} đã biết."
        elif simulated:
            status = "test"
            detail += f" Có {simulated} tệp khớp mẫu lành dùng để kiểm thử."
        elif hash_failed:
            status = "partial" if checked else "failure"
            detail += " Có lô chưa đối chiếu được."
        else:
            status = "partial" if incomplete else "no_match"
            detail += " Chưa có dấu vân tay nào khớp."
        rows.insert(3, {
            "source": "Chữ ký SHA-256 trong ZIP", "status": status, "detail": detail, "incomplete": incomplete,
        })
    if installer := result.get("installer"):
        status = "partial" if installer["incomplete"] else "undetected"
        if installer_signature_match(result):
            status = "detected"
        elif installer["findings"]:
            status = "suspicious"
        rows.append({
            "source": "Tệp trong bộ cài", "status": status,
            "detail": installer["detail"], "incomplete": installer["incomplete"],
        })
    sandbox = result.get("sandbox") or {}
    if sandbox.get("kind") in {"demo", "windows_vm_demo"}:
        rows.append({"source": "Hành vi sandbox", "status": sandbox["status"], "detail": sandbox["detail"]})
    if cape := result.get("cape"):
        rows.append({
            "source": CAPE_SOURCE, "status": cape["status"], "detail": cape["detail"],
            "optional": True, "incomplete": cape.get("incomplete", False),
        })
    if run := result.get("android_run"):
        rows.append({"source": ANDROID_RUN_LABEL, "status": run["status"], "detail": run["environment"]})
    return rows


def coverage_notes(result, *, rows=None):
    return [
        f"{row['source']} · {row['detail']}" for row in (scan_rows(result) if rows is None else rows)
        if (row["status"] in LIMITED_CHECKS and not row.get("optional")) or row.get("incomplete")
    ]
