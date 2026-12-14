import re

from apk_scan import APK_SOURCE
from python_scan import PYTHON_SOURCE
from scan_limits import MIB

YARA_SOURCE = "YARA"
FORGE_SOURCE = "YARA Forge Core"
KEYBOARD_HTTP_RULE = "PE_Keyboard_Hook_And_HTTP"


API_BEHAVIORS = {
    "GetSystemMetrics": "đọc kích thước màn hình hoặc thông tin tương tự về Windows",
    "GetComputerNameW": "đọc tên máy tính",
    "GetUserNameW": "đọc tên người dùng Windows",
    "CreateFileW": "mở hoặc tạo tệp",
    "ReadFile": "đọc dữ liệu từ tệp hoặc thiết bị",
    "WriteFile": "ghi dữ liệu vào tệp hoặc thiết bị",
    "DeleteFileW": "xóa tệp",
    "RegSetValueExW": "thay đổi một cài đặt của Windows",
    "CreateProcessW": "mở một chương trình khác",
    "ShellExecuteExW": "mở tệp hoặc khởi chạy chương trình khác",
    "InternetOpenUrlW": "truy cập một địa chỉ mạng",
    "WinHttpSendRequest": "gửi yêu cầu qua mạng",
    "WSAConnect": "mở kết nối mạng",
    "URLDownloadToFileW": "tải dữ liệu từ mạng vào một tệp",
    "IsDebuggerPresent": "kiểm tra chương trình có đang bị theo dõi để gỡ lỗi không",
    "CheckRemoteDebuggerPresent": "kiểm tra một chương trình có đang bị theo dõi để gỡ lỗi không",
    "CryptEncrypt": "mã hóa dữ liệu",
    "BCryptEncrypt": "mã hóa dữ liệu",
    "WriteProcessMemory": "sửa dữ liệu trong bộ nhớ của một chương trình",
    "CreateRemoteThread": "yêu cầu một chương trình khác chạy thêm lệnh",
}
CANONICAL_NAMES = {name.casefold(): name for name in API_BEHAVIORS}
MONITORED_APIS = frozenset(CANONICAL_NAMES)
LAUNCH_APIS = {"createprocessa", "createprocessw", "shellexecuteexa", "shellexecuteexw"}
DOWNLOAD_APIS = {"urldownloadtofilea", "urldownloadtofilew"}
DEBUG_APIS = {"isdebuggerpresent", "checkremotedebuggerpresent"}
HTTP_APIS = {"winhttpsendrequest", "internetopenurla", "internetopenurlw"}
MEMORY_EDIT_APIS = {"writeprocessmemory"}
REMOTE_THREAD_APIS = {"createremotethread", "createremotethreadex"}
COLOCATED_CALL_RULES = (
    (MEMORY_EDIT_APIS, REMOTE_THREAD_APIS),
    (DOWNLOAD_APIS, LAUNCH_APIS),
    (DEBUG_APIS, HTTP_APIS, LAUNCH_APIS),
)
CALL_SITE_APIS = MONITORED_APIS.union(*(group for rule in COLOCATED_CALL_RULES for group in rule))
CODE_ADDRESS = re.compile(r"0x[0-9a-f]{1,16}", re.IGNORECASE)

PROCESS_INDICATOR = "Cùng khai báo WriteProcessMemory và CreateRemoteThread. Cần kiểm tra cách chúng được dùng."
SECTION_INDICATOR = "Có vùng trong tệp vừa cho phép ghi, vừa cho phép thực thi."
DOWNLOAD_LAUNCH_INDICATOR = "Có lời gọi tải dữ liệu vào tệp và lời gọi mở tệp hoặc chương trình trong phần mã Ghidra đã đọc."
DEBUG_NETWORK_LAUNCH_INDICATOR = "Có lời gọi kiểm tra gỡ lỗi, truy cập mạng và mở tệp hoặc chương trình trong phần mã Ghidra đã đọc."
PLAIN_INDICATORS = {
    PROCESS_INDICATOR: (
        "Tệp có hai chức năng Windows có thể phối hợp để sửa bộ nhớ của một chương trình khác "
        "đang chạy và yêu cầu chương trình đó chạy thêm lệnh."
    ),
    SECTION_INDICATOR: (
        "Một phần của tệp vừa cho phép sửa nội dung, vừa cho phép máy tính chạy nội dung ở đó. "
        "Quyền này có thể bị lạm dụng để chạy lệnh đã bị sửa."
    ),
}


def import_call_sites(ghidra):
    for site in (ghidra or {}).get("import_call_sites", []):
        if not isinstance(site, dict):
            continue
        api, caller, address = (site.get(field) for field in ("api", "caller", "address"))
        if all(isinstance(value, str) for value in (api, caller, address)):
            key = api.casefold()
            if key in CALL_SITE_APIS and CODE_ADDRESS.fullmatch(caller) and CODE_ADDRESS.fullmatch(address):
                yield key, caller.lower(), address.lower()


def ghidra_indicators(ghidra):
    by_caller = {}
    for api, caller, address in import_call_sites(ghidra):
        by_caller.setdefault(caller, {}).setdefault(api, address)
    for rule in COLOCATED_CALL_RULES:
        for caller, sites in by_caller.items():
            candidates = [sorted(sites.keys() & group) for group in rule]
            if all(candidates):
                matched = [apis[0] for apis in candidates]
                details = [f"{CANONICAL_NAMES.get(api, api)} tại {sites[api]}" for api in matched]
                return [f"Ghidra tìm thấy trong cùng hàm {caller} các lời gọi " + ", ".join(details) + "."]

    calls = {name.casefold() for name in (ghidra or {}).get("external_calls", []) if isinstance(name, str)}
    launches = calls & LAUNCH_APIS
    if not launches:
        return []
    if calls & DOWNLOAD_APIS:
        return [DOWNLOAD_LAUNCH_INDICATOR]
    if calls & DEBUG_APIS and calls & HTTP_APIS:
        return [DEBUG_NETWORK_LAUNCH_INDICATOR]
    return []


def warning_reasons(result):
    if result["signature"]:
        return []
    indicators = result["indicators"] + result.get("ghidra_indicators", [])
    indicators.extend(item["detail"] for _, item in yara_findings(result))
    indicators.extend(item["detail"] for item in (result.get("installer") or {}).get("findings", []))
    indicators.extend(detail for _, detail in zip_ghidra_warnings(result))
    indicators.extend(detail for _, detail in zip_apk_warnings(result))
    indicators.extend((result.get("apk") or {}).get("warnings", []))
    indicators.extend((result.get("python") or {}).get("warnings", []))
    return [PLAIN_INDICATORS.get(indicator, indicator) for indicator in indicators]


def yara_findings(result):
    yara = result.get("yara") or {}
    for source, scan in ((YARA_SOURCE, yara), (FORGE_SOURCE, yara.get("forge") or {})):
        for finding in scan.get("findings", []):
            yield source, finding


def zip_ghidra_warnings(result):
    return [
        (entry["member_index"], f"Tệp thứ {entry['member_index']} trong ZIP — {indicator}")
        for entry in result.get("zip_ghidra", [])
        for indicator in entry.get("indicators", [])
    ]


def zip_apk_warnings(result):
    return [
        (entry["member_index"], warning)
        for entry in (result.get("zip_apk") or {}).get("files", [])
        for warning in entry["apk"].get("warnings", [])
    ]


def zip_member_location(result, index):
    members = result.get("zip_members", [])
    if 0 < index <= len(members) and members[index - 1].get("android_apk"):
        apk_number = sum(member.get("android_apk", False) for member in members[:index])
        return f"APK thứ {apk_number} trong ZIP"
    return f"Tệp thứ {index} trong ZIP"


def format_zip_member_detail(result, index, detail):
    if index:
        # Saved reports can still contain the original index across all archive entries.
        return detail.replace(f"Tệp thứ {index} trong ZIP", zip_member_location(result, index))
    return detail


def zip_known_signature(result):
    for member in result.get("zip_members", []):
        signature = member.get("signature")
        if signature and not signature["simulated"]:
            return signature
    return None


def installer_signature_match(result):
    for index, member in enumerate((result.get("installer") or {}).get("members", []), 1):
        signature = member.get("signature")
        if signature and not signature["simulated"]:
            return index, signature
    return None


def installer_finding_context(result, finding):
    if finding.get("rule") != KEYBOARD_HTTP_RULE or finding["label"] != YARA_SOURCE:
        return ""
    member = result["installer"]["members"][finding["installer_member_index"] - 1]
    context = member.get("pe_context") or {}
    forge = member.get("forge")
    parts = ["YARA cảnh báo khi cùng thấy các hàm xử lý đầu vào và gửi yêu cầu web."]
    if forge == []:
        parts.append("Forge Core dùng bộ quy tắc khác, đã quét xong chính DLL này và chưa có quy tắc khớp.")
    elif forge is None:
        parts.append("Chưa có kết quả Forge Core đầy đủ cho DLL này.")
    else:
        parts.append("Forge Core cũng có quy tắc khớp với DLL này.")
    cef = context.get("role") == "cef"
    if cef:
        parts.append("Các hàm khởi tạo và tạo trình duyệt phù hợp với thư viện Chromium Embedded Framework. Nhập liệu và tải trang là chức năng thông thường của thành phần này.")
    package = result.get("authenticode") or {}
    if package.get("status") == "valid":
        publisher = package.get("publisher", "").rstrip(".") or "nhà phát hành"
        parts.append(f"Chữ ký của bộ cài do {publisher} ký đã được xác minh.")
    child = context.get("authenticode") or {}
    if child.get("status") == "unsigned":
        parts.append("DLL không có chữ ký nhúng riêng.")
    elif child.get("status") == "valid":
        publisher = child.get("publisher", "").rstrip(".") or "nhà phát hành"
        parts.append(f"Đã xác minh chữ ký riêng của DLL do {publisher} ký.")
    elif child.get("status") == "bad_digest":
        parts.append("Dữ liệu DLL không khớp chữ ký riêng.")
    elif child:
        parts.append("Chưa xác minh được chữ ký riêng của DLL.")
    if (cef and forge == [] and member.get("yara") == [KEYBOARD_HTTP_RULE]
            and "signature" in member and member["signature"] is None
            and child.get("status") != "bad_digest"
            and (package.get("status") == "valid" or child.get("status") == "valid")
            and (result.get("antivirus") or {}).get("status") == "clear"):
        parts.append("Với các bằng chứng này, cảnh báo YARA có thể là báo nhầm.")
    return " ".join(parts)


def focused_ghidra_detail(ghidra):
    count = ghidra["focused_functions"]
    context = f"Nạp {ghidra['image_bytes'] / MIB:.1f} MB vùng PE."
    if count == 1:
        context += " Đọc 1 hàm tại điểm vào."
    elif count:
        context += f" Đọc {count} hàm từ điểm vào và các lời gọi liên quan."
    else:
        context += " Đọc bảng hàm nhập, chưa đọc được mã từ điểm vào."
    if extra := ghidra["overlay_bytes"]:
        context += f" Có {extra / MIB:.1f} MB phần đuôi ngoài vùng PE."
    return context


def observations(pe, ghidra, signature):
    items = [{"id": "SHA", "label": "Đối chiếu SHA-256", "detail": "Tệp không khớp danh sách chữ ký hiện tại."}]
    apk = pe.get("apk") or {}
    python = pe.get("python") or {}
    if signature:
        items[0]["detail"] = signature["description"]
    if apk and apk["status"] != "skipped":
        items.append({"id": "ANDROID", "label": APK_SOURCE, "detail": apk.get("fact", apk["detail"])})
    if python:
        detail = " ".join(filter(None, (python["detail"], python.get("capability"))))
        items.append({"id": "PYTHON", "label": PYTHON_SOURCE, "detail": detail})
    elif language := pe.get("source_language"):
        items.append({"id": "SCRIPT", "label": "Phạm vi kiểm tra script", "detail": f"Tệp được quét bằng các bộ dò chung. Chưa đọc sâu mã {language}."})
    if inner_signature := zip_known_signature(pe):
        index = next(index for index, member in enumerate(pe["zip_members"], 1) if member.get("signature") == inner_signature)
        items.append({
            "id": "ZIP_SHA", "label": "Chữ ký SHA-256 trong ZIP",
            "detail": "Một tệp bên trong ZIP khớp dấu vân tay mẫu đã biết. " + inner_signature["description"],
            "zip_member_index": index,
        })
    if installer := pe.get("installer"):
        items.append({"id": "INSTALLER", "label": "Quét tệp trong bộ cài", "detail": installer["detail"]})
        if match := installer_signature_match(pe):
            index, inner_signature = match
            items.append({
                "id": "INSTALLER_SHA", "label": "SHA-256 trong bộ cài",
                "detail": f"Tệp thứ {index} trong bộ cài. {inner_signature['description']}",
                "installer_member_index": index,
            })
    if ghidra:
        scope = " Ghidra cũng dò các lời gọi thư viện qua một số hàm liên quan." if "external_calls" in ghidra else ""
        if "import_call_sites" in ghidra:
            scope += " Đã tra thêm vị trí gọi các hàm Windows đã chọn trong phần mã nhận diện được."
        if ghidra.get("import_call_search_limited"):
            scope += " Việc tra vị trí gọi chỉ hoàn tất một phần."
        location = "Đã phân tích tệp Windows bên trong ZIP. " if pe.get("ghidra_member") else ""
        detail = f"{location}Đã đọc bảng import và lời gọi trực tiếp trong hàm được chọn ({ghidra['focus_basis'] or 'không xác định'}).{scope}"
        if "focused_functions" in ghidra:
            detail = focused_ghidra_detail(ghidra) + scope
        elif ghidra.get("analysis_timed_out"):
            detail += " Tự động phân tích đã hết thời gian."
        items.append({
            "id": "GHIDRA", "label": "Dữ liệu từ Ghidra qua MCP",
            "detail": detail,
        })
    elif pe.get("bits"):
        detail = "Đã đọc điểm vào và quyền vùng PE. Chưa đọc bảng hàm." if pe.get("pe_state") == "headers" else "Đã đọc PE. Chưa có dữ liệu lời gọi từ Ghidra."
        items.append({"id": "PE", "label": "Phân tích cấu trúc PE", "detail": detail})
    elif reports := pe.get("zip_ghidra"):
        checked = sum(item["status"] == "completed" for item in reports)
        if checked:
            items.append({
                "id": "GHIDRA", "label": "Dữ liệu từ Ghidra qua MCP",
                "detail": f"Đã đọc mã của {checked}/{pe['zip_pe_count']} tệp Windows bên trong ZIP. Mỗi nhận xét gắn với số thứ tự của tệp đã đọc.",
            })

    calls = {name.casefold() for name in (ghidra or {}).get("calls", []) if isinstance(name, str)}
    external_calls = {name.casefold() for name in (ghidra or {}).get("external_calls", []) if isinstance(name, str)}
    located_at = {}
    for api, _, address in import_call_sites(ghidra):
        located_at.setdefault(api, address)
    imports = set(pe["api_names"])
    from_ghidra = {
        record["name"].casefold() for record in (ghidra or {}).get("imports", [])
        if isinstance(record.get("name"), str)
    }
    observed_calls = calls | external_calls | located_at.keys()
    for key in sorted((observed_calls | imports | from_ghidra) & MONITORED_APIS, key=lambda value: (value not in observed_calls, value)):
        api = CANONICAL_NAMES[key]
        where = "Khai báo trong bảng import"
        if key in calls:
            where = "Lời gọi trực tiếp trong hàm Ghidra đã phân tích"
        elif key in external_calls:
            where = "Lời gọi thư viện trong phần mã Ghidra đã đọc"
        elif key in located_at:
            where = f"Lời gọi Ghidra nhận diện tại {located_at[key]}"
        if pe.get("ghidra_member"):
            where += " trong tệp bên trong ZIP"
        items.append({"id": api, "label": f"{api} · {where}", "detail": f"Có thể {API_BEHAVIORS[api]}."})
    flags = [{"detail": indicator, "label": "Cấu trúc tệp"} for indicator in pe["indicators"]]
    flags.extend({"detail": indicator, "label": "Ghidra qua MCP"} for indicator in pe.get("ghidra_indicators", []))
    for source, finding in yara_findings(pe):
        flag = {"detail": finding["detail"], "label": source}
        if member_index := finding.get("zip_member_index"):
            location = zip_member_location(pe, member_index)
            flag.update(detail=f"{location}. {finding['detail']}", zip_member_index=member_index)
        flags.append(flag)
    flags.extend({"detail": warning, "label": APK_SOURCE} for warning in apk.get("warnings", []))
    flags.extend({"detail": f"{zip_member_location(pe, index)}. {warning}", "label": APK_SOURCE, "zip_member_index": index}
                 for index, warning in zip_apk_warnings(pe))
    flags.extend({"detail": warning, "label": PYTHON_SOURCE} for warning in python.get("warnings", []))
    for finding in (pe.get("installer") or {}).get("findings", []):
        detail = installer_finding_context(pe, finding)
        flags.append({**finding, "installer_context": detail} if detail else finding)
    for index, flag in enumerate(flags, 1):
        items.append({"id": f"FLAG{index}", **flag})
    for index, (member_index, detail) in enumerate(zip_ghidra_warnings(pe), len(flags) + 1):
        items.append({
            "id": f"FLAG{index}", "label": "Ghidra qua MCP", "detail": detail,
            "zip_member_index": member_index,
        })
    return items
