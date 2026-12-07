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


def ghidra_indicators(ghidra):
    calls = {name.casefold() for name in (ghidra or {}).get("external_calls", []) if isinstance(name, str)}
    launches = calls & {"createprocessa", "createprocessw", "shellexecuteexa", "shellexecuteexw"}
    if not launches:
        return []
    if calls & {"urldownloadtofilea", "urldownloadtofilew"}:
        return [DOWNLOAD_LAUNCH_INDICATOR]
    if calls & {"isdebuggerpresent", "checkremotedebuggerpresent"} and calls & {
        "winhttpsendrequest", "internetopenurla", "internetopenurlw",
    }:
        return [DEBUG_NETWORK_LAUNCH_INDICATOR]
    return []


def warning_reasons(result):
    if result["signature"]:
        return []
    return [PLAIN_INDICATORS.get(indicator, indicator) for indicator in result["indicators"] + result.get("ghidra_indicators", [])]


def observations(pe, ghidra, signature):
    items = [{"id": "SHA", "label": "Đối chiếu SHA-256", "detail": "Tệp không khớp danh sách chữ ký hiện tại."}]
    if signature:
        items[0]["detail"] = signature["description"]
    if ghidra:
        scope = " Ghidra cũng dò các lời gọi thư viện qua một số hàm liên quan." if "external_calls" in ghidra else ""
        items.append({
            "id": "GHIDRA", "label": "Dữ liệu từ Ghidra qua MCP",
            "detail": f"Đã đọc bảng import và lời gọi trực tiếp trong hàm được chọn ({ghidra['focus_basis'] or 'không xác định'}).{scope}",
        })
    elif pe.get("bits"):
        detail = "Đã đọc điểm vào và quyền vùng PE. Chưa đọc bảng hàm." if pe.get("pe_state") == "headers" else "Đã đọc PE. Chưa có dữ liệu lời gọi từ Ghidra."
        items.append({"id": "PE", "label": "Phân tích cấu trúc PE", "detail": detail})

    calls = {name.casefold() for name in (ghidra or {}).get("calls", []) if isinstance(name, str)}
    external_calls = {name.casefold() for name in (ghidra or {}).get("external_calls", []) if isinstance(name, str)}
    imports = set(pe["api_names"])
    from_ghidra = {
        record["name"].casefold() for record in (ghidra or {}).get("imports", [])
        if isinstance(record.get("name"), str)
    }
    observed_calls = calls | external_calls
    for key in sorted((observed_calls | imports | from_ghidra) & MONITORED_APIS, key=lambda value: (value not in observed_calls, value)):
        api = CANONICAL_NAMES[key]
        where = "Khai báo trong bảng import"
        if key in calls:
            where = "Lời gọi trực tiếp trong hàm Ghidra đã phân tích"
        elif key in external_calls:
            where = "Lời gọi thư viện trong phần mã Ghidra đã đọc"
        items.append({"id": api, "label": f"{api} · {where}", "detail": f"Có thể {API_BEHAVIORS[api]}."})
    flags = [(indicator, "Cấu trúc tệp") for indicator in pe["indicators"]]
    flags.extend((indicator, "Ghidra qua MCP") for indicator in pe.get("ghidra_indicators", []))
    for index, (indicator, source) in enumerate(flags, 1):
        items.append({"id": f"FLAG{index}", "label": source, "detail": indicator})
    return items
