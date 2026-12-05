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
    "InternetOpenUrlW": "truy cập một địa chỉ mạng",
    "WinHttpSendRequest": "gửi yêu cầu qua mạng",
    "WSAConnect": "mở kết nối mạng",
    "CryptEncrypt": "mã hóa dữ liệu",
    "BCryptEncrypt": "mã hóa dữ liệu",
    "WriteProcessMemory": "sửa dữ liệu trong bộ nhớ của một chương trình",
    "CreateRemoteThread": "yêu cầu một chương trình khác chạy thêm lệnh",
}
CANONICAL_NAMES = {name.casefold(): name for name in API_BEHAVIORS}
MONITORED_APIS = frozenset(CANONICAL_NAMES)

PROCESS_INDICATOR = "Cùng khai báo WriteProcessMemory và CreateRemoteThread. Cần kiểm tra cách chúng được dùng."
SECTION_INDICATOR = "Có vùng trong tệp vừa cho phép ghi, vừa cho phép thực thi."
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


def warning_reasons(result):
    if result["signature"]:
        return []
    return [PLAIN_INDICATORS.get(indicator, indicator) for indicator in result["indicators"]]


def observations(pe, ghidra, signature):
    items = [{"id": "SHA", "label": "Đối chiếu SHA-256", "detail": "Tệp không khớp danh sách chữ ký hiện tại."}]
    if signature:
        items[0]["detail"] = signature["description"]
    if ghidra:
        items.append({
            "id": "GHIDRA", "label": "Dữ liệu từ Ghidra qua MCP",
            "detail": f"Đã đọc bảng import và lời gọi trực tiếp trong hàm được chọn ({ghidra['focus_basis'] or 'không xác định'}).",
        })
    elif pe.get("bits"):
        detail = "Đã đọc điểm vào và quyền vùng PE. Chưa đọc bảng hàm." if pe.get("pe_state") == "headers" else "Đã đọc PE. Chưa có dữ liệu lời gọi từ Ghidra."
        items.append({"id": "PE", "label": "Phân tích cấu trúc PE", "detail": detail})

    calls = {name.casefold() for name in (ghidra or {}).get("calls", []) if isinstance(name, str)}
    imports = set(pe["api_names"])
    from_ghidra = {
        record["name"].casefold() for record in (ghidra or {}).get("imports", [])
        if isinstance(record.get("name"), str)
    }
    for key in sorted((calls | imports | from_ghidra) & MONITORED_APIS, key=lambda value: (value not in calls, value)):
        api = CANONICAL_NAMES[key]
        where = "Lời gọi trực tiếp trong hàm Ghidra đã phân tích" if key in calls else "Khai báo trong bảng import"
        items.append({"id": api, "label": f"{api} · {where}", "detail": f"Có thể {API_BEHAVIORS[api]}."})
    for index, indicator in enumerate(pe["indicators"], 1):
        items.append({"id": f"FLAG{index}", "label": "Dấu hiệu cần xem xét", "detail": indicator})
    return items
