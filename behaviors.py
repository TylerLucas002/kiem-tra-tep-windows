API_BEHAVIORS = {
    "GetSystemMetrics": "đọc thông tin về màn hình hoặc cấu hình hệ thống",
    "GetComputerNameW": "đọc tên máy tính",
    "GetUserNameW": "đọc tên người dùng Windows",
    "CreateFileW": "mở hoặc tạo tệp",
    "ReadFile": "đọc dữ liệu từ tệp hoặc thiết bị",
    "WriteFile": "ghi dữ liệu vào tệp hoặc thiết bị",
    "DeleteFileW": "xóa tệp",
    "RegSetValueExW": "thay đổi một giá trị Registry",
    "CreateProcessW": "khởi tạo một tiến trình khác",
    "InternetOpenUrlW": "truy cập một địa chỉ mạng",
    "WinHttpSendRequest": "gửi yêu cầu HTTP",
    "WSAConnect": "mở kết nối mạng",
    "CryptEncrypt": "mã hóa dữ liệu",
    "BCryptEncrypt": "mã hóa dữ liệu",
    "WriteProcessMemory": "ghi vùng nhớ của một tiến trình",
    "CreateRemoteThread": "tạo luồng trong một tiến trình khác",
}
CANONICAL_NAMES = {name.casefold(): name for name in API_BEHAVIORS}
MONITORED_APIS = frozenset(CANONICAL_NAMES)


def observations(pe, ghidra, signature):
    items = [{"id": "SHA", "label": "Đối chiếu SHA-256", "detail": "Tệp không khớp danh sách chữ ký hiện tại."}]
    if signature:
        items[0]["detail"] = signature["description"]
    if ghidra:
        items.append({
            "id": "GHIDRA", "label": "Dữ liệu từ Ghidra qua MCP",
            "detail": f"Đã đọc bảng import và lời gọi trực tiếp trong hàm được chọn ({ghidra['focus_basis'] or 'không xác định'}).",
        })
    else:
        items.append({"id": "PE", "label": "Phân tích cấu trúc PE", "detail": "Đã đọc PE. Chưa có dữ liệu lời gọi từ Ghidra."})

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
