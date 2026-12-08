from io import BytesIO
import json
from pathlib import Path
import re
from struct import Struct, error as StructError, unpack_from
import sys
from xml.etree.ElementTree import ParseError, fromstring
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
from zlib import error as InflateError

from apkInspector.axml import get_manifest

from scan_limits import MIB
from zip_profile import BoundedZipReader


APK_SOURCE = "Phân tích APK Android"
APK_SCAN_SECONDS = 10
MAX_MANIFEST_BYTES = 256 * 1024
MAX_DEX_FILES = 8
MAX_DEX_FILE_BYTES = 16 * MIB
MAX_DEX_TOTAL_BYTES = 32 * MIB
ANDROID = "{http://schemas.android.com/apk/res/android}"
PERMISSION_PREFIX = "android.permission."
MANIFEST = "AndroidManifest.xml"
DEX_FILENAME = re.compile(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex")
METHOD_ID = Struct("<HHI")
READ_ERRORS = (BadZipFile, OSError, EOFError, InflateError, RuntimeError, ValueError, NotImplementedError)
API_REFERENCES = {
    b"Landroid/telephony/SmsManager;": {
        b"sendTextMessage": "SmsManager.sendTextMessage",
        b"sendMultipartTextMessage": "SmsManager.sendMultipartTextMessage",
    },
    b"Landroid/content/pm/PackageInstaller$Session;": {b"commit": "PackageInstaller.Session.commit"},
    b"Landroid/view/accessibility/AccessibilityNodeInfo;": {b"performAction": "AccessibilityNodeInfo.performAction"},
    b"Ldalvik/system/DexClassLoader;": {b"<init>": "DexClassLoader"},
    b"Ldalvik/system/InMemoryDexClassLoader;": {b"<init>": "InMemoryDexClassLoader"},
    b"Ljava/lang/Runtime;": {b"exec": "Runtime.exec"},
    b"Ljava/lang/ProcessBuilder;": {b"start": "ProcessBuilder.start"},
    b"Ljava/net/URL;": {b"openConnection": "URL.openConnection"},
}
PERMISSION_GROUPS = {
    "Internet": {"INTERNET"},
    "đọc hoặc ghi bộ nhớ dùng chung": {"READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO"},
    "nhận thông báo khi máy khởi động": {"RECEIVE_BOOT_COMPLETED"},
    "đọc hoặc gửi SMS": {"READ_SMS", "RECEIVE_SMS", "SEND_SMS"},
    "vị trí": {"ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"},
    "máy ảnh hoặc micro": {"CAMERA", "RECORD_AUDIO"},
    "danh bạ": {"READ_CONTACTS", "WRITE_CONTACTS"},
    "vẽ đè màn hình": {"SYSTEM_ALERT_WINDOW"},
    "yêu cầu cài ứng dụng khác": {"REQUEST_INSTALL_PACKAGES"},
}
REFERENCE_SUMMARIES = (
    ({"Runtime.exec", "ProcessBuilder.start"}, "Mã DEX tham chiếu chức năng chạy lệnh hệ thống."),
    ({"DexClassLoader", "InMemoryDexClassLoader"}, "Mã DEX tham chiếu chức năng nạp mã Android bổ sung."),
    ({"URL.openConnection"}, "Mã DEX tham chiếu chức năng mở kết nối mạng."),
)


def read_member(archive, entry, limit):
    if (entry.flag_bits & 1 or entry.compress_type not in {ZIP_STORED, ZIP_DEFLATED}
            or max(entry.file_size, entry.compress_size) > limit):
        raise ValueError("APK member exceeds the inspection scope")
    with archive.open(entry) as member:
        data = member.read(entry.file_size + 1)
    if len(data) != entry.file_size:
        raise ValueError("APK member size differs from its directory entry")
    return data


def manifest_metadata(data):
    if data[:4] != b"\x03\x00\x08\x00":
        raise ValueError("Expected a compiled Android manifest")
    xml = get_manifest(BytesIO(data))
    if len(xml) > 2 * MIB or "<!" in xml:
        raise ValueError("Decoded manifest exceeds the inspection scope")
    root = fromstring(xml)
    package = root.get("package", "")
    if root.tag != "manifest" or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,254}", package):
        raise ValueError("Missing Android manifest package")
    permissions = sorted({
        value for node in root if node.tag in {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}
        if (value := node.get(ANDROID + "name")) and re.fullmatch(r"[A-Za-z0-9_.]{1,200}", value)
    })
    accessibility = any(
        node.get(ANDROID + "permission") == PERMISSION_PREFIX + "BIND_ACCESSIBILITY_SERVICE"
        for node in root.findall("./application/service")
    )
    return package, permissions, accessibility


def dex_references(data):
    # DEX 041 has a different container layout. Report it as unread instead of assuming a legacy header.
    if len(data) < 112 or not re.fullmatch(rb"dex\n(?:035|037|038|039|040)\x00", data[:8]):
        raise ValueError("Unsupported DEX header")
    if unpack_from("<III", data, 32) != (len(data), 112, 0x12345678):
        raise ValueError("Invalid DEX size or byte order")

    def table(field, item_size, max_count):
        count, offset = unpack_from("<II", data, field)
        if count > max_count or (count and (offset < 112 or offset + count * item_size > len(data))):
            raise ValueError("DEX table is outside the inspection scope")
        return count, offset

    strings, string_start = table(56, 4, 250_000)
    types, type_start = table(64, 4, 65_535)
    methods, method_start = table(88, METHOD_ID.size, 65_536)
    data_start = unpack_from("<I", data, 108)[0]

    def ascii_string(index):
        if index >= strings:
            raise ValueError("Invalid DEX string reference")
        offset = unpack_from("<I", data, string_start + 4 * index)[0]
        if not max(data_start, 112) <= offset < len(data):
            raise ValueError("Invalid DEX string offset")
        for pos in range(offset, min(len(data), offset + 5)):
            if data[pos] < 128:
                end = data.find(b"\0", pos + 1, pos + 129)
                return data[pos + 1:end] if end >= 0 else b""
        raise ValueError("Invalid DEX string length")

    owners = {}
    for index in range(types):
        string_index = unpack_from("<I", data, type_start + 4 * index)[0]
        if references := API_REFERENCES.get(ascii_string(string_index)):
            owners[index] = references
    found = set()
    method_table = memoryview(data)[method_start:method_start + methods * METHOD_ID.size]
    for class_index, _, name_index in METHOD_ID.iter_unpack(method_table):
        if class_index >= types or name_index >= strings:
            raise ValueError("Invalid DEX method reference")
        if (names := owners.get(class_index)) and (reference := names.get(ascii_string(name_index))):
            found.add(reference)
    return found


def android_findings(permissions, accessibility, references):
    if any(name.startswith("SmsManager.") for name in references) and PERMISSION_PREFIX + "SEND_SMS" in permissions:
        yield "APK khai báo quyền gửi SMS và mã DEX tham chiếu chức năng gửi SMS. Chưa quan sát tin nhắn nào được gửi."
    if "PackageInstaller.Session.commit" in references and PERMISSION_PREFIX + "REQUEST_INSTALL_PACKAGES" in permissions:
        yield "APK khai báo quyền yêu cầu cài ứng dụng khác và mã DEX tham chiếu chức năng hoàn tất cài đặt. Chưa thấy ứng dụng nào được cài."
    if "AccessibilityNodeInfo.performAction" in references and accessibility:
        yield "APK khai báo dịch vụ trợ năng và mã DEX tham chiếu chức năng thao tác trên giao diện. Cần xác minh mục đích của chức năng này."


def inspect_apk(path):
    with path.open("rb") as source:
        bounded = BoundedZipReader(source)
        with ZipFile(bounded) as archive:
            bounded.remaining = None
            return inspect_apk_entries(archive)


def inspect_apk_entries(archive):
    package = None
    permissions = []
    accessibility = False
    references = set()
    checked = []
    remaining = MAX_DEX_TOTAL_BYTES
    entries = archive.infolist()
    manifests = [entry for entry in entries if entry.filename == MANIFEST]
    dex_entries = [entry for entry in entries if DEX_FILENAME.fullmatch(entry.filename)]
    native_count = sum(entry.filename.startswith("lib/") and entry.filename.endswith(".so") for entry in entries)
    if len(manifests) == 1:
        try:
            package, permissions, accessibility = manifest_metadata(read_member(archive, manifests[0], MAX_MANIFEST_BYTES))
        except (*READ_ERRORS, ParseError, StructError, IndexError, KeyError, AttributeError):
            pass
    # A duplicate filename makes its contents ambiguous to an APK reader.
    if len({entry.filename for entry in dex_entries}) == len(dex_entries):
        for entry in dex_entries[:MAX_DEX_FILES]:
            size = max(entry.file_size, entry.compress_size)
            if size > min(remaining, MAX_DEX_FILE_BYTES):
                continue
            remaining -= size
            try:
                references.update(dex_references(read_member(archive, entry, MAX_DEX_FILE_BYTES)))
            except (*READ_ERRORS, StructError):
                continue
            checked.append(entry.filename)

    declared = {name.removeprefix(PERMISSION_PREFIX) for name in permissions if name.startswith(PERMISSION_PREFIX)}
    groups = [label for label, names in PERMISSION_GROUPS.items() if names & declared]
    groups_text = ", ".join(groups[:5])
    warnings = list(android_findings(permissions, accessibility, references))
    complete = bool(package and checked and len(checked) == len(dex_entries))
    detail = f"Đã đọc {len(permissions)} quyền khai báo" if package else "Chưa đọc được bảng quyền"
    detail += f" và tra tham chiếu trong {len(checked)}/{len(dex_entries)} tệp mã DEX."
    if complete and not warnings:
        detail += " Chưa khớp quy tắc cảnh báo APK."
    if native_count:
        detail += f" Có {native_count} thư viện mã gốc (.so) ngoài phạm vi bước APK."
    if not dex_entries:
        detail += " Gói này không có tệp mã DEX ở thư mục gốc."
    fact = detail
    if groups_text:
        fact += f" Nhóm quyền khai báo gồm {groups_text}."
    capabilities = [description for names, description in REFERENCE_SUMMARIES if names & references]
    capability = next(iter(warnings or capabilities), None)
    if capabilities:
        fact += " " + " ".join(capabilities)
    if references:
        fact += f" Bảng tham chiếu có {', '.join(sorted(references))}."
    return {
        "status": "suspicious" if warnings else "completed" if complete else "partial",
        "incomplete": not complete or bool(native_count), "detail": detail, "fact": fact,
        "package": package, "permissions": permissions, "permission_groups": groups, "accessibility": accessibility,
        "dex_files": checked, "dex_total": len(dex_entries), "references": sorted(references),
        "native_count": native_count, "warnings": warnings, "capability": capability,
    }


if __name__ == "__main__":
    if sys.platform == "linux":
        import resource

        memory = 192 * MIB
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    print(json.dumps(inspect_apk(Path(sys.argv[1]))))
