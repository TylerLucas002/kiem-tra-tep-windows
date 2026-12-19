from io import BytesIO
import json
from pathlib import Path
import re
from struct import error as StructError, pack
import sys
from time import monotonic
from xml.etree.ElementTree import ParseError, fromstring
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
from zlib import error as InflateError

from apkInspector.axml import get_manifest
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from scanners.android.dex_click import clicked_label, reset_message, reverse_click
from scanners.android.dex_exec import (
    DexIndex, FOG_BODY_HASH, FOG_OWNER, MAX_CALL_SITES, METHOD_ID, describe_exec_site, scan_exec_sites,
    scan_sensitive_calls,
)
from core.scan_limits import MIB
from scanners.archives.zip_profile import BoundedZipReader


APK_SOURCE = "Phân tích APK Android"
APK_SCAN_SECONDS = 10
MAX_MANIFEST_BYTES = 256 * 1024
MAX_DEX_FILES = 8
MAX_DEX_FILE_BYTES = 16 * MIB
MAX_DEX_TOTAL_BYTES = 32 * MIB
MAX_NATIVE_FILES = 8
MAX_NATIVE_FILE_BYTES = 4 * MIB
MAX_NATIVE_TOTAL_BYTES = 16 * MIB
NATIVE_SECONDS = 2
NATIVE_IMPORTS = {"ptrace", "process_vm_writev", "dlopen", "dlsym", "execve", "system", "posix_spawn"}
ANDROID = "{http://schemas.android.com/apk/res/android}"
PERMISSION_PREFIX = "android.permission."
INSTALL_PERMISSION = PERMISSION_PREFIX + "REQUEST_INSTALL_PACKAGES"
INSTALL_COMMIT = "PackageInstaller.Session.commit"
# SHA-256 of the versioned APK served by the project's official release page.
APP_STORE_RELEASES = {
    "dac55a0d17b1edf7e7286b48cfbd70c7c52fbb32a00af062c68830a437c47959": (
        "org.fdroid.fdroid", "F-Droid 2.0.3", "https://f-droid.org/en/packages/org.fdroid.fdroid/",
    ),
}
MANIFEST = "AndroidManifest.xml"
DEX_FILENAME = re.compile(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex")
OVERLAY_METADATA = {MANIFEST, "resources.arsc", "stamp-cert-sha256", "META-INF/MANIFEST.MF"}
OVERLAY_SIGNATURE = re.compile(r"META-INF/[A-Za-z0-9_-]+\.(?:SF|RSA|DSA|EC)")
OVERLAY_RESOURCE = re.compile(r"res/(?!raw(?:-|/))(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:xml|png|webp|jpe?g|gif|ttf|otf)")
READ_ERRORS = (BadZipFile, OSError, EOFError, InflateError, RuntimeError, ValueError, NotImplementedError)
API_REFERENCES = {
    b"Landroid/telephony/SmsManager;": {
        b"sendTextMessage": "SmsManager.sendTextMessage",
        b"sendMultipartTextMessage": "SmsManager.sendMultipartTextMessage",
        b"sendDataMessage": "SmsManager.sendDataMessage",
    },
    b"Landroid/content/pm/PackageInstaller$Session;": {b"commit": INSTALL_COMMIT},
    b"Landroid/view/accessibility/AccessibilityNodeInfo;": {b"performAction": "AccessibilityNodeInfo.performAction"},
    b"Landroid/accessibilityservice/AccessibilityService;": {b"performGlobalAction": "AccessibilityService.performGlobalAction"},
    b"Landroid/app/admin/DevicePolicyManager;": {b"wipeData": "DevicePolicyManager.wipeData", b"wipeDevice": "DevicePolicyManager.wipeDevice"},
    b"Ldalvik/system/DexClassLoader;": {b"<init>": "DexClassLoader"},
    b"Ldalvik/system/InMemoryDexClassLoader;": {b"<init>": "InMemoryDexClassLoader"},
    b"Ljava/lang/Runtime;": {b"exec": "Runtime.exec"},
    b"Ljava/lang/ProcessBuilder;": {b"start": "ProcessBuilder.start"},
    b"Ljava/net/URL;": {b"openConnection": "URL.openConnection"},
}
SMS_APIS = set(API_REFERENCES[b"Landroid/telephony/SmsManager;"].values())
ACCESSIBILITY_APIS = {"AccessibilityNodeInfo.performAction", "AccessibilityService.performGlobalAction"}
DEVICE_WIPE_APIS = {"DevicePolicyManager.wipeData", "DevicePolicyManager.wipeDevice"}
SENSITIVE_APIS = SMS_APIS | ACCESSIBILITY_APIS | DEVICE_WIPE_APIS | {INSTALL_COMMIT}
BACKGROUND_MONITORING_PERMISSIONS = frozenset(
    PERMISSION_PREFIX + name for name in (
        "INTERNET", "RECEIVE_BOOT_COMPLETED", "READ_SMS", "READ_CALL_LOG", "RECORD_AUDIO",
    )
)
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


def native_features(data):
    elf = ELFFile(BytesIO(data))
    if elf["e_type"] != "ET_DYN" or elf.num_segments() > 128 or elf.num_sections() > 512:
        raise ValueError("Unsupported Android ELF layout")
    loads = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
    if not loads or any(segment["p_offset"] + segment["p_filesz"] > len(data) for segment in loads):
        raise ValueError("Incomplete Android ELF load table")
    symbols = elf.get_section_by_name(".dynsym")
    if not isinstance(symbols, SymbolTableSection) or symbols.num_symbols() > 25_000:
        raise ValueError("Android ELF dynamic symbols not within inspection scope")
    imports = {
        symbol.name for symbol in symbols.iter_symbols()
        if symbol["st_shndx"] == "SHN_UNDEF" and symbol.name in NATIVE_IMPORTS
    }
    findings = []
    if {"ptrace", "process_vm_writev"} <= imports:
        findings.append("Bảng hàm ELF có ptrace và process_vm_writev, hỗ trợ theo dõi và ghi bộ nhớ tiến trình khác.")
    if any(segment["p_filesz"] and segment["p_flags"] & 3 == 3 for segment in loads):
        findings.append("Bảng vùng ELF có vùng chứa dữ liệu vừa được phép ghi vừa được phép chạy mã.")
    return sorted(imports), findings


def inspect_native_libraries(archive, entries):
    files = []
    warnings = []
    remaining = MAX_NATIVE_TOTAL_BYTES
    deadline = monotonic() + NATIVE_SECONDS
    if len({entry.filename for entry in entries}) != len(entries):
        return files, warnings
    for index, entry in enumerate(entries[:MAX_NATIVE_FILES], 1):
        if monotonic() >= deadline:
            break
        size = max(entry.file_size, entry.compress_size)
        if size > min(remaining, MAX_NATIVE_FILE_BYTES):
            continue
        remaining -= size
        try:
            imports, findings = native_features(read_member(archive, entry, MAX_NATIVE_FILE_BYTES))
        except (*READ_ERRORS, ELFError, StructError, IndexError, KeyError, TypeError):
            continue
        name = "".join(ch for ch in entry.filename if ch.isprintable())[:160]
        files.append({"index": index, "name": name, "imports": imports, "findings": findings})
        warnings.extend(f"Thư viện .so thứ {index}. {detail} Chưa quan sát khi chạy." for detail in findings)
    return files, warnings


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
    return package, permissions, accessibility, overlay_target(root)


def overlay_target(root):
    overlays = root.findall("overlay")
    apps = root.findall("application")
    if len(overlays) != 1 or len(apps) != 1 or any(
        element.tag not in {"uses-sdk", "overlay", "application"} for element in root
    ):
        return None
    app = apps[0]
    target = overlays[0].get(ANDROID + "targetPackage", "")
    if (
        len(app) == len(overlays[0]) == 0 and app.get(ANDROID + "hasCode") == "false"
        and app.attrib.keys() <= {ANDROID + attr for attr in ("hasCode", "label", "extractNativeLibs")}
        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,254}", target)
    ):
        return target
    return None


def resource_overlay_layout(entries):
    files = [entry for entry in entries if not entry.is_dir()]
    names = [entry.filename for entry in files]
    if "resources.arsc" not in names or len(names) != len(set(names)):
        return False
    if any(entry.flag_bits & 1 for entry in files):
        return False
    return all(
        all(part not in {".", ".."} for part in name.split("/"))
        and (name in OVERLAY_METADATA or OVERLAY_SIGNATURE.fullmatch(name) or OVERLAY_RESOURCE.fullmatch(name))
        for name in names
    )


def dex_references(data, *, deadline=None):
    dex = DexIndex(data)
    owners = {}
    fog_owner = None
    for index in range(dex.types):
        descriptor = dex.descriptor(index)
        if descriptor == FOG_OWNER:
            fog_owner = index
        if references := API_REFERENCES.get(descriptor):
            owners[index] = references
    found = set()
    exec_ids = []
    monitored = {}
    method_table = memoryview(data)[dex.method_start:dex.method_start + dex.methods * METHOD_ID.size]
    for index, (class_index, _, name_index) in enumerate(METHOD_ID.iter_unpack(method_table)):
        if class_index >= dex.types or name_index >= dex.strings:
            raise ValueError("Invalid DEX method reference")
        if (names := owners.get(class_index)) and (reference := names.get(dex.string(name_index))):
            found.add(reference)
            if reference == "Runtime.exec":
                exec_ids.append(index)
            if reference in SENSITIVE_APIS:
                monitored[index] = reference
    if deadline is None:
        return found
    calls, calls_limited = scan_sensitive_calls(dex, monitored, deadline)
    sites, helper, limited = [], None, False
    if exec_ids or fog_owner is not None:
        try:
            if len(exec_ids) > 32:
                raise ValueError("Too many Runtime.exec references")
            sites, helper, limited = scan_exec_sites(dex, exec_ids, fog_owner, deadline)
        except (TimeoutError, ValueError, StructError):
            limited = True
    tagged = []
    for index, site in enumerate(sites):
        trail = None
        if index < 3:
            try:
                trail = reverse_click(dex, site[4], site[5], deadline)
            except (TimeoutError, ValueError, StructError):
                pass
        tagged.append((site[:4], trail))
    return found, tagged, helper, limited, calls, calls_limited


def android_findings(permissions, accessibility, calls, *, exec_calls=(), reset_from_button=False):
    if calls.keys() & SMS_APIS and PERMISSION_PREFIX + "SEND_SMS" in permissions:
        yield "APK khai báo quyền gửi SMS và có lệnh gọi hàm gửi SMS trong mã DEX. Chưa quan sát tin nhắn nào được gửi."
    if calls.keys() & ACCESSIBILITY_APIS and accessibility:
        yield "APK khai báo dịch vụ trợ năng và có lệnh gọi thao tác giao diện. Cần xác minh mục đích của chức năng này."
    if calls.keys() & DEVICE_WIPE_APIS:
        yield "Mã gọi chức năng quản trị để yêu cầu xóa dữ liệu thiết bị hoặc hồ sơ người dùng. Thao tác này cần quyền phù hợp và chưa được quan sát khi chạy."
    if exec_calls and not reset_from_button and BACKGROUND_MONITORING_PERMISSIONS.issubset(permissions):
        yield (
            "Mã DEX có lời gọi chạy lệnh hệ thống. APK đồng thời yêu cầu quyền truy cập mạng, nhận sự kiện khi máy khởi động, "
            "đọc SMS, đọc lịch sử cuộc gọi và dùng micro. Cần xác minh ứng dụng dùng các quyền này vào việc gì."
        )


def apk_installation_context(apk, digest):
    if INSTALL_PERMISSION not in apk.get("permissions", []) or not apk.get("sensitive_calls", {}).get(INSTALL_COMMIT):
        return None
    capability = "Tệp có chức năng yêu cầu Android cài ứng dụng khác."
    release = APP_STORE_RELEASES.get(digest)
    if release and apk.get("package") == release[0]:
        _, version, source = release
        return {
            "capability": capability,
            "detail": f"SHA-256 khớp bản {version} phát hành chính thức. Cài ứng dụng là chức năng bình thường của kho này.",
            "source": source,
        }
    return {
        "capability": capability,
        "detail": "Web thấy quyền yêu cầu cài ứng dụng và lời gọi xác nhận phiên cài đặt. Đây có thể là chức năng của kho ứng dụng hoặc bộ cài. Chưa xác minh nguồn APK này.",
    }


def inspect_apk(path):
    with path.open("rb") as source:
        bounded = BoundedZipReader(source)
        with ZipFile(bounded) as archive:
            bounded.remaining = None
            return inspect_apk_entries(archive)


def view_children(archive, parent_id):
    layouts = [entry for entry in archive.infolist() if re.fullmatch(r"res/layout(?:-[^/]+)?/[^/]+\.xml", entry.filename)]
    if len(layouts) > 512 or sum(entry.file_size for entry in layouts) > 2 * MIB:
        return {}
    matches = []
    identifier = pack("<I", parent_id)
    for entry in layouts:
        data = read_member(archive, entry, 256 * 1024)
        if identifier not in data:
            continue
        xml = get_manifest(BytesIO(data))
        if len(xml) > 256 * 1024 or "<!" in xml:
            return {}
        for node in fromstring(xml).iter():
            if node.get(ANDROID + "id") != f"@{parent_id}":
                continue
            matches.append({int(value[1:]) for child in node.iter() if (value := child.get(ANDROID + "id", "")) and re.fullmatch(r"@[0-9]+", value)})
    return {parent_id: set.intersection(*matches)} if matches else {}


def declare_activation(archive, trail, decoder_verified):
    if not trail:
        return None
    parent = trail[-1].get("view_id")
    label = None
    if parent is not None:
        try:
            label = clicked_label(trail, view_children(archive, parent), decoder_verified)
        except (*READ_ERRORS, ParseError, StructError, IndexError, KeyError, AttributeError):
            pass
    ordered = [{k: v for k, v in event.items() if k != "labels"} for event in reversed(trail)]
    delay = next((event["delay_ms"] for event in ordered if event.get("delay_ms") is not None), None)
    return {"event": "click", "button": label, "reset_message": reset_message(trail, label, decoder_verified),
            "delay_ms": delay, "chain": ordered}


def inspect_apk_entries(archive):
    package = None
    permissions = []
    accessibility = False
    declared_overlay = None
    references = set()
    checked = []
    remaining = MAX_DEX_TOTAL_BYTES
    deadline = monotonic() + 5
    exec_sites = []
    helpers = []
    exec_limited = False
    sensitive_calls = {}
    calls_limited = False
    entries = archive.infolist()
    manifests = [entry for entry in entries if entry.filename == MANIFEST]
    dex_entries = [entry for entry in entries if DEX_FILENAME.fullmatch(entry.filename)]
    native_entries = [entry for entry in entries if entry.filename.startswith("lib/") and entry.filename.endswith(".so")]
    if len(manifests) == 1:
        try:
            package, permissions, accessibility, declared_overlay = manifest_metadata(
                read_member(archive, manifests[0], MAX_MANIFEST_BYTES),
            )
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
                data = read_member(archive, entry, MAX_DEX_FILE_BYTES)
                found, sites, helper, limited, calls, sensitive_limited = dex_references(data, deadline=deadline)
            except (*READ_ERRORS, StructError):
                continue
            checked.append(entry.filename)
            references.update(found)
            exec_sites.extend((entry.filename, site, trail) for site, trail in sites)
            if helper:
                helpers.append(helper)
            exec_limited |= limited
            calls_limited |= sensitive_limited
            for api, locations in calls.items():
                examples = sensitive_calls.setdefault(api, [])
                examples.extend({"dex": entry.filename, **location} for location in locations[:2 - len(examples)])

    declared = {name.removeprefix(PERMISSION_PREFIX) for name in permissions if name.startswith(PERMISSION_PREFIX)}
    groups = [label for label, names in PERMISSION_GROUPS.items() if names & declared]
    groups_text = ", ".join(groups[:5])
    exec_limited |= len(exec_sites) > MAX_CALL_SITES or len(checked) < len(dex_entries)
    decoder_verified = helpers == [FOG_BODY_HASH]
    exec_details = []
    for name, site, trail in exec_sites[:MAX_CALL_SITES]:
        detail = describe_exec_site(name, site, package, decoder_verified)
        if activation := declare_activation(archive, trail, decoder_verified):
            detail["activation"] = activation
        exec_details.append(detail)
    resets = [site for site in exec_details if site["kind"] == "app_data_reset"]
    reset_from_button = bool(resets) and not exec_limited and all(
        (activation := site.get("activation") or {}).get("button") and activation.get("reset_message")
        for site in resets
    )
    reset_from_button = reset_from_button and len(resets) == len(exec_details)
    warnings = list(android_findings(
        permissions, accessibility, sensitive_calls, exec_calls=exec_details, reset_from_button=reset_from_button,
    ))
    exec_summary = ""
    if "Runtime.exec" in references:
        if exec_details:
            exec_summary = f"Tìm thấy {len(exec_details)} vị trí gọi Runtime.exec trong mã DEX."
            if resets:
                exec_summary += " Nhận diện lệnh yêu cầu Android xóa dữ liệu ứng dụng theo tên gói."
                if reset_from_button:
                    exec_summary += " Lời gọi nằm sau sự kiện bấm nút. Giao diện báo trước việc xóa dữ liệu."
            if any(site["kind"] in {"unclassified", "unresolved"} for site in exec_details):
                exec_summary += " Một số đối số chưa xác định được tác dụng."
        else:
            exec_summary = "Có tham chiếu Runtime.exec. Chưa tìm thấy lời gọi trực tiếp trong phần mã đã đọc."
        if exec_limited:
            exec_summary += " Phần tìm lời gọi chưa hoàn tất."
    if resets and not reset_from_button:
        warnings.insert(0, "Mã gọi Runtime.exec để yêu cầu xóa dữ liệu ứng dụng. Cần xác minh khi nào lệnh được kích hoạt.")
    native_files, native_warnings = inspect_native_libraries(archive, native_entries)
    warnings.extend(native_warnings)
    native_incomplete = len(native_files) < len(native_entries)
    overlay = None
    if declared_overlay and not dex_entries and not native_entries and resource_overlay_layout(entries):
        overlay = declared_overlay
    complete = bool(package and (checked or overlay) and len(checked) == len(dex_entries) and not calls_limited)
    detail = f"Đã đọc {len(permissions)} quyền khai báo" if package else "Chưa đọc được bảng quyền"
    detail += f" và tra tham chiếu trong {len(checked)}/{len(dex_entries)} tệp mã DEX."
    if overlay:
        detail = "Đã đọc khai báo gói cập nhật tài nguyên Android. Gói không có mã DEX hoặc thư viện .so để đọc."
    if complete and not warnings:
        detail += " Chưa khớp quy tắc cảnh báo APK."
    if calls_limited:
        detail += " Chưa tra hết lời gọi nhạy cảm trong DEX."
    if native_entries:
        detail += f" Đã đọc cấu trúc ELF và bảng hàm của {len(native_files)}/{len(native_entries)} thư viện .so."
        if native_incomplete:
            detail += " Một số thư viện vượt phạm vi đọc hoặc không phân tích được."
    if not dex_entries and not overlay:
        detail += " Gói này không có tệp mã DEX ở thư mục gốc."
    fact = detail
    if groups_text:
        fact += f" Nhóm quyền khai báo gồm {groups_text}."
    capabilities = [description for names, description in REFERENCE_SUMMARIES if names & references]
    capability = next(iter(warnings or capabilities), None)
    if overlay:
        capability = "Gói này thay đổi tài nguyên như hình ảnh hoặc bố cục của ứng dụng Android đích."
    if reset_from_button and not warnings:
        capability = "Ứng dụng có chức năng đặt lại dữ liệu sau khi người dùng bấm nút."
    if capabilities:
        fact += " " + " ".join(capabilities)
    if references:
        fact += f" Bảng tham chiếu có {', '.join(sorted(references))}."
    if sensitive_calls:
        fact += f" Lệnh gọi xác định được trong mã DEX gồm {', '.join(sorted(sensitive_calls))}."
    if exec_summary:
        fact += " " + exec_summary
    return {
        "status": "suspicious" if warnings else "completed" if complete and not native_incomplete else "partial",
        "incomplete": not complete or native_incomplete or calls_limited or (exec_limited and "Runtime.exec" in references),
        "detail": detail, "fact": fact,
        "package": package, "permissions": permissions, "permission_groups": groups, "accessibility": accessibility,
        "resource_overlay": overlay,
        "dex_files": checked, "dex_total": len(dex_entries), "references": sorted(references),
        "native_count": len(native_entries), "native_files": native_files, "warnings": warnings, "capability": capability,
        "exec_calls": exec_details, "exec_summary": exec_summary, "reset_from_button": reset_from_button,
        "sensitive_calls": sensitive_calls,
    }


if __name__ == "__main__":
    if sys.platform == "linux":
        import resource

        memory = 192 * MIB
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    print(json.dumps(inspect_apk(Path(sys.argv[1]))))
