import hashlib
import json
from pathlib import Path
import sys

import pefile

from core.behaviors import MONITORED_APIS, PROCESS_INDICATOR, SECTION_INDICATOR
from core.scan_limits import MAX_PE_ANALYSIS_BYTES, MAX_PE_ANALYSIS_MB, MAX_PE_HEADER_BYTES, MAX_UPLOAD_BYTES, MIB

IMPORT_LIMIT = 120
DEBUG_IMPORTS = {"isdebuggerpresent", "checkremotedebuggerpresent"}
LAUNCH_IMPORTS = {"createprocessa", "createprocessw", "shellexecuteexa", "shellexecuteexw"}
NETWORK_IMPORTS = {"winhttpsendrequest", "urldownloadtofilea", "urldownloadtofilew", "internetopenurla", "internetopenurlw"}


def display_name(data):
    return data.decode("ascii", errors="replace").strip("\0")[:100]


def open_exe(data=None, *, filename=None):
    try:
        executable = pefile.PE(name=filename, data=data, fast_load=True)
    except pefile.PEFormatError as exc:
        raise ValueError("Web không đọc được tệp này như một chương trình Windows. Hãy chọn tệp .exe khác.") from exc

    flags = executable.FILE_HEADER.Characteristics
    if not (flags & 0x0002) or flags & 0x2000:
        executable.close()
        raise ValueError("Hãy chọn tệp chương trình Windows có đuôi .exe.")
    return executable


def header_features(executable):
    sections = executable.sections
    indicators = []
    if any(section.Characteristics & 0xA0000000 == 0xA0000000 for section in sections):
        indicators.append(SECTION_INDICATOR)
    return {
        "type": "Windows PE (.exe)",
        "bits": 64 if executable.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 32,
        "entry": hex(executable.OPTIONAL_HEADER.AddressOfEntryPoint),
        "section_count": len(sections),
        "indicators": indicators,
    }


def inspect_headers(data):
    executable = open_exe(data)
    declared = executable.FILE_HEADER.NumberOfSections
    if not 0 < declared <= 96 or declared != len(executable.sections):
        raise ValueError("Chưa đọc được đầy đủ bảng vùng PE trong phần đầu tệp.")
    return header_features(executable)


def inspect_dense_entry(executable, import_names, file_size, *, entropy_limit=MAX_PE_ANALYSIS_BYTES):
    if not DEBUG_IMPORTS & import_names or not (LAUNCH_IMPORTS | NETWORK_IMPORTS) & import_names:
        return None
    rva = executable.OPTIONAL_HEADER.AddressOfEntryPoint
    section = executable.get_section_by_rva(rva) if rva else None
    if section is None or not section.Characteristics & 0x20000000:
        return None
    if section.SizeOfRawData < 32 * 1024 or section.PointerToRawData + section.SizeOfRawData > file_size:
        return None
    if section.SizeOfRawData > entropy_limit:
        return None
    entropy = section.get_entropy()
    if entropy < 7.4:
        return None
    capability = "khởi chạy chương trình" if LAUNCH_IMPORTS & import_names else "truy cập mạng"
    return (
        f"Vùng mã chứa điểm bắt đầu có dữ liệu phân bố gần ngẫu nhiên ({entropy:.2f}/8 theo thước đo entropy). "
        f"Tệp cũng khai báo hàm kiểm tra công cụ gỡ lỗi và {capability}."
    )


def inspect_imports(executable, file_size, *, entropy_limit):
    declared = executable.FILE_HEADER.NumberOfSections
    if not 0 < declared <= 96 or declared != len(executable.sections):
        raise ValueError("Chưa đọc được đầy đủ bảng vùng PE.")
    directories = ("IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT")
    executable.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[name] for name in directories])
    import_table = (*getattr(executable, "DIRECTORY_ENTRY_IMPORT", ()), *getattr(executable, "DIRECTORY_ENTRY_DELAY_IMPORT", ()))
    imports = []
    import_names = set()
    import_count = 0
    for descriptor in import_table:
        library = display_name(descriptor.dll)
        for entry in descriptor.imports:
            name = display_name(entry.name) if entry.name else f"Ordinal {entry.ordinal}"
            import_count += 1
            import_names.add(name.casefold())
            if len(imports) < IMPORT_LIMIT:
                imports.append({"Thư viện": library, "Hàm được khai báo": name})

    features = header_features(executable)
    if {"writeprocessmemory", "createremotethread"}.issubset(import_names):
        features["indicators"].insert(0, PROCESS_INDICATOR)
    if dense_entry := inspect_dense_entry(executable, import_names, file_size, entropy_limit=entropy_limit):
        features["indicators"].append(dense_entry)

    return {
        **features,
        "import_count": import_count,
        "imports": imports,
        "api_names": sorted(import_names.intersection(MONITORED_APIS)),
    }


def inspect_exe(data):
    if len(data) > MAX_PE_ANALYSIS_BYTES:
        raise ValueError(f"Phân tích cấu trúc PE áp dụng cho tệp tối đa {MAX_PE_ANALYSIS_MB} MB.")
    with open_exe(data) as executable:
        features = inspect_imports(executable, len(data), entropy_limit=MAX_PE_ANALYSIS_BYTES)
    return {**features, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def inspect_exe_path(path):
    size = path.stat().st_size
    if not 0 < size <= MAX_UPLOAD_BYTES:
        raise ValueError("Tệp ngoài phạm vi đọc cấu trúc PE.")
    with open_exe(filename=str(path)) as executable:
        return inspect_imports(executable, size, entropy_limit=8 * MIB)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--file":
            result = inspect_exe_path(Path(sys.argv[2]))
        elif "--headers-only" in sys.argv:
            result = inspect_headers(sys.stdin.buffer.read(MAX_PE_HEADER_BYTES))
        else:
            result = inspect_exe(sys.stdin.buffer.read(MAX_PE_ANALYSIS_BYTES + 1))
    except (ValueError, pefile.PEFormatError) as error:
        result = {"error": str(error)}
    sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode("utf-8"))
