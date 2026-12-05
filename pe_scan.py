import hashlib
import json
import sys

import pefile

from behaviors import MONITORED_APIS, PROCESS_INDICATOR, SECTION_INDICATOR
from scan_limits import MAX_PE_ANALYSIS_BYTES, MAX_PE_ANALYSIS_MB, MAX_PE_HEADER_BYTES

IMPORT_LIMIT = 120


def display_name(data):
    return data.decode("ascii", errors="replace").strip("\0")[:100]


def open_exe(data):
    try:
        executable = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as exc:
        raise ValueError("Web không đọc được tệp này như một chương trình Windows. Hãy chọn tệp .exe khác.") from exc

    flags = executable.FILE_HEADER.Characteristics
    if not (flags & 0x0002) or flags & 0x2000:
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


def inspect_exe(data):
    if len(data) > MAX_PE_ANALYSIS_BYTES:
        raise ValueError(f"Phân tích cấu trúc PE áp dụng cho tệp tối đa {MAX_PE_ANALYSIS_MB} MB.")
    executable = open_exe(data)
    executable.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    import_table = getattr(executable, "DIRECTORY_ENTRY_IMPORT", ())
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

    return {
        **features,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "import_count": import_count,
        "imports": imports,
        "api_names": sorted(import_names.intersection(MONITORED_APIS)),
    }


if __name__ == "__main__":
    try:
        if "--headers-only" in sys.argv:
            result = inspect_headers(sys.stdin.buffer.read(MAX_PE_HEADER_BYTES))
        else:
            result = inspect_exe(sys.stdin.buffer.read(MAX_PE_ANALYSIS_BYTES + 1))
    except (ValueError, pefile.PEFormatError) as error:
        result = {"error": str(error)}
    sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode("utf-8"))
