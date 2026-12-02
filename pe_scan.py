import hashlib
import json
import sys

import pefile

MAX_FILE_SIZE = 10 * 1024 * 1024
IMPORT_LIMIT = 120
AKIRA_HASHES = frozenset({
    "0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43",
    "0d700ca5f6cc093de4abba9410480ee7a8870d5e8fe86c9ce103eec3872f225f",
    "a2df5477cf924bd41241a3326060cc2f913aff2379858b148ddec455e4da67bc",
    "03aa12ac2884251aa24bf0ccd854047de403591a8537e6aba19e822807e06a45",
    "2e88e55cc8ee364bf90e7a51671366efb3dac3e9468005b044164ba0f1624422",
    "40221e1c2e0c09bc6104548ee847b6ec790413d6ece06ad675fff87e5b8dc1d5",
    "5ea65e2bb9d245913ad69ce90e3bd9647eb16d992301145372565486c77568a2",
    "643061ac0b51f8c77f2ed202dc91afb9879f796ddd974489209d45f84f644562",
    "6f9d50bab16b2532f4683eeb76bd25449d83bdd6c85bf0b05f716a4b49584f84",
    "fef09b0aa37cbdb6a8f60a6bd8b473a7e5bffdc7fd2e952444f781574abccf64",
})
SOURCE = "https://www.cisa.gov/sites/default/files/2024-04/aa24-109a-stopransomware-akira-ransomware_2.pdf#page=7"
DEMO_HASH = "0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43"


def detect_known_hash(digest):
    if digest in AKIRA_HASHES:
        return {"family": "Akira", "type": "Ransomware", "source": SOURCE}
    return None


def display_name(data):
    return data.decode("ascii", errors="replace").strip("\0")[:100]


def inspect_exe(data):
    if len(data) > MAX_FILE_SIZE:
        raise ValueError("Chọn tệp nhỏ hơn hoặc bằng 10 MB.")
    digest = hashlib.sha256(data).hexdigest()
    if match := detect_known_hash(digest):
        return {"sha256": digest, "match": match}

    try:
        executable = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as exc:
        raise ValueError("Tệp này không phải tệp thực thi Windows (PE) hợp lệ.") from exc

    flags = executable.FILE_HEADER.Characteristics
    if not (flags & 0x0002) or flags & 0x2000:
        raise ValueError("Hãy chọn chương trình Windows .exe.")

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

    sections = executable.sections
    indicators = []
    if {"writeprocessmemory", "createremotethread"}.issubset(import_names):
        indicators.append("Cùng khai báo WriteProcessMemory và CreateRemoteThread. Cần kiểm tra cách chúng được dùng.")
    if any(section.Characteristics & 0xA0000000 == 0xA0000000 for section in sections):
        indicators.append("Có vùng trong tệp vừa cho phép ghi, vừa cho phép thực thi.")

    return {
        "sha256": digest,
        "match": None,
        "bits": 64 if executable.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 32,
        "entry": hex(executable.OPTIONAL_HEADER.AddressOfEntryPoint),
        "section_count": len(sections),
        "import_count": import_count,
        "imports": imports,
        "indicators": indicators,
    }


if __name__ == "__main__":
    try:
        result = inspect_exe(sys.stdin.buffer.read(MAX_FILE_SIZE + 1))
    except (ValueError, pefile.PEFormatError) as error:
        result = {"error": str(error)}
    sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode("utf-8"))
