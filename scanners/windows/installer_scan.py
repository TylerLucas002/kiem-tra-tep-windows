from contextlib import contextmanager
import hashlib
import logging
from pathlib import Path
import sqlite3
import tarfile
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore
from time import monotonic

import pefile
import yara
import zstandard

from core.behaviors import KEYBOARD_HTTP_RULE
from scanners.windows.pe_scan import open_exe
from scanners.windows.release_provenance import verify_authenticode
from core.scan_limits import MIB
from database.storage import lookup_signatures, published_zip_bomb
from scanners.yara_forge import start_scan
from scanners.yara_scan import LARGE_FILE_SCAN_BYTES, RULE_DETAILS, match_content

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
EPIC_FOOTER = b"EPICPAYLOAD\x00"
MAX_TAR_BYTES = 512 * MIB
MAX_MEMBER_BYTES = 256 * MIB
MAX_TAR_ENTRIES = 1024
MAX_WINDOW_BYTES = 8 * MIB
MEMORY_MEMBER_BYTES = 4 * MIB
SCAN_SECONDS = 28
FORGE_SECONDS = 22
LARGE_FORGE_MEMBER_SECONDS = 8
VERY_LARGE_FORGE_MEMBER_BYTES = 128 * MIB
VERY_LARGE_FORGE_MEMBER_SECONDS = 14
FINDINGS_LIMIT = 6
BLOCK = tarfile.BLOCKSIZE
CEF_EXPORTS = {b"cef_initialize", b"cef_browser_host_create_browser", b"cef_version_info"}

logger = logging.getLogger(__name__)
installer_slot = BoundedSemaphore(1)


class InstallerLimit(Exception):
    pass


def payload_span(sample):
    """Locate a Zstandard stream appended after the Windows image."""
    try:
        with open_exe(filename=str(sample)) as pe:
            start = max([pe.OPTIONAL_HEADER.SizeOfHeaders, *(
                section.PointerToRawData + section.SizeOfRawData
                for section in pe.sections if section.SizeOfRawData
            )])
            certificate = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            offset, size = certificate.VirtualAddress, certificate.Size
    except (IndexError, OSError, ValueError):
        return None
    file_size = sample.stat().st_size
    end = offset if offset and size and offset + size <= file_size else file_size
    if not 0 < start <= end - len(ZSTD_MAGIC):
        return None
    with sample.open("rb") as source:
        source.seek(start)
        if source.read(len(ZSTD_MAGIC)) != ZSTD_MAGIC:
            return None
        tail = max(start, end - len(EPIC_FOOTER) - 8 - 7)
        source.seek(tail)
        suffix = source.read(end - tail)
    footer = suffix.rfind(EPIC_FOOTER)
    if footer >= 0:
        length_at = footer + len(EPIC_FOOTER)
        length = suffix[length_at:length_at + 8]
        if (len(length) != 8 or any(suffix[length_at + 8:])
                or int.from_bytes(length, "little") != tail + footer - start):
            raise ValueError("Kích thước ghi cuối gói cài đặt không khớp vị trí dữ liệu nén.")
        end = tail + footer
    return start, end


class FrameSource:
    def __init__(self, source, end):
        self.source = source
        self.end = end

    def read(self, size):
        return self.source.read(min(size, self.end - self.source.tell()))


class TarReader:
    def __init__(self, stream, deadline):
        self.stream = stream
        self.deadline = deadline
        self.remaining = MAX_TAR_BYTES

    def read(self, size):
        if monotonic() >= self.deadline:
            raise InstallerLimit("Đã chạm giới hạn thời gian đọc và quét bộ cài.")
        if size > self.remaining:
            raise InstallerLimit("Đã chạm giới hạn 512 MB dữ liệu sau khi giải nén.")
        data = self.stream.read(size)
        self.remaining -= len(data)
        return data

    def require(self, size):
        data = self.read(size)
        if len(data) != size:
            raise ValueError("Dữ liệu TAR kết thúc trước khi đọc đủ một mục.")
        return data

    def chunks(self, size):
        while size:
            data = self.require(min(size, MIB))
            yield data
            size -= len(data)

    def headers(self):
        for _ in range(MAX_TAR_ENTRIES):
            header = self.require(BLOCK)
            if header == bytes(BLOCK):
                if self.require(BLOCK) != header:
                    raise ValueError("Gói TAR thiếu dấu kết thúc hợp lệ.")
                # TAR may pad the last record. Bound trailing data and finish decoding the frame.
                tail = self.read(min(64 * 1024, self.remaining))
                if any(tail) or len(tail) == 64 * 1024:
                    raise ValueError("Gói TAR có dữ liệu ngoài phần đã liệt kê.")
                return
            entry = tarfile.TarInfo.frombuf(header, "utf-8", "replace")
            if entry.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.LNKTYPE, tarfile.SYMTYPE):
                raise InstallerLimit("Một mục TAR dùng định dạng mở rộng mà web chưa hỗ trợ.")
            if entry.size < 0 or entry.isdir() and entry.size:
                raise ValueError("Kích thước mục TAR không hợp lệ.")
            yield entry
            self.require(-entry.size % BLOCK)
        raise InstallerLimit(f"Đã chạm giới hạn {MAX_TAR_ENTRIES} mục trong gói bộ cài.")


@contextmanager
def tar_contents(sample, span, deadline):
    start, end = span
    with sample.open("rb") as source:
        source.seek(start)
        frame = zstandard.get_frame_parameters(source.read(min(18, end - start)))
        if frame.window_size > MAX_WINDOW_BYTES:
            raise InstallerLimit("Cửa sổ giải nén Zstandard vượt giới hạn bộ nhớ.")
        source.seek(start)
        decoder = zstandard.ZstdDecompressor(max_window_size=MAX_WINDOW_BYTES)
        with decoder.stream_reader(FrameSource(source, end), read_across_frames=True) as stream:
            yield TarReader(stream, deadline)
        if source.tell() != end:
            raise ValueError("Còn dữ liệu nén chưa đọc hết trong bộ cài.")


def inspect_member_context(target, staged, deadline):
    try:
        with pefile.PE(name=target.get("sample"), data=target.get("data"),
                        fast_load=True, max_symbol_exports=4096) as pe:
            if not pe.is_dll():
                return None
            security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            embedded_signature = bool(security.VirtualAddress or security.Size)
            pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
            exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            names = {symbol.name for symbol in exports.symbols} if exports else set()
    except (OSError, IndexError, pefile.PEFormatError, ValueError):
        return None

    context = {"authenticode": {"status": "unsigned"}}
    if CEF_EXPORTS <= names:
        context["role"] = "cef"
        context["exports"] = sorted(name.decode("ascii") for name in CEF_EXPORTS)
    if embedded_signature:
        timeout = min(2, int(deadline - monotonic()))
        context["authenticode"] = {"status": "timeout"}
        if timeout > 0:
            if "sample" not in target:
                staged.write_bytes(target["data"])
            context["authenticode"] = verify_authenticode(staged, timeout=timeout)
    return context


def scan_member(reader, size, staged, forge, index, *, inspect_context=True):
    if size <= MEMORY_MEMBER_BYTES:
        data = reader.require(size)
        digest = hashlib.sha256(data).hexdigest()
        prefix, target = data[:1024], {"data": data}
    else:
        sha = hashlib.sha256()
        with staged.open("wb") as stored:
            for chunk in reader.chunks(size):
                stored.write(chunk)
                sha.update(chunk)
        digest = sha.hexdigest()
        with staged.open("rb") as stored:
            prefix = stored.read(1024)
        target = {"sample": staged}
    member = {"sha256": digest}
    large = size > LARGE_FILE_SCAN_BYTES
    try:
        member["yara"] = [match.rule for match in match_content(
            prefix, **target, timeout=4 if large else 2,
        )]
    except (OSError, yara.Error):
        logger.info("YARA could not finish reading an installer member")
    if forge:
        timeout = LARGE_FORGE_MEMBER_SECONDS if large else 2
        if size >= VERY_LARGE_FORGE_MEMBER_BYTES:
            timeout = VERY_LARGE_FORGE_MEMBER_SECONDS
        timeout = min(timeout, int(reader.deadline - monotonic()))
        if timeout > 0:
            rules = forge.match(**target, member_index=index, timeout=timeout)
            if rules is not None:
                member["forge"] = rules
    if inspect_context and KEYBOARD_HTTP_RULE in member.get("yara", []) and monotonic() < reader.deadline:
        if context := inspect_member_context(target, staged, reader.deadline):
            member["pe_context"] = context
    return member


def scan_payload(sample, span, db_path, progress):
    members = []
    notes = set()
    complete = False
    forge = start_scan(seconds_limit=FORGE_SECONDS)
    deadline = monotonic() + SCAN_SECONDS
    if progress:
        progress("Đang quét từng tệp bên trong bộ cài…")
    contexts_left = 2
    try:
        with TemporaryDirectory(prefix="installer-scan-") as temporary, tar_contents(sample, span, deadline) as reader:
            staged = Path(temporary) / "member.bin"
            for entry in reader.headers():
                if entry.isdir():
                    continue
                name = "".join(char for char in entry.name if char.isprintable())[:160] or "Tệp trong bộ cài"
                member = {"name": name, "size": entry.size}
                members.append(member)
                if entry.isreg() and entry.size <= MAX_MEMBER_BYTES:
                    member.update(scan_member(reader, entry.size, staged, forge, len(members), inspect_context=contexts_left > 0))
                    if "pe_context" in member:
                        contexts_left -= 1
                else:
                    member["note"] = "Mục là liên kết." if not entry.isreg() else "Mục vượt giới hạn 256 MB."
                    for _ in reader.chunks(entry.size):
                        pass
        complete = True
    except InstallerLimit as error:
        notes.add(str(error))
    except (OSError, ValueError, tarfile.HeaderError, zstandard.ZstdError):
        logger.info("Installer payload could not be fully decoded", exc_info=True)
        notes.add("Chưa đọc hết gói TAR nén Zstandard.")
    if forge and forge.notice:
        notes.add(forge.notice)
    try:
        digests = [member["sha256"] for member in members if "sha256" in member]
        signatures = lookup_signatures(digests, db_path)
        for member in members:
            if digest := member.get("sha256"):
                member["signature"] = published_zip_bomb(digest) or signatures.get(digest)
    except (OSError, sqlite3.Error):
        logger.warning("Installer member signature lookup failed", exc_info=True)
        notes.add("Chưa đối chiếu được SHA-256 của tệp bên trong.")
    return summarize_members(members, complete, notes)


def summarize_members(members, complete, notes):
    yara_checked = sum("yara" in member for member in members)
    forge_checked = sum("forge" in member for member in members)
    hash_checked = sum("signature" in member for member in members)
    total = len(members)
    count = f"/{total}" if complete else f" trên {total} tệp đã thấy"
    detail = (
        f"Gói TAR/Zstandard. YARA {yara_checked}{count}, Forge Core {forge_checked}{count}, "
        f"SHA-256 {hash_checked}{count}."
    )
    if notes:
        detail += " " + " ".join(sorted(notes))
    findings = [
        {
            "label": label, "installer_member_index": index, "rule": rule,
            "detail": f"Tệp thứ {index} trong bộ cài khớp quy tắc {rule}."
            + (" " + RULE_DETAILS[rule] if rule in RULE_DETAILS else ""),
        }
        for index, member in enumerate(members, 1)
        for label, key in (("YARA", "yara"), ("YARA Forge Core", "forge"))
        for rule in member.get(key, [])
    ][:FINDINGS_LIMIT]
    return {
        "detail": detail, "members": members, "complete": complete, "findings": findings,
        "yara_checked": yara_checked, "forge_checked": forge_checked, "hash_checked": hash_checked,
        "incomplete": not complete or min(yara_checked, forge_checked, hash_checked) != total,
    }


def scan_installer(sample, db_path, progress=None):
    try:
        span = payload_span(sample)
    except (OSError, ValueError):
        return summarize_members([], False, {"Chưa đọc được phần dữ liệu đính kèm của bộ cài."})
    if span is None:
        return None
    if not installer_slot.acquire(blocking=False):
        return summarize_members([], False, {"Máy chủ đang đọc một bộ cài khác."})
    try:
        return scan_payload(sample, span, db_path, progress)
    finally:
        installer_slot.release()
