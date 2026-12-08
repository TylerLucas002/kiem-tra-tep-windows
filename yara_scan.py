from functools import lru_cache
import logging
from pathlib import Path
from threading import BoundedSemaphore
from time import monotonic
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
import zlib

import yara

from scan_limits import MIB
from zip_profile import ZIP_HEADERS


MAX_YARA_MB = 25
MAX_ZIP_ENTRY_BYTES = 8 * MIB
MAX_ZIP_CONTENT_BYTES = 25 * MIB
MAX_ZIP_ENTRIES = 64
MAX_ZIP_METADATA_BYTES = 512 * 1024
ZIP_SCAN_SECONDS = 5
RULE_DETAILS = {
    "PDF_OpenAction_And_JavaScript": (
        "Trong PDF có cả dấu hiệu của hành động khi mở tệp và dấu hiệu JavaScript."
    ),
    "Office_VBA_Project_Member": (
        "Tệp Office có mục mang tên dự án macro VBA. YARA chưa đọc nội dung macro."
    ),
    "Script_PowerShell_Encoded_Command": (
        "Văn bản có dòng gọi PowerShell với lệnh được viết dưới dạng Base64."
    ),
}
logger = logging.getLogger(__name__)
archive_slot = BoundedSemaphore(1)


class ZipMetadataLimit(Exception):
    pass


class BoundedZipReader:
    """Limit the directory data ZipFile can load before any entries are read."""

    def __init__(self, source):
        self.source = source
        self.remaining = MAX_ZIP_METADATA_BYTES
        self.seek = source.seek
        self.tell = source.tell
        self.seekable = source.seekable

    def read(self, size=-1):
        if self.remaining is None:
            return self.source.read(size)
        limit = self.remaining + 1
        data = self.source.read(limit if size < 0 else min(size, limit))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ZipMetadataLimit
        return data


@lru_cache(maxsize=1)
def compiled_rules():
    return yara.compile(
        filepath=str(Path(__file__).with_name("upload_rules.yar")),
        externals={"text_candidate": False},
    )


def match_content(prefix, *, sample=None, data=None):
    text_candidate = not prefix.startswith((b"MZ", b"%PDF-", *ZIP_HEADERS)) and (
        prefix.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" not in prefix
    )
    target = {"filepath": str(sample)} if sample is not None else {"data": data}
    return compiled_rules().match(**target, externals={"text_candidate": text_candidate}, timeout=2)


def yara_result(findings, *, archive_detail="", incomplete=False):
    if findings:
        detail = " ".join(item["detail"] for item in findings)
        result = {"status": "suspicious", "detail": detail, "findings": findings}
    elif incomplete:
        result = {"status": "partial", "detail": "YARA chưa kiểm tra hết nội dung ZIP."}
    else:
        result = {"status": "undetected", "detail": "Tệp chưa khớp quy tắc YARA đang dùng cho PDF, Office và lệnh PowerShell."}
    if archive_detail:
        result.update(archive_detail=archive_detail, archive_incomplete=incomplete)
    return result


def scan_zip_contents(source, findings, on_member):
    if not archive_slot.acquire(blocking=False):
        return yara_result(findings, archive_detail="YARA đang đọc một ZIP khác.", incomplete=True)
    checked = 0
    reasons = set()
    budget = MAX_ZIP_CONTENT_BYTES
    compressed_budget = MAX_YARA_MB * MIB
    deadline = monotonic() + ZIP_SCAN_SECONDS
    best_by_rule = {item["rule"]: item for item in findings}
    try:
        bounded = BoundedZipReader(source)
        with ZipFile(bounded) as archive:
            bounded.remaining = None
            files = [entry for entry in archive.infolist() if not entry.is_dir()]
            if len(files) > MAX_ZIP_ENTRIES:
                reasons.add("ZIP vượt giới hạn số mục YARA đọc trong một lượt.")
            for entry in files[:MAX_ZIP_ENTRIES]:
                if monotonic() >= deadline:
                    reasons.add("YARA chạm giới hạn thời gian.")
                    break
                if entry.flag_bits & 1:
                    reasons.add("Có mục được khóa bằng mật khẩu.")
                    continue
                if entry.file_size > min(MAX_ZIP_ENTRY_BYTES, budget) or entry.compress_size > compressed_budget:
                    reasons.add("Có mục vượt giới hạn dữ liệu YARA đọc từ ZIP.")
                    continue
                if entry.compress_type not in {ZIP_STORED, ZIP_DEFLATED}:
                    reasons.add("Có mục dùng cách nén YARA chưa hỗ trợ.")
                    continue

                # Debit before reading so invalid entries cannot reset the budget.
                budget -= entry.file_size
                compressed_budget -= entry.compress_size
                try:
                    with archive.open(entry) as member:
                        data = member.read(entry.file_size + 1)
                    if len(data) != entry.file_size:
                        raise BadZipFile
                    if on_member is not None:
                        on_member(entry.filename, data)
                    matches = match_content(data[:1024], data=data)
                except (BadZipFile, EOFError, NotImplementedError, RuntimeError, ValueError, zlib.error, yara.TimeoutError):
                    reasons.add("Có mục YARA chưa đọc được hoặc đã hết thời gian kiểm tra.")
                    continue
                checked += 1
                if data[:4] in ZIP_HEADERS:
                    reasons.add("YARA chưa mở thêm lớp ZIP lồng bên trong.")
                for match in matches:
                    prefix = "Tệp bên trong ZIP khớp quy tắc YARA — "
                    best_by_rule[match.rule] = {"rule": match.rule, "detail": prefix + RULE_DETAILS[match.rule]}
    except ZipMetadataLimit:
        reasons.add("Bảng thông tin ZIP vượt giới hạn YARA đọc.")
    except (BadZipFile, NotImplementedError, OSError, UnicodeError, ValueError):
        reasons.add("YARA chưa đọc được bảng thông tin ZIP.")
    finally:
        archive_slot.release()

    count = f"YARA đã kiểm tra {checked} tệp bên trong ZIP."
    detail = " ".join([count, *sorted(reasons)])
    return yara_result(list(best_by_rule.values()), archive_detail=detail, incomplete=bool(reasons))


def scan_with_yara(sample, size, *, on_member=None):
    if size > MAX_YARA_MB * MIB:
        return {"status": "limited", "detail": f"YARA áp dụng bộ quy tắc này cho tệp tối đa {MAX_YARA_MB} MB."}

    try:
        with sample.open("rb") as file:
            prefix = file.read(1024)
            matches = match_content(prefix, sample=sample)
            findings = [{"rule": match.rule, "detail": RULE_DETAILS[match.rule]} for match in matches]
            if prefix[:4] in ZIP_HEADERS:
                return scan_zip_contents(file, findings, on_member)
            return yara_result(findings)
    except yara.TimeoutError:
        return {"status": "timeout", "detail": "YARA hết thời gian đọc tệp."}
    except (OSError, yara.Error):
        logger.warning("YARA scan failed", exc_info=True)
        return {"status": "failure", "detail": "YARA chưa đọc được tệp lần này."}
