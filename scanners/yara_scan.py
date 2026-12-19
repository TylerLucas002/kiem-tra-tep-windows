from functools import lru_cache
from io import BytesIO
import logging
from pathlib import Path
from threading import BoundedSemaphore
from time import monotonic
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
import zlib

import yara

from scanners.android.apk_scan import DEX_FILENAME, MANIFEST
from core.scan_limits import MAX_UPLOAD_MB, MIB
from scanners.yara_forge import ForgeScan, start_scan
from scanners.archives.zip_profile import BoundedZipReader, ZIP_HEADERS, ZipMetadataLimit


MAX_YARA_MB = MAX_UPLOAD_MB
LARGE_FILE_SCAN_BYTES = 25 * MIB
LARGE_YARA_SECONDS = 4
LARGE_FORGE_SECONDS = 12
MAX_ZIP_COMPRESSED_BYTES = 25 * MIB
MAX_ZIP_ENTRY_BYTES = 8 * MIB
MAX_ZIP_APK_ENTRY_BYTES = 16 * MIB
MAX_APK_DEX_YARA_BYTES = 10 * MIB
MAX_ZIP_CONTENT_BYTES = 64 * MIB
ZIP_BATCH_SIZE = 64
MAX_ZIP_ENTRIES_PER_SCAN = 2048
MAX_ZIP_NESTING = 2
ZIP_SCAN_SECONDS = 12
RULE_DETAILS = {
    "PE_Remote_Memory_And_APC": (
        "Bảng import Windows có VirtualAllocEx, WriteProcessMemory và QueueUserAPC: tệp có thể ghi vào "
        "vùng nhớ của tiến trình khác và xếp lịch lời gọi. Chưa quan sát các hàm này chạy."
    ),
    "PE_Remote_Memory_And_Thread": (
        "Tệp khai báo các hàm cấp phát hoặc đổi quyền vùng nhớ, ghi dữ liệu và tạo luồng trong tiến trình khác. "
        "Chưa quan sát tệp dùng các hàm đó khi chạy."
    ),
    "PE_Keyboard_Hook_And_HTTP": (
        "Bảng import Windows có nhóm hàm theo dõi đầu vào, đọc trạng thái phím và gửi yêu cầu HTTP. "
        "Chưa thấy tệp thu thập hoặc gửi dữ liệu phím khi chạy."
    ),
    "PDF_OpenAction_And_JavaScript": (
        "Trong PDF có cả dấu hiệu của hành động khi mở tệp và dấu hiệu JavaScript."
    ),
    "Office_VBA_Project_Member": (
        "Tệp Office có mục mang tên dự án macro VBA. YARA chưa đọc nội dung macro."
    ),
    "Script_PowerShell_Encoded_Command": (
        "Văn bản có dòng gọi PowerShell với lệnh được viết dưới dạng Base64."
    ),
    "Script_JavaScript_Eval_Decoded_Text": "Văn bản có mẫu JavaScript đưa chuỗi vừa giải mã vào lệnh đánh giá mã động.",
    "Script_Shell_Download_To_Interpreter": "Văn bản có mẫu chuyển kết quả từ lệnh tải mạng thẳng vào trình chạy lệnh shell.",
}
logger = logging.getLogger(__name__)
archive_slot = BoundedSemaphore(1)
large_scan_slot = BoundedSemaphore(1)


@lru_cache(maxsize=1)
def compiled_rules():
    return yara.compile(
        filepath=str(Path(__file__).with_name("upload_rules.yar")),
        externals={"text_candidate": False},
    )


def match_content(prefix, *, sample=None, data=None, timeout=2):
    text_candidate = not prefix.startswith((b"MZ", b"%PDF-", *ZIP_HEADERS)) and (
        prefix.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" not in prefix
    )
    target = {"filepath": str(sample)} if sample is not None else {"data": data}
    return compiled_rules().match(**target, externals={"text_candidate": text_candidate}, timeout=timeout)


def yara_result(findings, *, archive_detail="", incomplete=False):
    if findings:
        detail = " ".join(item["detail"] for item in findings)
        result = {"status": "suspicious", "detail": detail, "findings": findings}
    elif incomplete:
        result = {"status": "partial", "detail": "YARA chưa kiểm tra hết nội dung ZIP."}
    else:
        result = {"status": "undetected", "detail": "Tệp chưa khớp quy tắc YARA đang dùng cho chương trình Windows, tài liệu và script."}
    if archive_detail:
        result.update(archive_detail=archive_detail, archive_incomplete=incomplete)
    return result


def scan_zip_contents(source, findings, on_member, on_batch, forge, *, on_nested_apk=None, on_member_match=None):
    if not archive_slot.acquire(blocking=False):
        return yara_result(findings, archive_detail="YARA đang đọc một ZIP khác.", incomplete=True)
    checked = 0
    total = 0
    opened = False
    attempted = 0
    batches = 0
    reasons = set()
    budget = MAX_ZIP_CONTENT_BYTES
    compressed_budget = MAX_ZIP_COMPRESSED_BYTES
    deadline = monotonic() + ZIP_SCAN_SECONDS
    forge_started = forge.seconds if forge else 0
    best_by_rule = {item["rule"]: item for item in findings}

    def note_unread_apk(entry):
        if on_nested_apk is not None and entry.filename.lower().endswith(".apk"):
            on_nested_apk(None, None)

    def scan_archive(stream, parents, container_member=None):
        nonlocal opened, total, checked, attempted, batches, budget, compressed_budget
        bounded = BoundedZipReader(stream)
        with ZipFile(bounded) as archive:
            bounded.remaining = None
            opened = True
            files = [entry for entry in archive.infolist() if not entry.is_dir()]
            apk = any(entry.filename == MANIFEST for entry in files)
            if apk and container_member is not None and on_nested_apk is not None:
                on_nested_apk(*container_member)
            total += len(files)
            for entry in files:
                if attempted >= MAX_ZIP_ENTRIES_PER_SCAN:
                    reasons.add(f"ZIP vượt giới hạn {MAX_ZIP_ENTRIES_PER_SCAN} mục cho một lượt kiểm tra.")
                    break
                if monotonic() >= deadline + (forge.seconds - forge_started if forge else 0):
                    reasons.add("YARA chạm giới hạn thời gian của lượt kiểm tra ZIP.")
                    break
                if attempted % ZIP_BATCH_SIZE == 0:
                    if batches and on_batch is not None:
                        on_batch()
                    batches += 1
                attempted += 1
                if entry.flag_bits & 1:
                    reasons.add("Có mục được khóa bằng mật khẩu.")
                    note_unread_apk(entry)
                    continue
                entry_limit = MAX_ZIP_ENTRY_BYTES
                if apk and DEX_FILENAME.fullmatch(entry.filename):
                    entry_limit = MAX_APK_DEX_YARA_BYTES
                elif entry.filename.lower().endswith(".apk"):
                    entry_limit = MAX_ZIP_APK_ENTRY_BYTES
                if entry.file_size > min(entry_limit, budget) or entry.compress_size > compressed_budget:
                    reasons.add("Có mục vượt giới hạn dữ liệu YARA đọc từ ZIP.")
                    note_unread_apk(entry)
                    continue
                if entry.compress_type not in {ZIP_STORED, ZIP_DEFLATED}:
                    reasons.add("Có mục dùng cách nén YARA chưa hỗ trợ.")
                    note_unread_apk(entry)
                    continue

                # Debit before reading so invalid entries cannot reset the budget.
                budget -= entry.file_size
                compressed_budget -= entry.compress_size
                try:
                    with archive.open(entry) as member:
                        data = member.read(entry.file_size + 1)
                    if len(data) != entry.file_size:
                        raise BadZipFile
                    path = (*parents, entry.filename)
                    index, stop = on_member(path, data) if on_member is not None else (None, False)
                    if stop:
                        reasons.add("Dừng đọc ZIP lồng đã khớp dấu vân tay ZIP bomb.")
                        continue
                except (BadZipFile, EOFError, NotImplementedError, RuntimeError, ValueError, zlib.error):
                    reasons.add("Có mục YARA chưa đọc được.")
                    note_unread_apk(entry)
                    continue
                try:
                    forge_matches = forge.match(data=data, member_index=index) if forge else None
                    matches = match_content(data[:1024], data=data)
                except yara.Error:
                    reasons.add("Có mục YARA chưa đọc được hoặc đã hết thời gian kiểm tra.")
                else:
                    checked += 1
                    if index is not None and on_member_match is not None and (matches or forge_matches):
                        on_member_match(index, data)
                    for match in matches:
                        prefix = "Tệp bên trong ZIP khớp quy tắc YARA — "
                        item = {"rule": match.rule, "detail": prefix + RULE_DETAILS[match.rule]}
                        if index is not None:
                            item["zip_member_index"] = index
                        best_by_rule.setdefault(match.rule, item)
                if data[:4] not in ZIP_HEADERS:
                    continue
                if len(parents) >= MAX_ZIP_NESTING:
                    reasons.add("ZIP lồng vượt độ sâu kiểm tra.")
                    note_unread_apk(entry)
                    continue
                try:
                    scan_archive(BytesIO(data), path, (index, data) if index is not None and on_nested_apk else None)
                except (ZipMetadataLimit, BadZipFile, NotImplementedError, OSError, UnicodeError, ValueError):
                    reasons.add("Chưa đọc được bảng thông tin của một ZIP lồng.")
                    note_unread_apk(entry)

    try:
        scan_archive(source, ())
    except ZipMetadataLimit:
        reasons.add("Bảng thông tin ZIP vượt giới hạn YARA đọc.")
    except (BadZipFile, NotImplementedError, OSError, UnicodeError, ValueError):
        reasons.add("YARA chưa đọc được bảng thông tin ZIP.")
    finally:
        archive_slot.release()
    if batches and on_batch is not None:
        on_batch()

    count = (
        f"YARA đã kiểm tra {checked}/{total} tệp bên trong ZIP qua {batches} lô."
        if opened else "YARA chưa kiểm tra được tệp nào bên trong ZIP."
    )
    detail = " ".join([count, *sorted(reasons)])
    result = yara_result(list(best_by_rule.values()), archive_detail=detail, incomplete=bool(reasons))
    result.update(archive_members_total=total if opened else None, archive_members_checked=checked, archive_batches=batches)
    return result


def match_root(sample, prefix, timeout):
    try:
        matches = match_content(prefix, sample=sample, timeout=timeout)
    except yara.TimeoutError:
        return {"status": "timeout", "detail": f"YARA dừng vì vượt ngân sách {timeout} giây cho tệp."}
    except (OSError, yara.Error):
        logger.warning("YARA root scan failed", exc_info=True)
        return {"status": "failure", "detail": "YARA chưa đọc được tệp lần này."}
    return yara_result([{"rule": match.rule, "detail": RULE_DETAILS[match.rule]} for match in matches])


def scan_with_yara(sample, size, *, on_member=None, on_batch=None, on_nested_apk=None, on_member_match=None):
    if size > MAX_YARA_MB * MIB:
        return {"status": "limited", "detail": f"Tệp vượt giới hạn {MAX_YARA_MB} MB của bộ quy tắc."}

    large = size > LARGE_FILE_SCAN_BYTES
    if large and not large_scan_slot.acquire(timeout=3):
        detail = "Máy chủ đang quét tệp lớn khác. Hãy thử lại sau."
        return {"status": "partial", "detail": detail, "forge": ForgeScan(None, detail).result({})}

    started = monotonic()
    try:
        with sample.open("rb") as file:
            prefix = file.read(1024)
            archive = prefix[:4] in ZIP_HEADERS
            root = match_root(sample, prefix, LARGE_YARA_SECONDS if large else 2)
            root_seconds = monotonic() - started
            forge = start_scan()
            if forge:
                forge.match(sample=sample, timeout=LARGE_FORGE_SECONDS if large else 2)
            if archive and root["status"] in {"undetected", "suspicious"}:
                result = scan_zip_contents(
                    file, root.get("findings", []), on_member, on_batch, forge,
                    on_nested_apk=on_nested_apk, on_member_match=on_member_match,
                )
            else:
                result = root
                if archive:
                    result.update(archive_incomplete=True, archive_detail="Chưa đọc bên trong ZIP sau lỗi khi quét tệp.")
            result["root_seconds"] = round(root_seconds, 2)
            if forge:
                result["forge"] = forge.result(result, archive=archive)
            return result
    except OSError:
        logger.warning("Unable to read the file for YARA", exc_info=True)
        return {"status": "failure", "detail": "YARA chưa đọc được tệp lần này."}
    finally:
        if large:
            large_scan_slot.release()
