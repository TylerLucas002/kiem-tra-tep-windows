from concurrent.futures import TimeoutError
import logging
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from zipfile import BadZipFile, ZipFile

import yara

from deploy.runtime.pe_review_runtime.install import download


RELEASE = "20261206"
RULE_COUNT = 5074
RELEASE_URL = f"https://github.com/YARAHQ/yara-forge/releases/download/{RELEASE}/yara-forge-rules-core.zip"
RELEASE_SHA256 = "edcf7089d95c724bd878dd67f8465989ef081757ccf521e7138db6ec0fabd871"
RULES_MEMBER = "packages/core/yara-rules-core.yar"
SCAN_SECONDS = 6
FINDINGS_LIMIT = 6
logger = logging.getLogger(__name__)
rules_future = None


def prepare_rules():
    started = monotonic()
    with TemporaryDirectory(prefix="yara-forge-") as directory:
        package = Path(directory) / "core.zip"
        download(package, RELEASE_URL, RELEASE_SHA256)
        with ZipFile(package) as archive:
            rules = archive.read(RULES_MEMBER).decode("utf-8")
    compiled = yara.compile(source=rules, includes=False)
    logger.info("Loaded YARA Forge Core %s (%s rules) in %.1fs", RELEASE, RULE_COUNT, monotonic() - started)
    return compiled


def start_preload(executor):
    global rules_future
    rules_future = executor.submit(prepare_rules)


def start_scan(*, seconds_limit=None):
    if rules_future is None:
        return None
    try:
        return ForgeScan(rules_future.result(timeout=3), seconds_limit=seconds_limit)
    except TimeoutError:
        return ForgeScan(None, "Gói quy tắc đang được chuẩn bị hoặc đã hết thời gian tải.")
    except (OSError, ValueError, KeyError, BadZipFile, yara.Error):
        logger.warning("Unable to load YARA Forge Core %s", RELEASE, exc_info=True)
        return ForgeScan(None, "Chưa nạp được gói quy tắc.")


class ForgeScan:
    def __init__(self, rules, notice="", *, seconds_limit=None):
        self.rules = rules
        self.notice = notice
        self.seconds = 0.0
        self.seconds_limit = seconds_limit
        self.large_root_seconds = 0.0
        self.root_checked = False
        self.members_checked = 0
        self.matches = {}

    def match(self, *, sample=None, data=None, member_index=None, timeout=2):
        if self.rules is None:
            return
        budget = SCAN_SECONDS if self.seconds_limit is None else self.seconds_limit
        if self.seconds - self.large_root_seconds >= budget:
            self.notice = "Đã chạm giới hạn thời gian của gói quy tắc mở rộng."
            return
        target = {"filepath": str(sample)} if sample is not None else {"data": data}
        started = monotonic()
        try:
            matches = self.rules.match(**target, timeout=timeout)
        except yara.TimeoutError:
            self.notice = f"Forge Core dừng vì vượt ngân sách {timeout} giây cho một tệp."
            return
        except (OSError, yara.Error):
            self.notice = "Có nội dung gói quy tắc chưa đọc được trong giới hạn quét."
            return
        finally:
            elapsed = monotonic() - started
            self.seconds += elapsed
            if sample is not None and member_index is None and timeout > 2:
                self.large_root_seconds += elapsed

        if sample is not None and member_index is None:
            self.root_checked = True
        else:
            self.members_checked += 1
        for match in matches:
            finding = {"rule": match.rule, "detail": f"Khớp quy tắc {match.rule} trong YARA Forge Core."}
            if match.rule == "ELCEEF_EICAR_Encrypted_ZIP":
                finding["detail"] += " Thông tin ở phần đầu ZIP trùng dấu hiệu của mẫu kiểm thử EICAR."
            if member_index is not None:
                finding["zip_member_index"] = member_index
            self.matches.setdefault(match.rule, finding)
        return [match.rule for match in matches[:FINDINGS_LIMIT]]

    def result(self, local, *, archive=False):
        members_total = local.get("archive_members_total")
        incomplete = not self.root_checked or (archive and self.members_checked != members_total) or local.get("archive_incomplete", False)
        context = f"Bản {RELEASE} · {RULE_COUNT:,} quy tắc.".replace(",", ".")
        if self.matches:
            detail = f"Khớp {len(self.matches)} quy tắc cần xem thêm."
        elif incomplete:
            detail = "Chưa quét đủ bằng bộ quy tắc mở rộng."
        else:
            detail = "Chưa khớp quy tắc nào."
        parts = [context, detail]
        if archive and members_total is not None:
            parts.append(f"Đã kiểm tra {self.members_checked}/{members_total} tệp bên trong gói.")
        if self.notice:
            parts.append(self.notice)
        if self.seconds:
            parts.append(f"Đọc quy tắc trong {self.seconds:.2f} giây.")
        status = "suspicious" if self.matches else "partial" if incomplete else "undetected"
        findings = list(self.matches.values())[:FINDINGS_LIMIT]
        return {"status": status, "detail": " ".join(parts), "findings": findings, "incomplete": incomplete}
