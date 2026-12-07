from functools import lru_cache
import logging
from pathlib import Path

import yara

from scan_limits import MIB


MAX_YARA_MB = 25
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


@lru_cache(maxsize=1)
def compiled_rules():
    return yara.compile(
        filepath=str(Path(__file__).with_name("upload_rules.yar")),
        externals={"text_candidate": False},
    )


def scan_with_yara(sample, size):
    if size > MAX_YARA_MB * MIB:
        return {"status": "limited", "detail": f"YARA áp dụng bộ quy tắc này cho tệp tối đa {MAX_YARA_MB} MB."}

    try:
        with sample.open("rb") as file:
            prefix = file.read(1024)
        text_candidate = not prefix.startswith((b"MZ", b"%PDF-", b"PK\x03\x04")) and (
            prefix.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" not in prefix
        )
        matches = compiled_rules().match(
            str(sample), externals={"text_candidate": text_candidate}, timeout=2,
        )
    except yara.TimeoutError:
        return {"status": "timeout", "detail": "YARA hết thời gian đọc tệp."}
    except (OSError, yara.Error):
        logger.warning("YARA scan failed", exc_info=True)
        return {"status": "failure", "detail": "YARA chưa đọc được tệp lần này."}

    findings = [{"rule": match.rule, "detail": RULE_DETAILS[match.rule]} for match in matches]
    if findings:
        return {"status": "suspicious", "detail": " ".join(item["detail"] for item in findings), "findings": findings}
    return {"status": "undetected", "detail": "Tệp chưa khớp quy tắc YARA đang dùng cho PDF, Office và lệnh PowerShell."}
