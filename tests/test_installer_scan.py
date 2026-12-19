from hashlib import sha256
from io import BytesIO
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

import pefile
import yara
import zstandard

from core.behaviors import KEYBOARD_HTTP_RULE, YARA_SOURCE, installer_finding_context
from scanners.windows.installer_scan import EPIC_FOOTER, TarReader, scan_installer, scan_member
from ai.llm_review import evidence_context
from core.scan_outcomes import detection_answer, review_evidence
from core.paths import SAMPLES_DIR
from core.scan_service import check_upload
from scanners.yara_forge import ForgeScan


def make_installer(entries):
    original = (SAMPLES_DIR / "hello.exe").read_bytes()
    with pefile.PE(data=original, fast_load=True) as pe:
        end = pe.get_overlay_data_start_offset() or len(original)
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, content in entries:
            item = tarfile.TarInfo(name)
            item.size = len(content)
            archive.addfile(item, BytesIO(content))
    compressed = zstandard.ZstdCompressor().compress(buffer.getvalue())
    return original[:end] + compressed + EPIC_FOOTER + len(compressed).to_bytes(8, "little")


class InstallerScanTests(TestCase):
    def test_possible_false_positive_requires_checked_forge_and_observed_library_role(self):
        member = {
            "name": "libcef.dll", "yara": [KEYBOARD_HTTP_RULE], "forge": [], "signature": None,
            "pe_context": {"role": "cef", "authenticode": {"status": "unsigned"}},
        }
        finding = {"rule": KEYBOARD_HTTP_RULE, "label": YARA_SOURCE, "installer_member_index": 1}
        result = {
            "installer": {"members": [member]}, "antivirus": {"status": "clear"},
            "authenticode": {"status": "valid", "publisher": "Example Publisher"},
        }
        detail = installer_finding_context(result, finding)
        self.assertIn("Forge Core dùng bộ quy tắc khác", detail)
        self.assertIn("Example Publisher", detail)
        self.assertIn("DLL không có chữ ký nhúng riêng", detail)
        self.assertIn("có thể là báo nhầm", detail)

        del member["forge"]
        detail = installer_finding_context(result, finding)
        self.assertIn("Chưa có kết quả Forge Core đầy đủ", detail)
        self.assertNotIn("báo nhầm", detail)

        member["forge"] = []
        del member["pe_context"]["role"]
        self.assertNotIn("báo nhầm", installer_finding_context(result, finding))

    def test_forge_allows_more_time_only_for_large_members_and_respects_the_deadline(self):
        with (
            patch("scanners.windows.installer_scan.monotonic", return_value=100),
            patch("scanners.windows.installer_scan.LARGE_FILE_SCAN_BYTES", 4),
            patch("scanners.windows.installer_scan.VERY_LARGE_FORGE_MEMBER_BYTES", 8),
            patch("scanners.windows.installer_scan.match_content", return_value=[]),
        ):
            for size, remaining, timeout in ((2, 28, 2), (7, 28, 8), (8, 28, 14), (8, 4, 4)):
                with self.subTest(size=size, remaining=remaining):
                    data = bytes(size)
                    reader = TarReader(BytesIO(data), 100 + remaining)
                    forge = Mock(spec=ForgeScan)
                    forge.match.return_value = []
                    result = scan_member(reader, size, None, forge, 1)
                    forge.match.assert_called_once_with(data=data, member_index=1, timeout=timeout)
                    self.assertEqual(result["forge"], [])

    def test_installer_scan_names_the_child_that_triggered_the_rule(self):
        marker = b"BENIGN_INSTALLER_TEST"
        data = make_installer([("readme.txt", b"Read me"), ("lib/library.dll", marker)])
        local = yara.compile(source='rule Installer_Test { strings: $a = "BENIGN_INSTALLER_TEST" condition: $a }',
                             externals={"text_candidate": False})
        forge = yara.compile(source="rule Unmatched_Test { condition: false }")
        engine = {"engine": "ClamAV", "status": "clear", "signature": None}
        with (
            TemporaryDirectory() as directory,
            patch("scanners.yara_scan.compiled_rules", return_value=local),
            patch("scanners.windows.installer_scan.start_scan", return_value=ForgeScan(forge)),
            patch("core.scan_service.scan_antivirus", return_value=engine),
            patch("core.scan_service.read_ghidra", return_value=(None, None)),
            patch("core.scan_service.generate_report", return_value=(None, None)),
            patch.dict("scanners.yara_scan.RULE_DETAILS", {"Installer_Test": "Dấu hiệu vô hại dùng cho bài kiểm thử."}),
        ):
            result = check_upload(BytesIO(data), db_path=Path(directory) / "scan.sqlite3", verify_publisher=False)
        installer = result["installer"]
        self.assertEqual((installer["yara_checked"], installer["forge_checked"], installer["hash_checked"]), (2, 2, 2))
        self.assertFalse(installer["incomplete"])
        self.assertEqual(installer["members"][1]["sha256"], sha256(marker).hexdigest())
        self.assertIn("lib/library.dll", detection_answer(result)[2])
        context = evidence_context(result)
        self.assertIn("Installer_Test", context.facts[next(iter(context.finding_sources))])
        self.assertIn("lib/library.dll", review_evidence(result)[0][1])

    def test_expansion_limit_keeps_only_completed_member_evidence(self):
        data = make_installer([("first.txt", b"hello"), ("second.txt", b"world")])
        with (
            TemporaryDirectory() as directory,
            patch("scanners.windows.installer_scan.MAX_TAR_BYTES", 1024 + 512 + 1),
            patch("scanners.windows.installer_scan.lookup_signatures", return_value={}),
        ):
            sample = Path(directory) / "installer.exe"
            sample.write_bytes(data)
            result = scan_installer(sample, Path(directory) / "scan.sqlite3")
        self.assertFalse(result["complete"])
        self.assertTrue(result["incomplete"])
        self.assertEqual(result["hash_checked"], 1)
        self.assertNotIn("sha256", result["members"][1])
