from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

from llm_review import evidence_context
from scan_limits import MIB
from scan_outcomes import coverage_notes, review_evidence, scan_rows, scan_summary
from scan_service import check_upload
from yara_scan import MAX_YARA_MB, scan_with_yara
from zip_profile import ZIP_SIZE_WARNING


PDF_WITH_MARKERS = b"%PDF-1.4\n<< /OpenAction 2 0 R /S /JavaScript /JS () >>"


def zip_contents(members, *, compression=ZIP_STORED):
    buffer = BytesIO()
    with ZipFile(buffer, "w", compression=compression) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class YaraScanTests(TestCase):
    def test_content_rules_match_the_expected_markers(self):
        cases = [
            (PDF_WITH_MARKERS, "PDF_OpenAction_And_JavaScript"),
            (
                zip_contents({"[Content_Types].xml": "<Types/>", "word/vbaProject.bin": "Synthetic marker only"}),
                "Office_VBA_Project_Member",
            ),
            (
                b"if ($false) {\n  powershell.exe -EncodedCommand VwByAGkAdABlAA==\n}\n",
                "Script_PowerShell_Encoded_Command",
            ),
        ]
        with TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.bin"
            for data, rule in cases:
                with self.subTest(rule=rule):
                    sample.write_bytes(data)
                    result = scan_with_yara(sample, len(data))
                    self.assertEqual(result["status"], "suspicious")
                    self.assertEqual([item["rule"] for item in result["findings"]], [rule])

    def test_scopes_rules_and_reports_the_size_limit(self):
        negative_inputs = [
            b"%PDF-1.4\n<< /OpenAction 2 0 R /S /GoTo >>",
            zip_contents({"[Content_Types].xml": "<Types/>", "word/document.xml": "word/vbaProject.bin"}),
            b"powershell.exe -File demo.ps1",
            b"MZ\npowershell.exe -EncodedCommand VwByAGkAdABlAA==\n",
        ]
        with TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.bin"
            for data in negative_inputs:
                with self.subTest(data=data[:35]):
                    sample.write_bytes(data)
                    self.assertEqual(scan_with_yara(sample, len(data))["status"], "undetected")
            self.assertEqual(scan_with_yara(sample, MAX_YARA_MB * MIB + 1)["status"], "limited")

    def test_yara_finding_reaches_ui_and_llm_when_clamav_reports_clear(self):
        antivirus = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        document = zip_contents({"sample.pdf": PDF_WITH_MARKERS}, compression=ZIP_DEFLATED)
        with TemporaryDirectory() as directory:
            with patch("scan_service.scan_antivirus", return_value=antivirus):
                with patch("scan_service.generate_report", return_value=(None, None)) as report:
                    result = check_upload(document, db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
                    report.assert_called_once()
        self.assertEqual(scan_summary(result)[:2], ("warning", "Cần kiểm tra thêm"))
        self.assertEqual(review_evidence(result)[0][0], "YARA")
        self.assertEqual({row["source"]: row["status"] for row in scan_rows(result)}["YARA"], "suspicious")
        context = evidence_context(result)
        self.assertEqual(context.finding_sources, {"FLAG1"})
        self.assertIn("Quy tắc YARA", context.facts["FLAG1"])
        self.assertIn("bên trong ZIP", context.facts["FLAG1"])
        self.assertIn("JavaScript", context.facts["FLAG1"])
        self.assertEqual(context.type_sources, {})

    def test_archive_scan_keeps_findings_and_reports_unread_entries(self):
        payload = zip_contents(
            {"sample.pdf": PDF_WITH_MARKERS, "large.txt": b"x" * 100}, compression=ZIP_DEFLATED,
        )
        with TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.zip"
            sample.write_bytes(payload)
            with patch("yara_scan.MAX_ZIP_ENTRY_BYTES", len(PDF_WITH_MARKERS)):
                result = scan_with_yara(sample, len(payload))
        self.assertEqual(result["status"], "suspicious")
        self.assertTrue(result["archive_incomplete"])
        self.assertIn("kiểm tra 1 tệp", result["archive_detail"])
        self.assertIn("vượt giới hạn", result["archive_detail"])
        checked = {"antivirus": {"status": "clear"}, "yara": result}
        self.assertTrue(any(note.startswith("YARA · ") for note in coverage_notes(checked)))

    def test_nested_and_oversize_metadata_are_reported_as_partial(self):
        inner = zip_contents({"sample.pdf": PDF_WITH_MARKERS}, compression=ZIP_DEFLATED)
        payload = zip_contents({"nested.zip": inner}, compression=ZIP_DEFLATED)
        with TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.zip"
            sample.write_bytes(payload)
            nested = scan_with_yara(sample, len(payload))
            with patch("yara_scan.MAX_ZIP_METADATA_BYTES", 30):
                limited = scan_with_yara(sample, len(payload))
        self.assertEqual(nested["status"], "partial")
        self.assertIn("ZIP lồng", nested["archive_detail"])
        self.assertEqual(limited["status"], "partial")
        self.assertIn("Bảng thông tin ZIP", limited["archive_detail"])

    def test_suspicious_zip_profile_skips_expansion(self):
        antivirus = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        archive = zip_contents({"sample.pdf": PDF_WITH_MARKERS}, compression=ZIP_DEFLATED)
        with TemporaryDirectory() as directory:
            with (
                patch("scan_service.scan_antivirus", return_value=antivirus),
                patch("scan_service.generate_report", return_value=(None, None)),
                patch("scan_service.inspect_zip_profile", return_value={"status": "suspicious", "detail": ZIP_SIZE_WARNING}),
                patch("scan_service.scan_with_yara") as yara,
            ):
                result = check_upload(archive, db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
                yara.assert_not_called()
        self.assertEqual(result["yara"]["status"], "skipped")
