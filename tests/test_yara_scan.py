from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from llm_review import evidence_context
from scan_limits import MIB
from scan_outcomes import review_evidence, scan_rows, scan_summary
from scan_service import check_upload
from yara_scan import MAX_YARA_MB, scan_with_yara


def office_container(members):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class YaraScanTests(TestCase):
    def test_content_rules_match_the_expected_markers(self):
        cases = [
            (b"%PDF-1.4\n<< /OpenAction 2 0 R /S /JavaScript /JS () >>", "PDF_OpenAction_And_JavaScript"),
            (
                office_container({"[Content_Types].xml": "<Types/>", "word/vbaProject.bin": "Synthetic marker only"}),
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
            office_container({"[Content_Types].xml": "<Types/>", "word/document.xml": "word/vbaProject.bin"}),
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
        document = b"%PDF-1.4\n<< /OpenAction 2 0 R /S /JavaScript /JS () >>"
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
        self.assertEqual(context.type_sources, {})
