from unittest import TestCase

from behaviors import SECTION_INDICATOR
from scan_outcomes import review_evidence, scan_summary
from signatures import ZIP_BOMB_TYPE


class ScanSummaryTests(TestCase):
    def test_unreadable_and_incomplete_scans_have_their_own_result(self):
        unavailable = {"status": "unavailable", "error": "Tệp trống."}
        partial = {"status": "no_match", "antivirus": {"status": "partial", "reason": "timeout"}}
        self.assertEqual(scan_summary(unavailable)[:2], ("error", "Chưa quét được tệp"))
        self.assertEqual(scan_summary(partial), (
            "warning", "Chưa đủ dữ liệu", "Bộ quét đã hết thời gian.", "Thử quét lại trước khi mở.",
        ))

    def test_clear_scan_and_warning_have_different_actions(self):
        clear = {"status": "no_match", "antivirus": {"status": "clear"}}
        warning = {**clear, "indicators": [SECTION_INDICATOR]}
        self.assertEqual(scan_summary(clear)[:2], ("success", "Chưa thấy dấu hiệu mã độc"))
        self.assertEqual(scan_summary(warning), (
            "warning", "Cần kiểm tra thêm", "Một phần của tệp có thể bị sửa rồi chạy.",
            "Khoan mở. Hãy kiểm tra nguồn gửi.",
        ))

    def test_archive_and_simulation_are_labeled_by_what_was_found(self):
        archive = {"status": "match", "signature": {"type": ZIP_BOMB_TYPE, "simulated": False}}
        simulated = {"status": "match", "signature": {"type": "Trojan", "simulated": True}}
        self.assertEqual(scan_summary(archive)[-1], "Đừng giải nén tệp.")
        self.assertEqual(scan_summary(simulated)[:2], ("info", "Mô phỏng Trojan"))

    def test_review_shows_the_actual_warning_and_the_scan_outcome(self):
        result = {
            "antivirus": {"status": "clear"},
            "evidence": [{"id": "FLAG1", "detail": SECTION_INDICATOR}, {"id": "GHIDRA", "detail": "Đã đọc hàm."}],
            "report": {"evidence_ids": ["AV", "FLAG1", "GHIDRA"]},
        }
        expected = [
            ("Cấu trúc tệp", "Một phần của tệp có thể bị sửa rồi chạy."),
            ("ClamAV", "Đã quét và chưa phát hiện mã độc."),
        ]
        self.assertEqual(review_evidence(result), expected)
        result["report"]["supporting_evidence"] = "FLAG1"
        self.assertEqual(review_evidence(result), expected)
