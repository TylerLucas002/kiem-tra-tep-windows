from unittest import TestCase

from core.behaviors import DEBUG_NETWORK_LAUNCH_INDICATOR, SECTION_INDICATOR, ghidra_indicators, observations
from core.scan_outcomes import detection_answer, review_evidence, review_gap, scan_rows, scan_summary
from database.signatures import ZIP_BOMB_TYPE


class ScanSummaryTests(TestCase):
    def test_result_distinguishes_incomplete_scans_and_detections(self):
        base = {"status": "no_match", "pe_state": "unsupported"}
        clean = {**base, "antivirus": {"status": "clear"}}
        partial = {**base, "antivirus": {"status": "partial", "reason": "timeout"}}
        detected = {**base, "antivirus": {"status": "detected", "signature": "fixture"}}
        self.assertEqual(detection_answer(clean)[:2], ("success", "Chưa phát hiện mã độc"))
        self.assertEqual(detection_answer(partial)[:2], ("warning", "Quét chưa đầy đủ"))
        self.assertIn("hết thời gian", detection_answer(partial)[2])
        self.assertEqual(detection_answer(detected)[:2], ("error", "Phát hiện mã độc"))

    def test_finished_clamav_and_out_of_scope_yara_are_both_explained(self):
        result = {
            "status": "no_match", "pe_state": "unsupported", "antivirus": {"status": "clear"},
            "yara": {"status": "limited", "detail": "Tệp vượt giới hạn 25 MB của bộ quy tắc."},
            "report": {"verdict": "inconclusive"},
        }
        level, title, detail = detection_answer(result)
        self.assertEqual((level, title), ("warning", "Quét chưa đầy đủ"))
        self.assertIn("ClamAV đã quét", detail)
        self.assertIn("YARA · Tệp vượt giới hạn 25 MB", detail)
        self.assertEqual(review_gap(result), "YARA · Tệp vượt giới hạn 25 MB của bộ quy tắc.")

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
        self.assertEqual(detection_answer({**warning, "bits": 64})[:2], ("warning", "Có dấu hiệu đáng ngờ"))

    def test_finished_scan_and_inconclusive_ai_explain_the_difference(self):
        result = {
            "status": "no_match", "pe_state": "unsupported", "antivirus": {"status": "clear"},
            "yara": {"status": "undetected", "detail": "Không khớp YARA.", "forge": {
                "status": "undetected", "detail": "Không khớp Forge Core.", "incomplete": False,
            }},
            "report": {"verdict": "inconclusive"},
        }
        self.assertEqual(detection_answer(result)[:2], ("success", "Chưa phát hiện mã độc"))
        result["yara"]["forge"].update(status="partial", detail="Forge Core hết thời gian.", incomplete=True)
        self.assertEqual(detection_answer(result)[:2], ("warning", "Quét chưa đầy đủ"))

    def test_genuine_static_calls_are_required_to_flag_combined_capabilities(self):
        apis = ["IsDebuggerPresent", "WinHttpSendRequest", "CreateProcessW"]
        imports_only = {"imports": [{"name": name} for name in apis], "external_calls": ["CreateFileW"]}
        self.assertEqual(ghidra_indicators(imports_only), [])

        ghidra = {**imports_only, "focus_basis": "entry_point", "external_calls": apis}
        result = {
            "status": "no_match", "bits": 64, "api_names": [], "indicators": [], "ghidra": ghidra,
            "antivirus": {"status": "clear"}, "ghidra_indicators": ghidra_indicators(ghidra),
            "report": {"evidence_ids": ["AV", "FLAG1", "GHIDRA"], "supporting_evidence": "FLAG1"},
        }
        self.assertEqual(result["ghidra_indicators"], [DEBUG_NETWORK_LAUNCH_INDICATOR])
        result["evidence"] = observations(result, ghidra, None)
        self.assertEqual(scan_summary(result)[:2], ("warning", "Cần kiểm tra thêm"))
        rows = {row["source"]: row["status"] for row in scan_rows(result)}
        self.assertEqual(rows["Đọc cấu trúc PE"], "completed")
        self.assertEqual(rows["Ghidra qua MCP"], "suspicious")
        self.assertEqual(review_evidence(result)[0][0], "Ghidra qua MCP")

    def test_calls_outside_the_entry_chain_need_the_same_caller_for_a_warning(self):
        first = {"api": "WriteProcessMemory", "caller": "0x140001000", "address": "0x140001020"}
        second = {"api": "CreateRemoteThread", "caller": "0x140002000", "address": "0x140002040"}
        ghidra = {"focus_basis": "entry_point", "external_calls": [], "import_call_sites": [first, second]}
        self.assertEqual(ghidra_indicators(ghidra), [])
        api = next(item for item in observations({"api_names": [], "indicators": []}, ghidra, None)
                   if item["id"] == "WriteProcessMemory")
        self.assertIn("0x140001020", api["label"])

        ghidra["import_call_sites"][1] = {**second, "caller": first["caller"], "address": "0x140001040"}
        warnings = ghidra_indicators(ghidra)
        self.assertEqual(len(warnings), 1)
        self.assertIn("cùng hàm 0x140001000", warnings[0])
        self.assertIn("WriteProcessMemory tại 0x140001020", warnings[0])
        self.assertIn("CreateRemoteThread tại 0x140001040", warnings[0])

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

    def test_review_keeps_the_finding_after_a_member_or_library_number(self):
        cases = (
            ("YARA", "Tệp thứ 2 trong ZIP", "PDF có dấu hiệu JavaScript khi mở", {"zip_member_index": 2}),
            ("Phân tích APK Android", "Thư viện .so thứ 1", "Bảng hàm ELF có ptrace và process_vm_writev", {}),
        )
        for source, location, finding, metadata in cases:
            with self.subTest(source=source):
                result = {
                    "antivirus": {"status": "clear"},
                    "evidence": [{"id": "FLAG1", "label": source, "detail": f"{location}. {finding}. Phân tích tĩnh.", **metadata}],
                    "report": {"evidence_ids": ["AV", "FLAG1"], "supporting_evidence": "FLAG1"},
                }
                self.assertEqual(review_evidence(result)[0], (source, f"{location} — {finding}"))
