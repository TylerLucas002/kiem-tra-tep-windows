from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

import yara

from ai.llm_review import evidence_context
from core.scan_limits import MAX_ZIP_APK_FILES, MAX_ZIP_PE_FILES, MIB
from core.scan_outcomes import coverage_notes, detection_answer, review_evidence, scan_rows, scan_summary
from core.scan_service import check_upload
from database.storage import lookup_signatures
from scanners.yara_forge import ForgeScan
from scanners.yara_scan import LARGE_FILE_SCAN_BYTES, LARGE_FORGE_SECONDS, LARGE_YARA_SECONDS, MAX_YARA_MB, scan_with_yara
from scanners.archives.zip_labels import zip_member_location
from scanners.archives.zip_profile import ZIP_SIZE_WARNING


PDF_WITH_MARKERS = b"%PDF-1.4\n<< /OpenAction 2 0 R /S /JavaScript /JS () >>"


def zip_contents(members, *, compression=ZIP_STORED):
    buffer = BytesIO()
    with ZipFile(buffer, "w", compression=compression) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class YaraScanTests(TestCase):
    def test_apk_inside_nested_zip_reaches_the_same_android_reader_and_ai(self):
        clean_apk = zip_contents({"AndroidManifest.xml": b"test manifest", "classes.dex": b"clean DEX"})
        apk = zip_contents({"AndroidManifest.xml": b"test manifest", "classes.dex": b"test DEX"})
        data = zip_contents({
            "notes.txt": b"control", "clean.apk": clean_apk, "also-clean.apk": clean_apk,
            "bundle.zip": zip_contents({"decoy.apk": b"text", "nested.bin": apk}),
        })
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        android = {"status": "suspicious", "incomplete": False, "detail": "Đã đọc quyền và mã DEX.",
                   "warnings": ["Có quyền gửi SMS và lời gọi gửi SMS trong DEX."]}

        def read(sample, *, deadline):
            self.assertGreater(deadline, 0)
            contents = sample.read_bytes()
            if contents == clean_apk:
                return {"status": "completed", "incomplete": False, "detail": "Đã đọc quyền và mã DEX."}
            self.assertEqual(contents, apk)
            return android

        def model(messages, schema, api_key, ollama_url):
            facts = json.loads(messages[1]["content"])["facts"]
            self.assertIn("APK thứ 3 trong ZIP", facts["FLAG1"])
            self.assertNotIn("nested.bin", str(messages))
            return {"verdict": "suspicious", "malware_type": "unknown", "supporting_evidence": "FLAG1",
                    "secondary_evidence": "none", "missing_information": "Chưa quan sát APK khi chạy."}, "test-model"

        with (
            TemporaryDirectory() as directory,
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.read_apk", side_effect=read) as scan,
            patch("core.scan_service.request_provider", side_effect=model),
        ):
            result = check_upload(data, api_key="fixture", db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        self.assertEqual(scan.call_count, 3)
        self.assertNotIn("apk", result)
        apk_row = next(row for row in scan_rows(result) if row["source"] == "Phân tích APK trong ZIP")
        self.assertIn("3/3 APK", apk_row["detail"])
        self.assertEqual(detection_answer(result)[1], "Có dấu hiệu đáng ngờ")
        self.assertIn("bundle.zip › nested.bin", detection_answer(result)[2])
        self.assertEqual(result["report"]["zip_member_index"], 10)
        self.assertEqual(result["report"]["supporting_evidence"], "FLAG1")
        self.assertIn("APK thứ 3 trong ZIP", review_evidence(result)[0][1])
        flag = next(item for item in result["evidence"] if item["id"] == "FLAG1")
        with patch.dict(flag, detail=flag["detail"].replace("APK thứ 3", "Tệp thứ 10")):
            self.assertIn("APK thứ 3 trong ZIP", review_evidence(result)[0][1])
        self.assertFalse(scan.call_args.args[0].exists())

    def test_zip_apk_limit_is_reported_as_incomplete(self):
        apk = zip_contents({"AndroidManifest.xml": b"manifest", "classes.dex": b"DEX"})
        data = zip_contents({f"sample-{index}.apk": apk for index in range(MAX_ZIP_APK_FILES + 1)})
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        android = {"status": "completed", "incomplete": False, "detail": "Đã đọc quyền và mã DEX."}
        with (
            TemporaryDirectory() as directory,
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.read_apk", return_value=android) as scan,
            patch("core.scan_service.generate_report", return_value=(None, None)),
        ):
            result = check_upload(data, db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        self.assertEqual(scan.call_count, MAX_ZIP_APK_FILES)
        self.assertEqual({call.kwargs["deadline"] for call in scan.call_args_list}, {scan.call_args.kwargs["deadline"]})
        self.assertEqual(detection_answer(result)[1], "Quét chưa đầy đủ")
        self.assertIn(f"{MAX_ZIP_APK_FILES}/{MAX_ZIP_APK_FILES + 1} APK", " ".join(coverage_notes(result)))

    def test_zip_apk_buffer_budget_keeps_room_for_smaller_later_apks(self):
        small_apk = zip_contents({"AndroidManifest.xml": b"manifest", "classes.dex": b"DEX"})
        larger_apk = zip_contents({"AndroidManifest.xml": b"manifest", "classes.dex": b"DEX" * len(small_apk)})
        data = zip_contents({"large.apk": larger_apk, "small.apk": small_apk})
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        android = {"status": "completed", "incomplete": False, "detail": "Đã đọc quyền và mã DEX."}
        with (
            TemporaryDirectory() as directory,
            patch("core.scan_service.MAX_ZIP_APK_CANDIDATE_BYTES", len(small_apk)),
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.read_apk", return_value=android) as scan,
            patch("core.scan_service.generate_report", return_value=(None, None)),
        ):
            result = check_upload(data, db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        scan.assert_called_once()
        self.assertIn("1/2 APK", " ".join(coverage_notes(result)))
        selected = result["zip_apk"]["files"][0]["member_index"]
        self.assertEqual(result["zip_members"][selected - 1]["name"], "small.apk")

    def test_larger_zip_apk_keeps_its_place_even_when_skipped(self):
        large_apk = zip_contents({"AndroidManifest.xml": b"manifest", "classes.dex": bytes(600)})
        small_apk = zip_contents({"AndroidManifest.xml": b"manifest", "classes.dex": b"dex"})
        data = zip_contents({"large.apk": large_apk, "small.apk": small_apk})
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        android = {"status": "completed", "incomplete": False, "detail": "Đã đọc quyền và mã DEX."}
        with (
            TemporaryDirectory() as directory,
            patch("scanners.yara_scan.MAX_ZIP_ENTRY_BYTES", 512),
            patch("scanners.yara_scan.MAX_APK_DEX_YARA_BYTES", 640),
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.read_apk", return_value=android),
            patch("core.scan_service.generate_report", return_value=(None, None)),
        ):
            database = Path(directory) / "scan.sqlite"
            with patch("scanners.yara_scan.MAX_ZIP_APK_ENTRY_BYTES", len(large_apk)):
                complete = check_upload(data, db_path=database, verify_publisher=False)
            with patch("scanners.yara_scan.MAX_ZIP_APK_ENTRY_BYTES", len(large_apk) - 1):
                partial = check_upload(data, db_path=database, verify_publisher=False)

        self.assertEqual(complete["zip_apk"]["total"], 2)
        self.assertEqual(len(complete["zip_apk"]["files"]), 2)
        self.assertEqual(complete["yara"]["archive_members_checked"], 6)
        self.assertEqual(partial["zip_apk"]["total"], 2)
        self.assertEqual(len(partial["zip_apk"]["files"]), 1)
        self.assertIn("1/2 APK", " ".join(coverage_notes(partial)))
        for result in (complete, partial):
            selected = result["zip_apk"]["files"][-1]["member_index"]
            self.assertEqual(result["zip_members"][selected - 1]["name"], "small.apk")
            self.assertEqual(zip_member_location(result, selected), "APK thứ 2 trong ZIP")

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

    def test_each_large_file_engine_uses_a_file_path_and_its_own_budget(self):
        forge = Mock()
        forge.match.return_value = []
        with (
            TemporaryDirectory() as directory,
            patch("scanners.yara_scan.match_content", return_value=[]) as local,
            patch("scanners.yara_scan.start_scan", return_value=ForgeScan(forge)),
        ):
            sample = Path(directory) / "sample.bin"
            sample.write_bytes(b"fixture")
            result = scan_with_yara(sample, 500 * MIB)
        local.assert_called_once_with(b"fixture", sample=sample, timeout=LARGE_YARA_SECONDS)
        forge.match.assert_called_once_with(filepath=str(sample), timeout=LARGE_FORGE_SECONDS)
        self.assertEqual(result["status"], "undetected")
        self.assertEqual(result["forge"]["status"], "undetected")

    def test_base_yara_timeout_still_allows_forge_core_to_scan(self):
        forge = Mock()
        forge.match.return_value = []
        with (
            TemporaryDirectory() as directory,
            patch("scanners.yara_scan.match_content", side_effect=yara.TimeoutError),
            patch("scanners.yara_scan.start_scan", return_value=ForgeScan(forge)),
        ):
            sample = Path(directory) / "sample.bin"
            sample.write_bytes(b"fixture")
            result = scan_with_yara(sample, LARGE_FILE_SCAN_BYTES + 1)
        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["forge"]["status"], "undetected")

    def test_yara_finding_reaches_ui_and_llm_when_clamav_reports_clear(self):
        antivirus = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        document = zip_contents({"sample.pdf": PDF_WITH_MARKERS}, compression=ZIP_DEFLATED)
        with TemporaryDirectory() as directory:
            with patch("core.scan_service.scan_antivirus", return_value=antivirus):
                with patch("core.scan_service.generate_report", return_value=(None, None)) as report:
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

    def test_forge_finding_reaches_model_and_names_archive_member(self):
        rules = yara.compile(source='rule Fixture { strings: $s = "forge fixture marker" condition: $s }')
        archive = zip_contents({"README.txt": "Hello", "marker.txt": "forge fixture marker"}, compression=ZIP_DEFLATED)
        antivirus = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}

        def model(messages, schema, api_key, ollama_url):
            facts = json.loads(messages[1]["content"])["facts"]
            self.assertIn("YARA Forge Core", facts["FLAG1"])
            self.assertIn("Tệp thứ 2", facts["FLAG1"])
            return {
                "verdict": "suspicious", "malware_type": "unknown", "supporting_evidence": "FLAG1",
                "secondary_evidence": "none", "missing_information": "Chưa quan sát hành vi khi chạy tệp.",
            }, "test-model"

        with (
            TemporaryDirectory() as directory,
            patch("scanners.yara_scan.start_scan", return_value=ForgeScan(rules)),
            patch("core.scan_service.scan_antivirus", return_value=antivirus),
            patch("core.scan_service.request_provider", side_effect=model) as provider,
        ):
            result = check_upload(archive, api_key="fixture-key", db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        provider.assert_called_once()
        rows = {row["source"]: row for row in scan_rows(result)}
        self.assertEqual(rows["YARA"]["status"], "undetected")
        self.assertEqual(rows["YARA Forge Core"]["status"], "suspicious")
        self.assertIn("2/2", rows["YARA Forge Core"]["detail"])
        self.assertEqual(review_evidence(result)[0][0], "YARA Forge Core")
        self.assertIn("marker.txt", scan_summary(result)[2])
        self.assertEqual(result["report"]["zip_member_index"], 2)
        self.assertEqual(result["report"]["malware_type"], "unknown")

    def test_forge_budget_does_not_stop_the_original_zip_checks(self):
        archive = zip_contents({"sample.pdf": PDF_WITH_MARKERS})
        with TemporaryDirectory() as directory, patch("scanners.yara_scan.start_scan", return_value=ForgeScan(object())), \
                patch("scanners.yara_forge.SCAN_SECONDS", 0):
            sample = Path(directory) / "sample.zip"
            sample.write_bytes(archive)
            result = scan_with_yara(sample, len(archive))
        self.assertEqual(result["status"], "suspicious")
        self.assertEqual(result["archive_members_checked"], 1)
        self.assertEqual(result["forge"]["status"], "partial")
        self.assertIn("0/1", result["forge"]["detail"])

    def test_archive_scan_keeps_findings_and_reports_unread_entries(self):
        payload = zip_contents(
            {"sample.pdf": PDF_WITH_MARKERS, "large.txt": b"x" * 100}, compression=ZIP_DEFLATED,
        )
        with TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.zip"
            sample.write_bytes(payload)
            with patch("scanners.yara_scan.MAX_ZIP_ENTRY_BYTES", len(PDF_WITH_MARKERS)):
                result = scan_with_yara(sample, len(payload))
        self.assertEqual(result["status"], "suspicious")
        self.assertTrue(result["archive_incomplete"])
        self.assertIn("kiểm tra 1/2 tệp", result["archive_detail"])
        self.assertIn("vượt giới hạn", result["archive_detail"])
        checked = {"antivirus": {"status": "clear"}, "yara": result}
        self.assertTrue(any(note.startswith("YARA · ") for note in coverage_notes(checked)))

    def test_larger_apk_dex_uses_the_shared_archive_budget(self):
        dex = b"dex\n039\0" + bytes(592)
        apk = zip_contents(
            {"AndroidManifest.xml": b"fixture", "classes2.dex": dex, "other.bin": bytes(600)},
            compression=ZIP_DEFLATED,
        )
        standalone = zip_contents({"classes2.dex": dex})
        nested = zip_contents({"test.apk": apk}, compression=ZIP_DEFLATED)
        with (
            TemporaryDirectory() as directory,
            patch("scanners.yara_scan.MAX_ZIP_ENTRY_BYTES", 512),
            patch("scanners.yara_scan.MAX_APK_DEX_YARA_BYTES", 640),
        ):
            path = Path(directory) / "sample.bin"
            uploaded_members = []

            def collect(member, data):
                uploaded_members.append((member, data))
                return len(uploaded_members), False

            path.write_bytes(apk)
            result = scan_with_yara(path, len(apk), on_member=collect)
            self.assertEqual((result["archive_members_checked"], result["archive_members_total"]), (2, 3))
            self.assertIn((("classes2.dex",), dex), uploaded_members)
            with patch("scanners.yara_scan.MAX_ZIP_CONTENT_BYTES", 600):
                result = scan_with_yara(path, len(apk))
                self.assertEqual(result["archive_members_checked"], 1)
            path.write_bytes(standalone)
            self.assertEqual(scan_with_yara(path, len(standalone))["archive_members_checked"], 0)
            path.write_bytes(nested)
            # A DEX in a nested APK gets the same limit as in a directly uploaded APK.
            result = scan_with_yara(path, len(nested))
            self.assertEqual((result["archive_members_checked"], result["archive_members_total"]), (3, 4))

    def test_nested_members_are_scanned_and_limits_are_reported_as_partial(self):
        inner = zip_contents({"sample.pdf": PDF_WITH_MARKERS}, compression=ZIP_DEFLATED)
        payload = zip_contents({"nested.zip": inner}, compression=ZIP_DEFLATED)
        with TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.zip"
            sample.write_bytes(payload)
            nested = scan_with_yara(sample, len(payload))
            with patch("scanners.yara_scan.MAX_ZIP_NESTING", 0):
                too_deep = scan_with_yara(sample, len(payload))
            with patch("scanners.archives.zip_profile.MAX_ZIP_METADATA_BYTES", 30):
                limited = scan_with_yara(sample, len(payload))
        self.assertEqual(nested["status"], "suspicious")
        self.assertEqual(nested["archive_members_checked"], 2)
        self.assertFalse(nested["archive_incomplete"])
        self.assertEqual(too_deep["status"], "partial")
        self.assertIn("ZIP lồng", too_deep["archive_detail"])
        self.assertEqual(limited["status"], "partial")
        self.assertIn("Bảng thông tin ZIP", limited["archive_detail"])

    def test_nested_alert_keeps_member_path_for_the_ui_and_ai(self):
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        payload = zip_contents({"nested.zip": zip_contents({"docs/example.pdf": PDF_WITH_MARKERS})})
        with (
            TemporaryDirectory() as directory,
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.generate_report", return_value=(None, None)),
        ):
            result = check_upload(payload, db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        path = "nested.zip › docs/example.pdf"
        self.assertEqual(result["zip_members"][-1]["name"], path)
        self.assertIn(path, scan_summary(result)[2])
        flag = next(item for item in result["evidence"] if item["id"] == "FLAG1")
        self.assertEqual(flag["zip_member_index"], 2)
        self.assertNotIn(path, evidence_context(result).facts["FLAG1"])

    def test_nested_known_zip_bomb_hash_stops_before_reading_its_members(self):
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        inner = zip_contents({"never-read.pdf": PDF_WITH_MARKERS})
        signature = {"sha256": sha256(inner).hexdigest(), "label": "Test match", "family": "Fixture",
                     "type": "ZIP bomb", "simulated": False, "description": "Dấu vân tay kiểm thử."}
        with (
            TemporaryDirectory() as directory,
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.published_zip_bomb", side_effect=lambda digest: signature if digest == signature["sha256"] else None),
            patch("core.scan_service.generate_report", return_value=(None, None)),
        ):
            result = check_upload(zip_contents({"inner.zip": inner}), db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        self.assertEqual([member["name"] for member in result["zip_members"]], ["inner.zip"])
        self.assertEqual(result["zip_members"][0]["signature"], signature)
        self.assertNotIn("findings", result["yara"])

    def test_zip_checks_yara_and_signatures_after_the_first_batch(self):
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        simulated = (Path(__file__).resolve().parents[1] / "samples" / "demo_trojan.exe").read_bytes()
        entries = {f"first-{i}.txt": f"Benign {i}" for i in range(64)}
        entries["later.pdf"] = PDF_WITH_MARKERS
        entries.update({f"second-{i}.txt": f"Benign {i}" for i in range(64)})
        entries["last.exe"] = simulated
        batches = []

        def track_lookup(digests, db_path):
            keys = tuple(digests)
            batches.append(len(keys))
            return lookup_signatures(keys, db_path)

        with (
            TemporaryDirectory() as directory,
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.lookup_signatures", side_effect=track_lookup),
            patch("core.scan_service.read_ghidra", return_value=(None, None)),
            patch("core.scan_service.generate_report", return_value=(None, None)),
        ):
            result = check_upload(zip_contents(entries), db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        self.assertEqual(batches, [64, 64, 2])
        yara = result["yara"]
        self.assertEqual(yara["archive_members_checked"], 130)
        self.assertFalse(yara["archive_incomplete"])
        self.assertEqual(yara["findings"][0]["rule"], "PDF_OpenAction_And_JavaScript")
        self.assertEqual(result["zip_members"][-1]["signature"]["label"], "DEMO-02")
        hash_row = next(row for row in scan_rows(result) if row["source"] == "Chữ ký SHA-256 trong ZIP")
        self.assertIn("130/130", hash_row["detail"])
        self.assertFalse(hash_row["incomplete"])

    def test_suspicious_zip_profile_skips_expansion(self):
        antivirus = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        archive = zip_contents({"sample.pdf": PDF_WITH_MARKERS}, compression=ZIP_DEFLATED)
        with TemporaryDirectory() as directory:
            with (
                patch("core.scan_service.scan_antivirus", return_value=antivirus),
                patch("core.scan_service.generate_report", return_value=(None, None)),
                patch("core.scan_service.inspect_zip_profile", return_value={"status": "suspicious", "detail": ZIP_SIZE_WARNING}),
                patch("core.scan_service.scan_with_yara") as yara,
            ):
                result = check_upload(archive, db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
                yara.assert_not_called()
        self.assertEqual(result["yara"]["status"], "skipped")

    def test_zip_members_get_hashes_and_ai_warning_names_the_second_pe(self):
        samples = Path(__file__).resolve().parents[1] / "samples"
        exe = (samples / "hello.exe").read_bytes()
        second = exe + b"Distinct benign fixture"
        simulated = (samples / "demo_trojan.exe").read_bytes()
        data = zip_contents(
            {"../first.exe": exe, "second.exe": second, "sample.exe": simulated}, compression=ZIP_DEFLATED,
        )
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        staged = []

        def analyze(folder, *, batch):
            staged.append(folder)
            self.assertTrue(batch)
            self.assertEqual(sorted(path.name for path in folder.iterdir()), [
                "member-0001.exe", "member-0002.exe", "member-0003.exe",
            ])
            self.assertEqual((folder / "member-0002.exe").read_bytes(), second)
            evidence = {"focus_basis": "main", "calls": [], "imports": []}
            return {"files": {
                "member-0001.exe": {"status": "completed", "evidence": evidence},
                "member-0002.exe": {"status": "completed", "evidence": {
                    **evidence, "external_calls": ["IsDebuggerPresent", "WinHttpSendRequest", "CreateProcessW"],
                }},
                "member-0003.exe": {"status": "timeout"},
            }}, None

        def model(messages, schema, api_key, ollama_url):
            context = json.loads(messages[1]["content"])
            self.assertIn("tệp thứ 2 trong ZIP", context["facts"]["FLAG1"])
            self.assertNotIn("second.exe", str(messages))
            return {
                "verdict": "suspicious", "malware_type": "unknown", "supporting_evidence": "FLAG1",
                "secondary_evidence": "GHIDRA", "missing_information": "Chưa quan sát hành vi khi chạy tệp.",
            }, "test-model"

        with (
            TemporaryDirectory() as directory,
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.read_ghidra", side_effect=analyze),
            patch("core.scan_service.request_provider", side_effect=model),
        ):
            result = check_upload(data, api_key="fixture-key", db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        self.assertEqual([row["sha256"] for row in result["zip_members"]], [sha256(payload).hexdigest() for payload in (exe, second, simulated)])
        self.assertEqual(result["zip_members"][2]["signature"]["label"], "DEMO-02")
        self.assertIsNone(result["signature"])
        self.assertEqual(len(staged), 1)
        self.assertFalse(staged[0].exists())
        self.assertEqual(scan_summary(result)[:2], ("warning", "Cần kiểm tra thêm"))
        self.assertIn("second.exe", scan_summary(result)[2])
        self.assertEqual(review_evidence(result)[0][0], "Ghidra qua MCP")
        context = evidence_context(result)
        self.assertIn("bên trong ZIP", context.facts["GHIDRA"])
        self.assertEqual(context.finding_sources, {"FLAG1"})
        self.assertEqual(context.type_sources, {})
        self.assertEqual(result["report"]["zip_member_index"], 2)
        self.assertEqual([entry["status"] for entry in result["zip_ghidra"]], ["completed", "completed", "timeout"])
        self.assertTrue(any(note.startswith("Ghidra qua MCP ·") for note in coverage_notes(result)))

    def test_zip_batch_limit_and_separate_call_sets(self):
        exe = (Path(__file__).resolve().parents[1] / "samples" / "hello.exe").read_bytes()
        data = zip_contents({f"sample-{index}.exe": exe + bytes([index]) for index in range(MAX_ZIP_PE_FILES + 1)})
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}

        def analyze(folder, *, batch):
            paths = sorted(folder.iterdir())
            self.assertTrue(batch)
            self.assertEqual(len(paths), MAX_ZIP_PE_FILES)
            return {"files": {
                path.name: {"status": "completed", "evidence": {
                    "focus_basis": "main", "calls": [], "imports": [],
                    "external_calls": ["CreateProcessW"] if index == 0 else ["URLDownloadToFileW"],
                }}
                for index, path in enumerate(paths)
            }}, None

        with (
            TemporaryDirectory() as directory,
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.read_ghidra", side_effect=analyze),
            patch("core.scan_service.generate_report", return_value=(None, None)),
        ):
            result = check_upload(data, db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        self.assertEqual(result["zip_pe_count"], MAX_ZIP_PE_FILES + 1)
        self.assertEqual(scan_summary(result)[:2], ("warning", "Chưa kiểm tra hết tệp ZIP"))
        self.assertFalse(any(item["id"].startswith("FLAG") for item in result["evidence"]))

    def test_zip_reserves_a_ghidra_slot_for_a_later_forge_hit(self):
        exe = (Path(__file__).resolve().parents[1] / "samples" / "hello.exe").read_bytes()
        marker = b"Scanner scheduling fixture"
        members = {f"clean-{index}.exe": exe + bytes([index]) for index in range(MAX_ZIP_PE_FILES)}
        members["later.exe"] = exe + marker
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        forge = yara.compile(source='rule Fixture { strings: $s = "Scanner scheduling fixture" condition: $s }')

        def analyze(folder, *, batch):
            self.assertTrue(batch)
            files = sorted(folder.iterdir())
            self.assertEqual(len(files), MAX_ZIP_PE_FILES)
            self.assertEqual(files[0].read_bytes(), exe + marker)
            evidence = {"focus_basis": "main", "calls": [], "imports": []}
            return {"files": {file.name: {"status": "completed", "evidence": evidence} for file in files}}, None

        with (
            TemporaryDirectory() as directory,
            patch("scanners.yara_scan.start_scan", return_value=ForgeScan(forge)),
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.read_ghidra", side_effect=analyze),
            patch("core.scan_service.generate_report", return_value=(None, None)),
        ):
            data = zip_contents(members, compression=ZIP_DEFLATED)
            result = check_upload(data, db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
        self.assertEqual(result["zip_ghidra"][-1]["member_index"], MAX_ZIP_PE_FILES + 1)
        self.assertIn("later.exe", scan_summary(result)[2])

    def test_zip_checks_all_copies_with_one_ghidra_scan_per_distinct_binary(self):
        exe = (Path(__file__).resolve().parents[1] / "samples" / "hello.exe").read_bytes()
        members = {f"copy-{index}.exe": exe for index in range(4)}
        members["distinct.exe"] = exe + b"Distinct benign fixture"
        data = zip_contents(members, compression=ZIP_DEFLATED)
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        evidence = {"focus_basis": "main", "calls": [], "imports": []}

        for status in ("completed", "timeout"):
            with (
                self.subTest(status=status), TemporaryDirectory() as directory,
                patch("core.scan_service.scan_antivirus", return_value=av),
                patch("core.scan_service.generate_report", return_value=(None, None)),
                patch("core.scan_service.read_ghidra") as ghidra,
            ):
                def analyze(folder, *, batch):
                    self.assertTrue(batch)
                    self.assertEqual([path.read_bytes() for path in sorted(folder.iterdir())], [exe, members["distinct.exe"]])
                    return {"files": {
                        "member-0001.exe": {"status": status, "evidence": evidence},
                        "member-0002.exe": {"status": "completed", "evidence": evidence},
                    }}, None

                ghidra.side_effect = analyze
                result = check_upload(data, db_path=Path(directory) / "scan.sqlite", verify_publisher=False)
                ghidra.assert_called_once()
                reports = result["zip_ghidra"]
                self.assertEqual([entry["member_index"] for entry in reports], [1, 2, 3, 4, 5])
                self.assertEqual([entry["status"] for entry in reports], [status] * 4 + ["completed"])
                aliases = [entry["reused_from_member_index"] for entry in reports if "reused_from_member_index" in entry]
                self.assertEqual(aliases, [1, 1, 1] if status == "completed" else [])
                ghidra_row = next(row for row in scan_rows(result) if row["source"] == "Ghidra qua MCP")
                self.assertIn("5/5" if status == "completed" else "1/5", ghidra_row["detail"])

    def test_a_published_member_hash_is_distinct_from_an_outer_hash_match(self):
        payload = b"benign fixture for a mocked published hash"
        signature = {
            "sha256": sha256(payload).hexdigest(), "label": "TEST-HASH", "family": "Fixture",
            "type": "Trojan", "description": "Trùng mẫu đã biết trong kiểm thử.", "simulated": False,
        }
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        with (
            TemporaryDirectory() as directory,
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.lookup_signatures", return_value={signature["sha256"]: signature}),
            patch("core.scan_service.generate_report", return_value=(None, None)),
        ):
            result = check_upload(
                zip_contents({"sample.txt": payload}), db_path=Path(directory) / "scan.sqlite", verify_publisher=False,
            )
        self.assertIsNone(result["signature"])
        self.assertEqual(scan_summary(result)[:2], ("error", "Phát hiện tệp nguy hiểm trong ZIP"))
        context = evidence_context(result)
        self.assertEqual(context.finding_sources, {"ZIP_SHA"})
        self.assertEqual(context.type_sources, {"trojan": "ZIP_SHA"})
