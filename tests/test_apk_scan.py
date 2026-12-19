from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack, pack_into
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch
from zipfile import ZipFile

from scanners.android.apk_scan import (
    APK_SOURCE, INSTALL_COMMIT, INSTALL_PERMISSION, PERMISSION_PREFIX, android_findings,
    apk_installation_context, dex_references, inspect_apk, native_features,
)
from ai.llm_review import evidence_context, make_review_request, validate_review
from core.scan_outcomes import detection_answer, review_evidence, scan_rows, scan_summary
from core.scan_service import check_upload


def dex_with_reference(owner, name):
    # Enough of a DEX file to exercise the reference tables. It has no application bytecode.
    body = bytes([len(owner)]) + owner + b"\0" + bytes([len(name)]) + name + b"\0"
    data = bytearray(132) + body
    data[:8] = b"dex\n035\0"
    pack_into("<III", data, 32, len(data), 112, 0x12345678)
    pack_into("<II", data, 56, 2, 112)
    pack_into("<II", data, 64, 1, 120)
    pack_into("<II", data, 88, 1, 124)
    pack_into("<II", data, 104, len(body), 132)
    pack_into("<II", data, 112, 132, 134 + len(owner))
    pack_into("<HHI", data, 124, 0, 0, 1)
    return data


def elf_with_imports(names, *, flags=4):
    # Header and symbol tables only. The fixture contains no machine instructions.
    data = bytearray(64 + 56)
    data[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    section_names = b"\0.shstrtab\0.dynstr\0.dynsym\0"
    section_names_offset = len(data)
    data.extend(section_names)
    strings = bytearray(b"\0")
    symbols = bytearray(24)
    for name in names:
        symbols.extend(pack("<IBBHQQ", len(strings), 0x12, 0, 0, 0, 0))
        strings.extend(name.encode("ascii") + b"\0")
    strings_offset = len(data)
    data.extend(strings)
    symbols_offset = len(data)
    data.extend(symbols)
    sections_offset = len(data)
    data.extend(bytes(64))
    data.extend(pack("<IIQQQQIIQQ", 1, 3, 0, 0, section_names_offset, len(section_names), 0, 0, 1, 0))
    data.extend(pack("<IIQQQQIIQQ", 11, 3, 0, 0, strings_offset, len(strings), 0, 0, 1, 0))
    data.extend(pack("<IIQQQQIIQQ", 19, 11, 0, 0, symbols_offset, len(symbols), 2, 1, 8, 24))
    pack_into("<HHIQQQIHHHHHH", data, 16, 3, 183, 1, 0, 64, sections_offset, 0, 64, 56, 1, 64, 4, 1)
    pack_into("<IIQQQQQQ", data, 64, 1, flags, 0, 0, 0, len(data), len(data), 0x1000)
    return bytes(data)


class ApkScanTests(TestCase):
    def test_installation_needs_callable_evidence_and_exact_release_identity(self):
        site = {"dex": "classes.dex", "class": "fixture.Installer", "method": "install", "offset": "0x4"}
        apk = {"package": "fixture.store", "permissions": [INSTALL_PERMISSION], "sensitive_calls": {INSTALL_COMMIT: [site]}}
        reference = {"a" * 64: ("fixture.store", "Fixture 1", "https://example.org/release")}
        with patch("scanners.android.apk_scan.APP_STORE_RELEASES", reference):
            self.assertFalse(list(android_findings(apk["permissions"], False, apk["sensitive_calls"])))
            self.assertIn("chức năng bình thường", apk_installation_context(apk, "a" * 64)["detail"])
            self.assertNotIn("source", apk_installation_context(apk, "b" * 64))
            self.assertNotIn("source", apk_installation_context({**apk, "package": "fixture.other"}, "a" * 64))
            self.assertIsNone(apk_installation_context({**apk, "sensitive_calls": {}}, "a" * 64))
            self.assertIsNone(apk_installation_context({**apk, "permissions": []}, "a" * 64))

    def test_verified_store_context_reaches_ai_with_scan_limits_and_independent_alerts(self):
        archive = BytesIO()
        with ZipFile(archive, "w") as fixture:
            fixture.writestr("AndroidManifest.xml", b"fixture")
        data = archive.getvalue()
        reference = {sha256(data).hexdigest(): ("fixture.store", "Fixture 1", "https://example.org/release")}
        apk = {
            "status": "completed", "package": "fixture.store", "detail": "Đã đọc APK.", "fact": "Đã đọc APK.",
            "permissions": [INSTALL_PERMISSION], "sensitive_calls": {INSTALL_COMMIT: [{"dex": "classes.dex"}]},
        }
        yara = {"status": "partial", "detail": "YARA quét một phần.", "archive_incomplete": True,
                "archive_detail": "YARA mới kiểm tra một phần nội dung ZIP."}
        av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
        with (
            TemporaryDirectory() as directory,
            patch("scanners.android.apk_scan.APP_STORE_RELEASES", reference),
            patch("core.scan_service.scan_antivirus", return_value=av),
            patch("core.scan_service.scan_with_yara", return_value=yara),
            patch("core.scan_service.generate_report", return_value=(None, None)),
            patch("core.scan_service.read_apk", side_effect=[dict(apk), {**apk, "status": "suspicious", "warnings": ["Cảnh báo ELF độc lập."]}]),
        ):
            db = Path(directory) / "scan.sqlite"
            allowed = check_upload(data, db_path=db)
            flagged = check_upload(data, db_path=db)
        context = evidence_context(allowed)
        self.assertEqual(context.verdicts, ["no_signs"])
        self.assertEqual(context.finding_sources, {"ANDROID"})
        self.assertIn("SHA-256 khớp", context.facts["ANDROID"])
        self.assertIn("YARA chưa kiểm tra hết", context.limit)
        messages, schema = make_review_request(context)
        self.assertEqual(set(schema["properties"]), {"explanation"})
        self.assertIn("SHA-256 khớp", messages[-1]["content"])
        explanation = "Fixture là kho ứng dụng, nên việc cài ứng dụng là chức năng bình thường."
        review = validate_review({"explanation": explanation}, context)
        self.assertEqual(review["explanation"], explanation)
        self.assertEqual(review["evidence_ids"], ["AV", "ANDROID"])
        self.assertEqual(review["verdict"], "no_signs")
        self.assertEqual(detection_answer(allowed)[:2], ("warning", "Quét chưa đầy đủ"))
        self.assertIn("chức năng bình thường", review_evidence(allowed)[0][1])
        self.assertTrue(any(row["source"] == "YARA" and row["incomplete"] for row in scan_rows(allowed)))
        self.assertEqual(scan_summary(flagged)[0], "warning")
        flagged_context = evidence_context(flagged)
        self.assertEqual(flagged_context.finding_sources, {"FLAG1"})
        self.assertIn("Cảnh báo ELF", flagged_context.facts["FLAG1"])
        self.assertIn("verdict", make_review_request(flagged_context)[1]["properties"])

    def test_prepared_explanation_does_not_override_fresh_clamav_detection(self):
        archive = BytesIO()
        with ZipFile(archive, "w") as fixture:
            fixture.writestr("AndroidManifest.xml", b"fixture")
        data = archive.getvalue()
        reference = {sha256(data).hexdigest(): ("fixture.store", "Fixture 1", "https://example.org/release")}
        apk = {
            "status": "completed", "package": "fixture.store", "detail": "Đã đọc APK.", "fact": "Đã đọc APK.",
            "permissions": [INSTALL_PERMISSION], "sensitive_calls": {INSTALL_COMMIT: [{"dex": "classes.dex"}]},
        }
        preload = Mock()
        preload.done.return_value = False
        events = []
        preload.result.side_effect = lambda: events.append("preload")

        def scan(*args, **kwargs):
            events.append("scan")
            return {"status": "detected", "signature": "Fixture.Detection"}

        def model(messages, schema, *options, **kwargs):
            if set(schema["properties"]) == {"explanation"}:
                events.append("draft")
                return {"explanation": "Fixture là kho ứng dụng có chức năng cài đặt."}, "Fixture model"
            events.append("review")
            return {
                "verdict": "malware_likely", "malware_type": "unknown",
                "supporting_evidence": "AV", "secondary_evidence": "none",
            }, "Fixture model"

        with (
            TemporaryDirectory() as directory,
            patch("scanners.android.apk_scan.APP_STORE_RELEASES", reference),
            patch("core.scan_service.APP_STORE_RELEASES", reference),
            patch("core.scan_service.clamav_preload", preload),
            patch("core.scan_service.scan_antivirus", side_effect=scan),
            patch("core.scan_service.scan_with_yara", return_value={"status": "clear"}),
            patch("core.scan_service.read_apk", return_value=dict(apk)),
            patch("core.scan_service.request_review_model", side_effect=model),
        ):
            result = check_upload(data, db_path=Path(directory) / "scan.sqlite")
        self.assertCountEqual(events, ["draft", "preload", "scan", "review"])
        self.assertEqual(events[-1], "review")
        self.assertLess(events.index("preload"), events.index("scan"))
        self.assertEqual(result["report"]["verdict"], "malware_likely")
        self.assertEqual(detection_answer(result)[:2], ("error", "Phát hiện mã độc"))

    def test_native_elf_indicators_come_from_structures_and_keep_the_member_index(self):
        single = elf_with_imports(["ptrace"])
        pair = elf_with_imports(["ptrace", "process_vm_writev"])
        self.assertEqual(native_features(single), (["ptrace"], []))
        self.assertIn("process_vm_writev", native_features(pair)[1][0])
        self.assertIn("bảng vùng", native_features(elf_with_imports([], flags=7))[1][0].casefold())
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.apk"
            with ZipFile(path, "w") as apk:
                apk.writestr("AndroidManifest.xml", b"fixture")
                apk.writestr("classes.dex", dex_with_reference(b"Llocal/Demo;", b"inspect"))
                apk.writestr("lib/arm64-v8a/bad.so", b"ptrace\0process_vm_writev\0")
                apk.writestr("lib/arm64-v8a/fixture.so", pair)
            with patch("scanners.android.apk_scan.manifest_metadata", return_value=("test.fixture", [], False, None)):
                result = inspect_apk(path)
        self.assertEqual(result["status"], "suspicious")
        self.assertTrue(result["incomplete"])
        self.assertEqual([library["index"] for library in result["native_files"]], [2])
        self.assertIn("1/2", result["detail"])
        self.assertIn(".so thứ 2", result["warnings"][0])

    def test_dex_compares_the_owner_and_method_and_checks_bounds(self):
        data = dex_with_reference(b"Ljava/lang/Runtime;", b"exec")
        self.assertEqual(dex_references(bytes(data)), {"Runtime.exec"})
        self.assertEqual(dex_references(bytes(dex_with_reference(b"Llocal/Demo;", b"exec"))), set())
        pack_into("<I", data, 92, len(data))
        with self.assertRaises(ValueError):
            dex_references(bytes(data))

    def test_apk_warns_only_with_a_matched_permission_and_call_in_later_dex(self):
        archive = BytesIO()
        with ZipFile(archive, "w") as apk:
            apk.writestr("AndroidManifest.xml", b"fixture")
            apk.writestr("classes.dex", dex_with_reference(b"Ljava/lang/Runtime;", b"exec"))
            apk.writestr("classes2.dex", dex_with_reference(b"Landroid/telephony/SmsManager;", b"sendTextMessage"))
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            path = folder / "sample.apk"
            path.write_bytes(archive.getvalue())
            example = {"SmsManager.sendTextMessage": [{"class": "test.fixture", "method": "fixture", "offset": "0x4"}]}
            with patch("scanners.android.apk_scan.manifest_metadata", return_value=("test.fixture", [PERMISSION_PREFIX + "SEND_SMS"], False, None)):
                reference_only = inspect_apk(path)
                with patch("scanners.android.apk_scan.scan_sensitive_calls", side_effect=[({}, False), (example, False)]):
                    android = inspect_apk(path)
            with patch("scanners.android.apk_scan.manifest_metadata", return_value=("test.fixture", [PERMISSION_PREFIX + "INTERNET"], False, None)):
                no_match = inspect_apk(path)
            av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
            with (
                patch("core.scan_service.scan_antivirus", return_value=av),
                patch("core.scan_service.read_apk", return_value=android) as scan,
                patch("core.scan_service.generate_report", return_value=(None, None)),
            ):
                result = check_upload(archive.getvalue(), db_path=folder / "scan.sqlite", verify_publisher=False)
            scan.assert_called_once()
        self.assertEqual(android["dex_files"], ["classes.dex", "classes2.dex"])
        self.assertIn("SmsManager.sendTextMessage", reference_only["references"])
        self.assertFalse(reference_only["warnings"])
        self.assertEqual(android["sensitive_calls"]["SmsManager.sendTextMessage"][0]["dex"], "classes2.dex")
        self.assertEqual(no_match["status"], "completed")
        self.assertFalse(no_match["warnings"])
        self.assertEqual(scan_summary(result)[:2], ("warning", "Cần kiểm tra thêm"))
        self.assertEqual(review_evidence(result)[0][0], APK_SOURCE)
        context = evidence_context(result)
        self.assertEqual(context.finding_sources, {"FLAG1"})
        self.assertNotIn("test.fixture", str(context.facts))
        self.assertEqual(context.type_sources, {})
        review = validate_review({
            "verdict": "suspicious", "malware_type": "unknown", "supporting_evidence": "FLAG1",
            "secondary_evidence": "none", "capability_evidence": "ANDROID_CODE",
        }, context)
        self.assertIn("gửi SMS", review["assessment"])
        self.assertIn("chạy trên Android", review["missing_information"])

    def test_device_administration_wipe_is_distinct_from_app_data_reset(self):
        self.assertFalse(list(android_findings([], False, {"ActivityManager.clearApplicationUserData": [{}]})))
        warnings = list(android_findings([], False, {"DevicePolicyManager.wipeDevice": [{}]}))
        self.assertIn("quản trị", warnings[0])

    def test_background_monitoring_needs_both_a_dex_call_and_the_combined_permissions(self):
        permissions = [PERMISSION_PREFIX + name for name in (
            "INTERNET", "RECEIVE_BOOT_COMPLETED", "READ_SMS", "READ_CALL_LOG", "RECORD_AUDIO",
        )]
        exec_calls = [{"kind": "unresolved"}]
        findings = list(android_findings(permissions, False, {}, exec_calls=exec_calls))
        self.assertEqual(len(findings), 1)
        self.assertIn("lịch sử cuộc gọi", findings[0])
        self.assertFalse(list(android_findings(permissions, False, {})))
        self.assertFalse(list(android_findings(permissions[:-1], False, {}, exec_calls=exec_calls)))
        self.assertFalse(list(android_findings(permissions, False, {}, exec_calls=exec_calls, reset_from_button=True)))

    def test_resource_overlay_requires_a_manifest_without_code_and_a_resource_only_layout(self):
        manifest = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.overlay">'
            '<overlay android:targetPackage="android"/>'
            '<application android:hasCode="false"/>'
            '</manifest>'
        )
        cases = [
            (manifest, {}, "completed"),
            (manifest.replace('android:hasCode="false"', 'android:hasCode="true"'), {}, "partial"),
            (manifest.replace('<overlay android:targetPackage="android"/>', ""), {}, "partial"),
            (manifest.replace("</manifest>", '<uses-permission android:name="android.permission.INTERNET"/></manifest>'), {}, "partial"),
            (manifest.replace('<application android:hasCode="false"/>',
                              '<application android:hasCode="false"><receiver android:name=".Test"/></application>'), {}, "partial"),
            (manifest, {"classes.dex": b"unreadable DEX"}, "partial"),
            (manifest, {"assets/control.dat": b"test"}, "partial"),
            (manifest, {"res/raw/control.xml": b"test"}, "partial"),
            (manifest, {"lib/arm64-v8a/control.so": b"test"}, "partial"),
        ]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.apk"
            for xml, additional, expected in cases:
                with self.subTest(xml=xml, files=list(additional)):
                    with ZipFile(path, "w") as apk:
                        apk.writestr("AndroidManifest.xml", bytes((3, 0, 8, 0)))
                        apk.writestr("resources.arsc", b"fixture")
                        apk.writestr("res/drawable/icon.png", b"fixture")
                        for name, content in additional.items():
                            apk.writestr(name, content)
                    with patch("scanners.android.apk_scan.get_manifest", return_value=xml):
                        result = inspect_apk(path)
                    self.assertEqual(result["status"], expected)
                    if expected == "completed":
                        self.assertFalse(result["incomplete"])
                        self.assertEqual(result["resource_overlay"], "android")
                        self.assertIn("tài nguyên Android", result["detail"])
                    else:
                        self.assertTrue(result["incomplete"])
                        self.assertIsNone(result["resource_overlay"])

    def test_unread_dex_remains_partial(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.apk"
            with ZipFile(path, "w") as apk:
                apk.writestr("AndroidManifest.xml", b"fixture")
                apk.writestr("classes.dex", b"malformed")
            with patch("scanners.android.apk_scan.manifest_metadata", return_value=("test.fixture", [], False, None)):
                android = inspect_apk(path)
        self.assertEqual(android["status"], "partial")
        self.assertIn("0/1", android["detail"])
