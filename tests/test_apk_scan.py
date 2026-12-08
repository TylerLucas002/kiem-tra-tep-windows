from io import BytesIO
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from apk_scan import APK_SOURCE, PERMISSION_PREFIX, android_findings, dex_references, inspect_apk
from llm_review import evidence_context, validate_review
from scan_outcomes import review_evidence, scan_summary
from scan_service import check_upload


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


class ApkScanTests(TestCase):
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
            with patch("apk_scan.manifest_metadata", return_value=("test.fixture", [PERMISSION_PREFIX + "SEND_SMS"], False)):
                reference_only = inspect_apk(path)
                with patch("apk_scan.scan_sensitive_calls", side_effect=[({}, False), (example, False)]):
                    android = inspect_apk(path)
            with patch("apk_scan.manifest_metadata", return_value=("test.fixture", [PERMISSION_PREFIX + "INTERNET"], False)):
                no_match = inspect_apk(path)
            av = {"engine": "ClamAV", "status": "clear", "signature": None, "database_checked_at": None}
            with (
                patch("scan_service.scan_antivirus", return_value=av),
                patch("scan_service.read_apk", return_value=android) as scan,
                patch("scan_service.generate_report", return_value=(None, None)),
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

    def test_unread_dex_remains_partial(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.apk"
            with ZipFile(path, "w") as apk:
                apk.writestr("AndroidManifest.xml", b"fixture")
                apk.writestr("classes.dex", b"malformed")
            with patch("apk_scan.manifest_metadata", return_value=("test.fixture", [], False)):
                android = inspect_apk(path)
        self.assertEqual(android["status"], "partial")
        self.assertIn("0/1", android["detail"])
