from unittest import TestCase
from unittest.mock import patch

from ai.llm_review import evidence_context, make_review_request, validate_review
from scanners.windows.release_provenance import WINGET_PACKAGES, lookup_winget_release, manifest_hashes, winget_catalog
from core.scan_outcomes import provenance_rows, review_evidence, review_gap


DIGEST = "d" * 64
PACKAGE = WINGET_PACKAGES[0]
VERSION = PACKAGE.reference_version


class ReleaseProvenanceTests(TestCase):
    def test_reference_installer_can_be_verified_without_live_github_access(self):
        digest = "ce3267f5c4e7e42f847e00f4b20234da6150647203033cdde34a69593efc3152"
        with patch("scanners.windows.release_provenance.winget_catalog", return_value=({}, False)) as live:
            matched = lookup_winget_release(digest.upper())
            live.assert_not_called()
            self.assertEqual(matched["package"], "Notepad++.Notepad++")
            self.assertEqual(matched["version"], "8.9.9.1")
            self.assertNotIn("/master/", matched["source"])
            self.assertEqual(lookup_winget_release("0" + digest[1:])["status"], "unavailable")

    def test_winget_matches_the_full_installer_fingerprint(self):
        manifest = f"""
PackageIdentifier: {PACKAGE.identifier}
PackageVersion: {VERSION}
Installers:
  - Architecture: x64
    InstallerSha256: {DIGEST.upper()}
"""
        with patch("scanners.windows.release_provenance.reference_bytes", return_value=manifest.encode()):
            known = manifest_hashes(PACKAGE, VERSION)
        with patch("scanners.windows.release_provenance.winget_catalog", return_value=(known, True)):
            self.assertEqual(lookup_winget_release(DIGEST)["version"], VERSION)
            missing = lookup_winget_release("c" + DIGEST[1:])
            self.assertEqual(missing["status"], "no_match")
            self.assertIn("Python 3.14", missing["catalog_scope"])

    def test_catalog_combines_package_manifests_and_retains_matches_during_a_partial_lookup(self):
        def mock_reference(package, version):
            if package.display_name == "VLC":
                return {}
            digest = "d" * 64 if package == PACKAGE else "e" * 64
            return {digest: {"status": "matched", "package": package.identifier, "version": version}}

        winget_catalog.cache_clear()
        self.addCleanup(winget_catalog.cache_clear)
        with patch("scanners.windows.release_provenance.recent_versions", side_effect=lambda package: ([package.reference_version], True)), \
            patch("scanners.windows.release_provenance.manifest_hashes", side_effect=mock_reference):
            catalog, complete = winget_catalog(0)
        self.assertFalse(complete)
        self.assertEqual(catalog[DIGEST]["package"], PACKAGE.identifier)
        self.assertNotEqual(catalog["e" * 64]["package"], PACKAGE.identifier)
        with patch("scanners.windows.release_provenance.winget_catalog", return_value=(catalog, complete)):
            self.assertEqual(lookup_winget_release(DIGEST)["status"], "matched")
            self.assertEqual(lookup_winget_release("c" * 64)["status"], "unavailable")

    def test_verified_source_and_timeout_both_appear_in_the_assessment(self):
        result = {
            "signature": None,
            "antivirus": {"status": "partial", "reason": "timeout", "signature": "Heuristics.Limits.Exceeded.MaxScanTime"},
            "pe_state": "headers",
            "authenticode": {"status": "valid", "publisher": "OCBASE"},
            "winget": {"status": "matched", "publisher": "OCBASE", "package": PACKAGE.identifier, "version": VERSION},
            "evidence": [{"id": "AV", "label": "ClamAV", "detail": "ClamAV hết thời gian."}],
        }
        result["evidence"].extend(
            {"id": row["id"], "label": row["source"], "detail": row["detail"]} for row in provenance_rows(result)
        )
        context = evidence_context(result)
        self.assertEqual(context.verdicts, ["inconclusive"])
        report = validate_review({
            "verdict": "inconclusive", "malware_type": "unknown",
            "supporting_evidence": "AV", "secondary_evidence": "none",
        }, context)

        self.assertEqual(report["evidence_ids"], ["AV", "CERT", "WINGET"])
        self.assertIn(VERSION, report["assessment"])
        self.assertIn("OCBASE", report["assessment"])
        self.assertIn("chưa được quét đầy đủ", report["missing_information"])

        messages, schema = make_review_request(context)
        self.assertEqual(schema["properties"]["capability_evidence"]["enum"], ["OCCT_PURPOSE"])
        self.assertIn("tạo tải cao", messages[1]["content"])
        reviewed = validate_review({
            "verdict": "inconclusive", "malware_type": "unknown",
            "supporting_evidence": "AV", "secondary_evidence": "none",
            "capability_evidence": "OCCT_PURPOSE",
        }, context)
        self.assertIn("tạo tải cao", reviewed["capability"])
        self.assertEqual(review_evidence({**result, "report": reviewed}), [
            ("Nguồn tệp", f"Khớp OCCT {VERSION} trên WinGet, chữ ký OCBASE hợp lệ."),
            ("ClamAV", "Bộ quét hết thời gian."),
        ])
        self.assertEqual(review_gap({**result, "bits": 64}), "Chưa quét đủ và chưa quan sát tệp khi chạy.")
        result["authenticode"]["publisher"] = "Other publisher"
        self.assertFalse(evidence_context(result).verified_origin)
        self.assertNotIn("OCCT_PURPOSE", evidence_context(result).capabilities)
        result["authenticode"]["publisher"] = "OCBASE"
        result["antivirus"].update(status="detected", reason=None, signature="Win.Trojan.Example")
        context = evidence_context(result)
        self.assertNotIn("no_signs", context.verdicts)
        report = validate_review({
            "verdict": "malware_likely", "malware_type": "trojan",
            "supporting_evidence": "AV", "secondary_evidence": "none",
        }, context)
        self.assertIn("Win.Trojan.Example", report["assessment"])
        self.assertEqual(report["evidence_ids"], ["AV", "CERT", "WINGET"])

    def test_clean_verified_installer_explains_signer_fingerprint_and_scan_limit(self):
        package = next(package for package in WINGET_PACKAGES if package.display_name == "Notepad++")
        result = {
            "signature": None,
            "antivirus": {"status": "clear", "signature": None},
            "authenticode": {"status": "valid", "publisher": "NOTEPAD++"},
            "winget": {"status": "matched", "publisher": package.publisher, "package": package.identifier,
                       "version": package.reference_version},
            "evidence": [{"id": "AV", "detail": "ClamAV đã quét và chưa phát hiện mã độc."}],
        }

        context = evidence_context(result)
        messages, schema = make_review_request(context)
        self.assertEqual(schema["properties"]["verdict"]["enum"], ["no_signs"])
        self.assertEqual(schema["properties"]["supporting_evidence"]["enum"], ["WINGET"])
        self.assertIn("NOTEPAD++ là bên ký bộ cài", messages[1]["content"])
        review = validate_review({
            "verdict": "no_signs", "malware_type": "unknown",
            "supporting_evidence": "WINGET", "secondary_evidence": "none",
        }, context)
        self.assertEqual(review["evidence_ids"], ["AV", "CERT", "WINGET"])
        self.assertIn("phần dữ liệu đã ký còn nguyên vẹn", review["assessment"])
        self.assertIn(package.reference_version, review["assessment"])
        self.assertIn("cùng nội dung với bộ cài", review["assessment"])
        self.assertIn("ClamAV đã quét và chưa phát hiện", review["assessment"])
        self.assertIn("Hành vi của tệp khi chạy chưa được quan sát", review["missing_information"])
