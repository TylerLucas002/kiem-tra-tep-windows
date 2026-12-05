from unittest import TestCase
from unittest.mock import patch

from llm_review import evidence_context, make_review_request, validate_review
from release_provenance import WINGET_PACKAGES, lookup_winget_release, manifest_hashes, winget_catalog
from scan_outcomes import provenance_rows


DIGEST = "d" * 64
PACKAGE = WINGET_PACKAGES[0]
VERSION = PACKAGE.reference_version


class ReleaseProvenanceTests(TestCase):
    def test_winget_matches_the_full_installer_fingerprint(self):
        manifest = f"""
PackageIdentifier: {PACKAGE.identifier}
PackageVersion: {VERSION}
Installers:
  - Architecture: x64
    InstallerSha256: {DIGEST.upper()}
"""
        with patch("release_provenance.reference_bytes", return_value=manifest.encode()):
            known = manifest_hashes(PACKAGE, VERSION)
        with patch("release_provenance.winget_catalog", return_value=(known, True)):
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
        with patch("release_provenance.recent_versions", side_effect=lambda package: ([package.reference_version], True)), \
            patch("release_provenance.manifest_hashes", side_effect=mock_reference):
            catalog, complete = winget_catalog(0)
        self.assertFalse(complete)
        self.assertEqual(catalog[DIGEST]["package"], PACKAGE.identifier)
        self.assertNotEqual(catalog["e" * 64]["package"], PACKAGE.identifier)
        with patch("release_provenance.winget_catalog", return_value=(catalog, complete)):
            self.assertEqual(lookup_winget_release(DIGEST)["status"], "matched")
            self.assertEqual(lookup_winget_release("c" * 64)["status"], "unavailable")

    def test_verified_release_supports_a_possible_false_alarm_after_timeout(self):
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
        self.assertEqual(evidence_context(result).verdicts, ["inconclusive"])
        result["vendor_report"] = {
            "source": "VirusTotal API",
            "engines": [{"engine": "Demo engine", "category": "suspicious", "label": "Example.Generic"}],
            "counts": {"suspicious": 1},
        }
        context = evidence_context(result)
        report = validate_review({
            "verdict": "possible_false_positive", "malware_type": "unknown",
            "supporting_evidence": "VT", "secondary_evidence": "none",
        }, context)

        self.assertEqual(report["evidence_ids"], ["AV", "VT", "CERT", "WINGET"])
        self.assertIn("nhãn chung", report["assessment"])
        self.assertIn(VERSION, report["assessment"])
        self.assertIn("OCBASE", report["assessment"])
        self.assertIn("chưa được quét đầy đủ", report["missing_information"])
        result["vendor_report"]["engines"].append({"engine": "Second engine", "category": "malicious", "label": "Trojan.PSW.Example"})
        result["vendor_report"]["counts"]["malicious"] = 1
        mixed = evidence_context(result)
        self.assertEqual(mixed.verdicts, ["suspicious", "inconclusive"])
        reviewed = validate_review({
            "verdict": "suspicious", "malware_type": "unknown",
            "supporting_evidence": "VT", "secondary_evidence": "none",
        }, mixed)
        points = dict(reviewed["assessment_points"])
        self.assertIn("nhãn suy đoán Example.Generic", points["Vì sao vẫn cần kiểm tra"])
        self.assertIn("nhãn cụ thể Trojan.PSW.Example", points["Vì sao vẫn cần kiểm tra"])
        self.assertIn("OCBASE", points["Vì sao có thể là báo nhầm"])
        self.assertIn("WinGet", points["Vì sao có thể là báo nhầm"])
        self.assertIn("Chưa đủ căn cứ phân biệt báo nhầm với mã độc thật", reviewed["missing_information"])
        self.assertNotIn("Trojan.PSW.Example", make_review_request(mixed)[0][1]["content"])
        result["authenticode"]["publisher"] = "Other publisher"
        self.assertNotIn("possible_false_positive", evidence_context(result).verdicts)
        result["authenticode"]["publisher"] = "OCBASE"
        result["antivirus"].update(status="detected", reason=None, signature="Win.Trojan.Example")
        context = evidence_context(result)
        self.assertNotIn("possible_false_positive", context.verdicts)
        report = validate_review({
            "verdict": "malware_likely", "malware_type": "trojan",
            "supporting_evidence": "AV", "secondary_evidence": "none",
        }, context)
        self.assertIn("Win.Trojan.Example", report["assessment"])
        self.assertEqual(report["evidence_ids"], ["AV", "CERT", "WINGET", "VT"])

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
