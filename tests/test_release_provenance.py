from unittest import TestCase
from unittest.mock import patch

from llm_review import evidence_context, validate_review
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
        context = evidence_context(result)
        report = validate_review({
            "verdict": "possible_false_positive", "malware_type": "unknown",
            "supporting_evidence": "WINGET", "secondary_evidence": "none",
        }, context)

        self.assertEqual(report["evidence_ids"], ["AV", "CERT", "WINGET"])
        self.assertIn(VERSION, report["assessment"])
        self.assertIn("OCBASE", report["assessment"])
        self.assertIn("chưa được quét đầy đủ", report["missing_information"])
        result["authenticode"]["publisher"] = "Other publisher"
        self.assertEqual(evidence_context(result).verdicts, ["inconclusive"])
        result["authenticode"]["publisher"] = "OCBASE"
        result["antivirus"].update(status="detected", reason=None, signature="Win.Trojan.Example")
        self.assertNotIn("possible_false_positive", evidence_context(result).verdicts)
