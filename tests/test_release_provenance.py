from unittest import TestCase
from unittest.mock import patch

from llm_review import evidence_context, validate_review
from release_provenance import PACKAGE, lookup_winget_release, manifest_hashes
from scan_outcomes import provenance_rows


DIGEST = "d" * 64
VERSION = "17.2.7.0"


class ReleaseProvenanceTests(TestCase):
    def test_winget_matches_the_full_installer_fingerprint(self):
        manifest = f"""
PackageIdentifier: {PACKAGE}
PackageVersion: {VERSION}
Installers:
  - Architecture: x64
    InstallerSha256: {DIGEST.upper()}
"""
        with patch("release_provenance.reference_bytes", return_value=manifest.encode()):
            known = manifest_hashes(VERSION)
        with patch("release_provenance.winget_catalog", return_value=(known, True)):
            self.assertEqual(lookup_winget_release(DIGEST)["version"], VERSION)
            self.assertEqual(lookup_winget_release("c" + DIGEST[1:])["status"], "no_match")

    def test_verified_release_supports_a_possible_false_alarm_after_timeout(self):
        result = {
            "signature": None,
            "antivirus": {"status": "partial", "reason": "timeout", "signature": "Heuristics.Limits.Exceeded.MaxScanTime"},
            "pe_state": "headers",
            "authenticode": {"status": "valid", "publisher": "OCBASE"},
            "winget": {"status": "matched", "publisher": "OCBASE", "package": PACKAGE, "version": VERSION},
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
