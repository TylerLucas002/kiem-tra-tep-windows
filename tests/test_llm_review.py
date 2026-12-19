import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scanners.antivirus import ENGINE_MESSAGES
from core.behaviors import FORGE_SOURCE, SECTION_INDICATOR, ghidra_indicators, observations
from ai.llm_review import evidence_context, make_compact_review_request, make_review_request, validate_review
from core.scan_service import generate_report
from database.signatures import MALWARE_FAMILIES, TROJAN_DEMO_LABEL
from database.storage import lookup_signatures, prepare_store


def review_context(status="clear", alert=None, signature=None, indicator=False, ghidra=None):
    pe = {"bits": 64, "api_names": [], "indicators": [SECTION_INDICATOR] if indicator else []}
    return evidence_context({
        "antivirus": {"status": status, "signature": alert},
        "signature": signature,
        "indicators": pe["indicators"],
        "evidence": [{"id": "AV", "detail": ENGINE_MESSAGES[status]}] + observations(pe, ghidra, signature),
    })


def proposed_review(verdict, supporting, malware_type="unknown", secondary="none"):
    return {
        "verdict": verdict,
        "malware_type": malware_type,
        "supporting_evidence": supporting,
        "secondary_evidence": secondary,
        "missing_information": "Chưa có quan sát về hành vi của chương trình khi chạy.",
    }


class TestReviewGrounding(unittest.TestCase):
    def test_colocated_calls_reach_the_ai_as_static_evidence_without_a_family(self):
        ghidra = {
            "focus_basis": "entry_point", "external_calls": [],
            "import_call_sites": [
                {"api": "URLDownloadToFileW", "caller": "0x140002400", "address": "0x140002430"},
                {"api": "CreateProcessW", "caller": "0x140002400", "address": "0x140002490"},
            ],
        }
        pe = {"api_names": [], "indicators": [], "ghidra_indicators": ghidra_indicators(ghidra)}
        context = evidence_context({
            "antivirus": {"status": "clear", "signature": None}, "signature": None, **pe,
            "evidence": [{"id": "AV", "detail": ENGINE_MESSAGES["clear"]}] + observations(pe, ghidra, None),
        })
        review = validate_review(proposed_review("suspicious", "FLAG1", secondary="GHIDRA"), context)
        self.assertEqual(review["malware_type"], "unknown")
        self.assertEqual(review["evidence_ids"], ["AV", "FLAG1", "GHIDRA"])
        self.assertIn("URLDownloadToFileW tại 0x140002430", review["assessment"])

    def test_pua_cannot_escalate_to_malware_or_a_family(self):
        context = review_context("pua", "PUA.Win.Tool.Trojan-1")
        self.assertEqual((context.verdicts, context.type_sources), (["suspicious"], {}))
        report = validate_review(proposed_review("suspicious", "AV"), context)
        self.assertIn("PUA.Win.Tool.Trojan-1", report["assessment"])
        self.assertIn("không mong muốn", report["missing_information"])
        with self.assertRaises(ValueError):
            validate_review(proposed_review("malware_likely", "AV", "trojan"), context)

    def test_passes_allowlisted_ghidra_observations_and_validates_a_suspicious_review(self):
        ghidra = {"focus_basis": "main", "calls": ["GetSystemMetrics", "untrusted_string"], "imports": []}
        context = review_context(indicator=True, ghidra=ghidra)
        messages, schema = make_review_request(context)
        facts = json.loads(messages[1]["content"])["facts"]
        self.assertIn("GHIDRA", facts)
        self.assertIn("GetSystemMetrics", facts)
        self.assertNotIn("untrusted_string", str(facts))
        self.assertNotIn("SHA", facts)
        self.assertEqual(schema["properties"]["malware_type"]["enum"], ["unknown"])
        self.assertEqual(schema["properties"]["supporting_evidence"]["enum"], ["FLAG1"])
        self.assertEqual(schema["properties"]["capability_evidence"]["enum"], ["GetSystemMetrics"])
        proposal = proposed_review("suspicious", "FLAG1", secondary="GHIDRA")
        review = validate_review(proposal, context)
        self.assertEqual(review["verdict"], "suspicious")
        self.assertEqual(review["supporting_evidence"], "FLAG1")
        self.assertEqual(review["evidence_ids"], ["AV", "FLAG1", "GHIDRA"])
        self.assertIn("Khi đọc cấu trúc tệp", review["assessment"])
        self.assertNotIn("Ghidra", review["assessment"])
        proposal["capability_evidence"] = "GetSystemMetrics"
        self.assertIn("có thể đọc kích thước màn hình", validate_review(proposal, context)["capability"])
        proposal["explanation"] = "Một phần của tệp vừa có thể bị sửa, vừa có thể chạy như lệnh."
        self.assertEqual(validate_review(proposal, context)["explanation"], proposal["explanation"])
        proposal["explanation"] = "FLAG1 cho biết có dữ liệu có thể bị sửa và có thể được"
        self.assertNotIn("explanation", validate_review(proposal, context))
        for supporting, secondary in [("AV", "GHIDRA"), ("FLAG1", "missing_source")]:
            with self.subTest(supporting=supporting, secondary=secondary), self.assertRaises(ValueError):
                validate_review(proposed_review("suspicious", supporting, secondary=secondary), context)

    def test_known_trojan_category_requires_explicit_av_label(self):
        for alert, permitted in [("Win.Trojan.Example", True), ("Win.Malware.Generic", False)]:
            context = review_context("detected", alert)
            proposal = proposed_review("malware_likely", "AV", "trojan")
            with self.subTest(alert=alert):
                if permitted:
                    self.assertEqual(validate_review(proposal, context)["malware_type"], "trojan")
                else:
                    with self.assertRaises(ValueError):
                        validate_review(proposal, context)

    def test_category_comes_from_clamav_category_field(self):
        for field, category in (
            ("Virus", "virus"), ("Worm", "worm"), ("Trojan", "trojan"), ("Ransomware", "ransomware"),
            ("Spyware", "spyware"), ("Keylogger", "keylogger"), ("Adware", "adware"), ("Rootkit", "rootkit"),
            ("Backdoor", "backdoor"), ("Ircbot", "botnet"),
        ):
            with self.subTest(field=field):
                context = review_context("detected", f"Win.{field}.Fixture-1-0")
                self.assertEqual(context.type_sources, {category: "AV"})
        context = review_context("detected", "Win.Malware.Fixture.Rootkit-1-0")
        self.assertEqual(context.type_sources, {})
        adware = review_context("pua", "PUA.Win.Adware.Fixture-1-0")
        self.assertEqual(adware.type_sources, {"adware": "AV"})
        self.assertEqual(adware.verdicts, ["suspicious"])

    def test_published_hashes_ground_all_ten_requested_categories(self):
        expected = {
            "Sality": {"virus"}, "Mirai.B": {"worm", "botnet"}, "Emotet": {"trojan"}, "Akira": {"ransomware"},
            "Agent Tesla": {"spyware", "keylogger"}, "Kyle and Stan (trình tải Windows)": {"adware"},
            "Pandora": {"rootkit"}, "SUPERNOVA": {"backdoor"}, "Moobot": {"botnet"},
        }
        digests = {name: MALWARE_FAMILIES[name].hashes[0] for name in expected}
        with TemporaryDirectory() as directory:
            path = Path(directory) / "catalog.sqlite"
            prepare_store(path)
            matches = lookup_signatures(digests.values(), path)
        for family, categories in expected.items():
            with self.subTest(family=family):
                match = matches[digests[family]]
                self.assertEqual(match["family"], family)
                self.assertTrue(match["source"])
                context = review_context(signature=match)
                self.assertEqual(context.type_sources, dict.fromkeys(categories, "SHA"))
                _, schema = make_review_request(context)
                primary = MALWARE_FAMILIES[family].category.casefold()
                self.assertEqual(schema["properties"]["malware_type"]["enum"], [primary])
                recovered = validate_review(proposed_review("malware_likely", "SHA"), context)
                self.assertEqual(recovered["malware_type"], primary)
                self.assertEqual(set(recovered["malware_types"]), categories)
                for category in categories:
                    report = validate_review(proposed_review("malware_likely", "SHA", category), context)
                    self.assertIn("SHA", report["evidence_ids"])
                    self.assertEqual(report["malware_type"], category)

    def test_locked_archive_prompt_keeps_forge_and_displays_the_measured_limit(self):
        match = "Khớp quy tắc ELCEEF_EICAR_Encrypted_ZIP trong YARA Forge Core."
        context = evidence_context({
            "antivirus": {"status": "partial", "reason": "encrypted", "signature": "Heuristics.Encrypted.Zip"},
            "signature": None, "indicators": [],
            "evidence": [{"id": "AV", "detail": ENGINE_MESSAGES["partial"]},
                         {"id": "FLAG1", "label": FORGE_SOURCE, "detail": match}],
        })
        messages, schema = make_review_request(context)
        self.assertNotIn("missing_information", schema["properties"])
        self.assertEqual(json.loads(messages[1]["content"])["facts"]["FLAG1"], match)
        assessment = validate_review(proposed_review("suspicious", "FLAG1"), context)
        self.assertIn("bị khóa bằng mật khẩu", assessment["missing_information"])
        self.assertEqual(assessment["evidence_ids"], ["AV", "FLAG1"])

    def test_compact_cpu_review_uses_evidence_and_retries_invalid_model_output(self):
        result = {
            "antivirus": {"status": "partial", "reason": "encrypted", "signature": "Heuristics.Encrypted.Zip"},
            "signature": None, "indicators": [],
            "evidence": [{"id": "AV", "detail": ENGINE_MESSAGES["partial"]},
                         {"id": "FLAG1", "label": FORGE_SOURCE, "detail": "Khớp quy tắc thử EICAR."}],
        }
        context = evidence_context(result)
        _, schema = make_compact_review_request(context)
        self.assertEqual(schema["required"], ["verdict", "supporting_evidence"])
        with patch("core.scan_service.request_review_model", return_value=(
            {"verdict": "suspicious", "supporting_evidence": "FLAG1"}, "compact-test",
        )) as model:
            review, notice = generate_report(result, "")
        self.assertIsNone(notice)
        self.assertTrue(model.call_args.kwargs["small_model"])
        self.assertEqual(review["evidence_ids"], ["AV", "FLAG1"])
        self.assertEqual(review["malware_type"], "unknown")
        self.assertIn("Khớp quy tắc thử EICAR", review["assessment"])
        self.assertIn("bị khóa", review["missing_information"])

        with patch("core.scan_service.request_review_model", side_effect=[
            ({"verdict": "suspicious", "supporting_evidence": "FLAG99"}, "compact-test"),
            (proposed_review("suspicious", "FLAG1"), "main-test"),
        ]) as model:
            review, notice = generate_report(result, "")
        self.assertIsNone(notice)
        self.assertEqual(model.call_count, 2)
        self.assertEqual(review["model"], "main-test")

        result["evidence"].append({"id": "ANDROID", "detail": "Đã đọc quyền Android."})
        self.assertIsNone(make_compact_review_request(evidence_context(result)))

    def test_compact_ghidra_review_keeps_the_pe_warning_and_the_observed_capability(self):
        pe = {"bits": 64, "api_names": [], "indicators": [SECTION_INDICATOR]}
        ghidra = {"focus_basis": "main", "calls": ["GetSystemMetrics"], "imports": []}
        result = {
            "antivirus": {"status": "clear", "signature": None}, "signature": None, **pe,
            "evidence": [{"id": "AV", "detail": ENGINE_MESSAGES["clear"]}] + observations(pe, ghidra, None),
        }
        response = {
            "verdict": "suspicious", "supporting_evidence": "FLAG1", "secondary_evidence": "GHIDRA",
        }
        with patch("core.scan_service.request_review_model", return_value=(response, "main-test")) as model:
            review, notice = generate_report(result, "")
        self.assertIsNone(notice)
        self.assertFalse(model.call_args.kwargs["small_model"])
        schema = model.call_args.args[1]["properties"]
        self.assertEqual(schema["secondary_evidence"]["enum"], ["GHIDRA"])
        self.assertNotIn("capability_evidence", schema)
        self.assertNotIn("explanation", schema)
        self.assertEqual(review["evidence_ids"], ["AV", "FLAG1", "GHIDRA"])
        self.assertEqual(review["supporting_evidence"], "FLAG1")
        self.assertIn("Khi đọc cấu trúc tệp", review["assessment"])
        self.assertNotIn("GetSystemMetrics", review["assessment"])
        self.assertIn("đọc kích thước màn hình", review["capability"])

    def test_public_hash_category_requires_sha_evidence(self):
        signature = {"simulated": False, "type": "Ransomware", "description": "Đối chiếu mẫu đã công bố."}
        context = review_context(signature=signature)
        with self.assertRaises(ValueError):
            validate_review(proposed_review("malware_likely", "AV", "ransomware"), context)
        report = validate_review(proposed_review("malware_likely", "SHA", "ransomware"), context)
        self.assertEqual(report["malware_type"], "ransomware")

    def test_eicar_and_other_simulated_matches_stay_under_test_samples(self):
        signature = {"simulated": True, "type": "Trojan", "description": "Trojan mô phỏng."}
        for context, supporting in [(review_context("test"), "AV"), (review_context(signature=signature), "SHA")]:
            report = validate_review(proposed_review("test_sample", supporting), context)
            self.assertEqual(report["malware_type"], "unknown")
            with self.assertRaises(ValueError):
                validate_review(proposed_review("malware_likely", supporting, "trojan"), context)

    def test_trojan_demo_type_is_limited_to_the_verified_fixture_and_references_simulated_sha(self):
        demo = {"simulated": True, "label": TROJAN_DEMO_LABEL, "type": "Trojan", "description": "Trojan mô phỏng."}
        review = proposed_review("test_sample", "SHA", "trojan")
        review["simulated_type"] = review.pop("malware_type")
        review.pop("missing_information")
        context = review_context(signature=demo)
        properties = make_review_request(context)[1]["properties"]
        self.assertNotIn("malware_type", properties)
        self.assertNotIn("missing_information", properties)
        result = validate_review(review, context)
        self.assertEqual(result["evidence_ids"], ["AV", "SHA"])
        self.assertEqual(result["verdict"], "test_sample")
        self.assertEqual(result["simulated_type"], "trojan")
        self.assertEqual(result["malware_type"], "unknown")
        self.assertIn("kho mô phỏng", result["missing_information"])
        self.assertIn(TROJAN_DEMO_LABEL, result["assessment"])
        self.assertIn("kho mô phỏng", result["assessment"])
        for guarded in (
            review_context(signature={**demo, "label": "DEMO-OTHER"}),
            review_context("partial", signature=demo),
            review_context(signature=demo, indicator=True),
            review_context("detected", alert="Win.Malware.Generic", signature=demo),
        ):
            with self.assertRaises(ValueError):
                validate_review(proposed_review("test_sample", "SHA", "trojan"), guarded)

    def test_incomplete_av_scan_cannot_return_no_signs_without_a_scan(self):
        for status in ("partial", "unavailable"):
            context = review_context(status)
            with self.subTest(status=status), self.assertRaises(ValueError):
                validate_review(proposed_review("no_signs", "AV"), context)


if __name__ == "__main__":
    unittest.main()
