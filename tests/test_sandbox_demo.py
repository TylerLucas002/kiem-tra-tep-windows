from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from ai.llm_review import evidence_context, make_review_request, validate_review
from plugins.sandbox_demo import DEMO_FILE, run_sandbox_demo
from core.paths import SAMPLES_DIR
from scanners.windows.windows_vm_report import WINDOWS_DEMO_FILE, WINDOWS_DEMO_SHA256, load_windows_demo_report


class SandboxDemoTests(TestCase):
    def test_known_sample_runs_and_provides_evidence_to_the_ai(self):
        sandbox = run_sandbox_demo(SAMPLES_DIR / DEMO_FILE)
        self.assertEqual(sandbox["status"], "completed")
        self.assertEqual(sandbox["message"], "HELLO_SANDBOX")
        self.assertEqual(sandbox["exit_code"], 0)
        context = evidence_context({
            "antivirus": {"status": "clear", "signature": None}, "signature": None,
            "sandbox": sandbox, "evidence": [{"id": "AV", "detail": "ClamAV đã quét."}],
        })
        messages, schema = make_review_request(context)
        self.assertIn("HELLO_SANDBOX", messages[1]["content"])
        self.assertEqual(schema["properties"]["verdict"]["enum"], ["test_sample"])
        review = validate_review({
            "verdict": "test_sample", "malware_type": "unknown",
            "supporting_evidence": "SANDBOX", "secondary_evidence": "none",
        }, context)
        self.assertIn("SANDBOX", review["evidence_ids"])

    def test_same_name_with_different_bytes_never_reaches_the_emulator(self):
        original = (SAMPLES_DIR / DEMO_FILE).read_bytes()
        with TemporaryDirectory() as directory, patch("plugins.sandbox_demo._emulate_demo") as start:
            changed = Path(directory) / DEMO_FILE
            changed.write_bytes(original + b"\x00")
            result = run_sandbox_demo(changed)
        start.assert_not_called()
        self.assertEqual(result["status"], "skipped")

    def test_saved_windows_evidence_applies_only_to_the_exact_benign_file(self):
        sample = (SAMPLES_DIR / WINDOWS_DEMO_FILE).read_bytes()
        digest = sha256(sample).hexdigest()
        self.assertEqual(digest, WINDOWS_DEMO_SHA256)
        self.assertIsNone(load_windows_demo_report(sha256(sample + b"\0").hexdigest()))
        sandbox = load_windows_demo_report(digest)
        self.assertEqual(sandbox["status"], "completed")
        self.assertIn("windows-demo-note.txt", sandbox["detail"])
        context = evidence_context({
            "antivirus": {"status": "clear", "signature": None}, "signature": None,
            "sandbox": sandbox, "evidence": [{"id": "AV", "detail": "ClamAV đã quét."}],
        })
        messages, schema = make_review_request(context)
        self.assertIn("WINDOWS_DEMO_NOTE", messages[1]["content"])
        self.assertEqual(schema["properties"]["verdict"]["enum"], ["test_sample"])
        self.assertIn("máy ảo Windows", context.limit)
