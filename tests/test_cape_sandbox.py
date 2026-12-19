from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from unittest import TestCase
from unittest.mock import patch

import httpx

from plugins.cape_sandbox import CapeConfig, MAX_WAIT_SECONDS, PROBE_TIMEOUT, poll_report, submit_exe, summarize_report
from ai.llm_review import evidence_context
from core.scan_outcomes import coverage_notes, detection_answer, review_evidence, review_gap
from core.paths import SAMPLES_DIR
from core.scan_service import check_upload, finish_cape_scan
from database.storage import load_scan, save_cape_result, save_scan


WINDOWS = {"platform": "windows", "locked": False, "status": "poweroff", "reserved": False}
STATIC = {"verdict": "no_signs", "evidence_ids": ["AV", "GHIDRA"], "supporting_evidence": "AV", "model": "Test"}


def example_report(digest):
    return {
        "info": {"id": 23, "category": "file", "route": "drop", "timeout": False},
        "target": {"file": {"sha256": digest}},
        "behavior": {
            "processtree": [{"pid": 812}],
            "summary": {"write_files": ["private-name"], "delete_files": ["private-name"]},
        },
        "signatures": [{"severity": 3, "description": "untrusted data"}],
    }


class CapeTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "scans.sqlite3"
        self.sample = SAMPLES_DIR / "hello.exe"
        self.contents = self.sample.read_bytes() + b"harmless fixture"
        self.digest = sha256(self.contents).hexdigest()
        self.config = CapeConfig("https://lab.invalid", "testtoken")

    def scan(self, config):
        engine = {"status": "clear", "signature": None, "database_checked_at": None}
        ghidra = {"focus_basis": "main", "calls": [], "imports": []}
        with patch("core.scan_service.scan_with_clamav", return_value=(engine, {})), \
                patch("core.scan_service.read_ghidra", return_value=(ghidra, None)), \
                patch("core.scan_service.scan_with_yara", return_value={"status": "undetected", "detail": "Đã đọc."}), \
                patch("core.scan_service.verify_authenticode", return_value={"status": "unsigned"}), \
                patch("core.scan_service.lookup_winget_release", return_value={"status": "no_match"}), \
                patch("core.scan_service.generate_report", return_value=(STATIC, None)) as review:
            result = check_upload(self.contents, db_path=self.db, filename="private-name.EXE", cape_config=config)
            review.assert_called_once()
            return result

    def test_default_is_static_and_submission_requires_approved_server(self):
        with patch("core.scan_service.submit_exe") as post:
            self.assertEqual(self.scan(None)["cape"]["status"], "skipped")
            post.assert_not_called()
        values = {"CAPE_URL": self.config.url, "CAPE_TOKEN": "testtoken"}
        def get(key):
            return values.get(key, "")

        self.assertIsNone(CapeConfig.from_settings(get))
        values["CAPE_OFFLINE"] = "true"
        self.assertEqual(CapeConfig.from_settings(get), self.config)
        for url in ("http://insecure.invalid", "https://user@lab.invalid", "https://www.virustotal.com"):
            values["CAPE_URL"] = url
            self.assertIsNone(CapeConfig.from_settings(get))

    def test_offline_or_busy_never_receives_sample_or_blocks_static_ai(self):
        baseline = self.scan(None)
        for machines in (None, [], [dict(WINDOWS, locked=True)], [dict(WINDOWS, reserved=True)],
                         [dict(WINDOWS, platform="linux")], [dict(WINDOWS, status="error")]):
            requests = []
            def respond(request):
                requests.append(request.method)
                self.assertEqual(request.url.path, "/apiv2/machines/list/")
                self.assertEqual(request.content, b"")
                self.assertEqual(request.extensions["timeout"]["connect"], PROBE_TIMEOUT)
                if machines is None:
                    raise httpx.ConnectTimeout("offline")
                return httpx.Response(200, json={"data": machines})

            client = httpx.Client(base_url="https://lab.invalid/apiv2/", transport=httpx.MockTransport(respond))
            with self.subTest(machines=machines), patch.object(CapeConfig, "client", return_value=client):
                result = self.scan(self.config)
                self.assertEqual(requests, ["GET"])
                self.assertEqual(result["cape"]["status"], "skipped")
                self.assertEqual(result["report"], STATIC)
                self.assertEqual(detection_answer(result), detection_answer(baseline))
                self.assertNotIn("CAPE", evidence_context(result).facts)

    def test_disconnect_during_analysis_keeps_original_ai_and_real_static_gaps(self):
        def offline(request):
            self.assertEqual(request.method, "GET")
            raise httpx.ConnectError("offline")

        result = self.scan(None)
        baseline = detection_answer(result)
        result["cape"] = {"submitted": time() - 23, "task_id": 23, "status": "pending", "detail": "Đợi"}
        client = httpx.Client(base_url="https://lab.invalid/apiv2/", transport=httpx.MockTransport(offline))
        with patch.object(CapeConfig, "client", return_value=client), patch("core.scan_service.generate_report") as ai:
            for config in (self.config, None):
                finished = finish_cape_scan(result, config)
                self.assertEqual(finished["cape"]["status"], "failure")
                self.assertEqual(finished["report"], STATIC)
                self.assertEqual(detection_answer(finished), baseline)
                self.assertNotIn("CAPE", evidence_context(finished).facts)
            ai.assert_not_called()
        finished["ghidra"] = None
        finished["ghidra_state"] = "timeout"
        finished["ghidra_notice"] = "Ghidra hết thời gian."
        self.assertEqual(len(coverage_notes(finished)), 1)
        self.assertEqual(detection_answer(finished)[1], "Quét chưa đầy đủ")

    def test_exe_submission_and_report_reach_ai_and_only_the_matching_history_row(self):
        requests = []

        def respond(request):
            self.assertEqual(request.headers["Authorization"], "Token testtoken")
            self.assertEqual(request.url.host, "lab.invalid")
            requests.append((request.method, request.url.path))
            if request.url.path.endswith("/machines/list/"):
                return httpx.Response(200, json={"error": [], "data": [WINDOWS]})
            if request.method == "POST":
                self.assertIn(self.contents, request.content)
                self.assertNotIn(b"private-name", request.content)
                self.assertIn(b"drop", request.content)
                return httpx.Response(200, json={"error": [], "data": {"task_ids": [23]}})
            if request.url.path.endswith("/status/23/"):
                return httpx.Response(200, json={"data": "running" if len(requests) == 3 else "reported"})
            return httpx.Response(200, json=example_report(self.digest))

        def model(messages, schema, *_args, **kwargs):
            facts = json.loads(messages[-1]["content"])["facts"]
            self.assertIn("CAPE", facts)
            self.assertIn("GHIDRA", facts)
            self.assertEqual(schema["properties"]["verdict"]["enum"], ["suspicious", "inconclusive"])
            self.assertNotIn("private-name", str(messages))
            return {
                "verdict": "suspicious", "malware_type": "unknown",
                "supporting_evidence": "CAPE", "secondary_evidence": "GHIDRA",
                "explanation": "Máy ảo ghi nhận một cảnh báo cần xem xét.",
            }, "Test"

        original = httpx.Client
        def client(**kwargs):
            return original(transport=httpx.MockTransport(respond), **kwargs)

        with patch("plugins.cape_sandbox.httpx.Client", side_effect=client), patch("core.scan_service.request_review_model", side_effect=model):
            pending = self.scan(self.config)
            self.assertEqual(pending["cape"]["status"], "pending")
            self.assertEqual(pending["report"], STATIC)
            self.assertNotIn("CAPE", evidence_context(pending).facts)
            self.assertEqual(detection_answer(pending)[1], "Chưa phát hiện mã độc")
            row = save_scan("owner", "sample.exe", pending, self.db)
            self.assertIs(finish_cape_scan(pending, self.config), pending)
            finished = finish_cape_scan(pending, self.config)
            self.assertIs(finish_cape_scan(finished, self.config), finished)
        self.assertEqual(requests, [
            ("GET", "/apiv2/machines/list/"),
            ("POST", "/apiv2/tasks/create/file/"), ("GET", "/apiv2/tasks/status/23/"),
            ("GET", "/apiv2/tasks/status/23/"), ("GET", "/apiv2/tasks/get/report/23/litereport/"),
        ])
        self.assertFalse(save_cape_result("other", row, finished, self.db))
        self.assertTrue(save_cape_result("owner", row, finished, self.db))
        self.assertFalse(save_cape_result("owner", row, finished, self.db))
        _, saved = load_scan("owner", row, self.db)
        self.assertEqual(detection_answer(saved)[1], "Có dấu hiệu đáng ngờ")
        self.assertEqual(saved["report"]["evidence_ids"], ["AV", "CAPE", "GHIDRA"])
        self.assertIn("xóa tệp", review_evidence(saved)[0][1])
        self.assertIn("cách ly", review_gap(saved))
        for secret in ("private-name", "untrusted data", "testtoken"):
            self.assertNotIn(secret, str(saved))

    def test_report_must_match_submission_and_show_actual_observations(self):
        report = example_report(self.digest)
        for task, digest in ((29, self.digest), (23, "0" * 64)):
            with self.assertRaises(ValueError):
                summarize_report(report, task, digest)
        report["info"]["route"] = "internet"
        with self.assertRaises(ValueError):
            summarize_report(report, 23, self.digest)
        report["info"]["route"] = "drop"
        report["signatures"] = []
        observation = summarize_report(report, 23, self.digest)
        self.assertEqual(observation["status"], "completed")
        report["behavior"]["processtree"] = []
        self.assertEqual(summarize_report(report, 23, self.digest)["status"], "no_report")

    def test_timeout_keeps_static_warnings_and_does_not_invent_observations(self):
        pending = {"submitted": time() - MAX_WAIT_SECONDS - 1, "task_id": 23, "status": "pending"}
        result = self.scan(None)
        baseline = detection_answer(result)
        result["cape"] = poll_report(self.config, pending, self.digest)
        self.assertEqual(result["cape"]["status"], "timeout")
        self.assertEqual(detection_answer(result), baseline)
        self.assertNotIn("CAPE", evidence_context(result).facts)
        self.assertIn("no_signs", evidence_context(result).verdicts)
        result["indicators"] = ["Cảnh báo cấu trúc"]
        self.assertEqual(detection_answer(result)[1], "Có dấu hiệu đáng ngờ")

    def test_no_resubmit_or_following_redirects(self):
        methods = []
        def respond(request):
            methods.append(request.method)
            if request.method == "GET":
                return httpx.Response(200, json={"data": [WINDOWS]})
            return httpx.Response(307, headers={"Location": "https://elsewhere.invalid/"})

        client = httpx.Client(base_url="https://lab.invalid", transport=httpx.MockTransport(respond))
        with patch.object(CapeConfig, "client", return_value=client):
            self.assertEqual(submit_exe(self.config, self.sample)["status"], "failure")
        self.assertEqual(methods, ["GET", "POST"])
