from io import BytesIO
import json
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from ai.llm_review import evidence_context, make_review_request, validate_review
from plugins.windows_demo_actions import ARTIFACT, REPORT_FILE, WindowsDemoActions, WindowsDemoError
from scanners.windows.windows_vm_report import REPORT_PATH


class WindowsDemoTests(TestCase):
    def setUp(self):
        self.actions = WindowsDemoActions("test credential")
        self.evidence = json.loads(REPORT_PATH.read_bytes())
        self.evidence.update(run_id=92, observed_at="2026-12-06T12:01:01+00:00")

    def report_responses(self):
        archive = BytesIO()
        with ZipFile(archive, "w") as output:
            output.writestr(REPORT_FILE, json.dumps(self.evidence))
        return [
            json.dumps({
                "id": 92, "path": ".github/workflows/windows-demo.yml", "event": "workflow_dispatch",
                "status": "completed", "conclusion": "success", "run_started_at": "2026-12-06T12:00:59Z",
            }),
            json.dumps({"artifacts": [{"id": 7, "name": ARTIFACT, "expired": False}]}),
            archive.getvalue(),
        ]

    def test_dispatch_is_fixed_and_throttled(self):
        with patch.object(self.actions, "request", return_value=b'{"workflow_run_id":92}') as request:
            self.assertEqual(self.actions.dispatch(), 92)
            with self.assertRaises(WindowsDemoError):
                self.actions.dispatch()
        request.assert_called_once_with("workflows/windows-demo.yml/dispatches", body={"ref": "main"})

    def test_queued_run_does_not_read_any_report(self):
        run = json.dumps({
            "id": 92, "path": ".github/workflows/windows-demo.yml", "event": "workflow_dispatch", "status": "queued",
        })
        with patch.object(self.actions, "request", return_value=run) as request:
            self.assertIsNone(self.actions.report(92))
        request.assert_called_once_with("runs/92")

    def test_mismatched_report_cannot_be_explained_as_the_new_run(self):
        self.evidence["run_id"] = 91
        with patch.object(self.actions, "request", side_effect=self.report_responses()):
            with self.assertRaises(WindowsDemoError):
                self.actions.report(92)

    def test_model_explains_current_behavior_and_cites_only_the_vm(self):
        with patch.object(self.actions, "request", side_effect=self.report_responses()):
            sandbox = self.actions.report(92)
        self.assertTrue(sandbox["run_url"].endswith("/92"))
        self.assertIn("windows-demo-note.txt", sandbox["detail"])
        result = {"sandbox": sandbox, "antivirus": {"status": "not_run"}, "signature": None, "evidence": []}
        context = evidence_context(result)
        schema = make_review_request(context)[1]
        self.assertEqual(schema["required"], ["behavior_explanation"])
        self.assertGreaterEqual(schema["properties"]["behavior_explanation"]["minLength"], 15)
        explanation = "Mẫu in WINDOWS_VM_DEMO, tạo windows-demo-note.txt và thoát với mã 0, tức là kết thúc bình thường."
        model_reply = {"behavior_explanation": explanation}
        review = validate_review(model_reply, context)
        self.assertEqual(review["assessment"], explanation)
        self.assertEqual(review["evidence_ids"], ["SANDBOX"])
