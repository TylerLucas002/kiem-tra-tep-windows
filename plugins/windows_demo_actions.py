from datetime import datetime
from io import BytesIO
import json
from threading import Lock
from time import monotonic
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from zipfile import BadZipFile, ZipFile

from scanners.windows.windows_vm_report import observed_windows_behavior


API = "https://api.github.com/repos/TylerLucas002/kiem-tra-tep-windows/actions"
WORKFLOW = "windows-demo.yml"
ARTIFACT = "windows-benign-demo-report"
REPORT_FILE = "windows_vm_demo_report.json"
REPORT_LIMIT = 8192
COOLDOWN_SECONDS = 180


class WindowsDemoError(RuntimeError):
    pass


class WindowsDemoActions:
    def __init__(self, token):
        self.token = token
        self.lock = Lock()
        self.next_dispatch = 0

    def request(self, path, *, body=None, limit=65_536):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
            "User-Agent": "windows-benign-streamlit-demo",
        }
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(f"{API}/{path}", data=data, headers=headers)
        # Artifact downloads redirect to signed storage URLs. Keep the token on the API request.
        request.add_unredirected_header("Authorization", f"Bearer {self.token}")
        try:
            with urlopen(request, timeout=10) as response:
                result = response.read(limit + 1)
        except HTTPError as error:
            if error.code in {401, 403, 404}:
                raise WindowsDemoError("Web chưa được cấp quyền chạy hoặc đọc báo cáo GitHub Actions.") from error
            if error.code < 500 and error.code not in {408, 429}:
                raise WindowsDemoError("GitHub chưa chấp nhận yêu cầu chạy mẫu. Hãy kiểm tra cấu hình workflow.") from error
            raise OSError("GitHub Actions is temporarily unavailable") from error
        if len(result) > limit:
            raise WindowsDemoError("Phản hồi của GitHub vượt dung lượng dự kiến.")
        return result

    def dispatch(self):
        with self.lock:
            now = monotonic()
            if now < self.next_dispatch:
                seconds = int(self.next_dispatch - now) + 1
                raise WindowsDemoError(f"Có yêu cầu chạy mẫu gần đây. Có thể chạy lượt mới sau khoảng {seconds} giây.")
            self.next_dispatch = now + COOLDOWN_SECONDS
            try:
                response = json.loads(self.request(f"workflows/{WORKFLOW}/dispatches", body={"ref": "main"}))
                run_id = response["workflow_run_id"]
                if type(run_id) is not int or run_id <= 0:
                    raise ValueError("Invalid run ID")
            except (KeyError, ValueError, TypeError) as error:
                raise WindowsDemoError("GitHub chưa trả mã lượt chạy. Hãy xem lịch sử Actions trước khi thử lại.") from error
            return run_id

    def report(self, run_id):
        try:
            run = json.loads(self.request(f"runs/{run_id}"))
            if run["id"] != run_id or run["path"] != f".github/workflows/{WORKFLOW}" or run["event"] != "workflow_dispatch":
                raise ValueError("Unexpected GitHub Actions run")
            if run["status"] != "completed":
                return None
            if run["conclusion"] != "success":
                raise WindowsDemoError("Lượt chạy Windows đã dừng trước khi có kết quả.")

            artifacts = json.loads(self.request(f"runs/{run_id}/artifacts?name={ARTIFACT}&per_page=2"))["artifacts"]
            if len(artifacts) != 1 or artifacts[0]["name"] != ARTIFACT or artifacts[0]["expired"]:
                raise ValueError("Expected one available behavior report")
            artifact_id = artifacts[0]["id"]
            if type(artifact_id) is not int or artifact_id <= 0:
                raise ValueError("Invalid artifact ID")
            archive_bytes = self.request(f"artifacts/{artifact_id}/zip", limit=REPORT_LIMIT)
            with ZipFile(BytesIO(archive_bytes)) as archive:
                member = archive.getinfo(REPORT_FILE)
                if member.file_size > REPORT_LIMIT:
                    raise ValueError("Behavior report is too large")
                evidence = json.loads(archive.read(member))
            sandbox = observed_windows_behavior(evidence, expected_run_id=run_id)
            observed_at = datetime.fromisoformat(evidence["observed_at"])
            started_at = datetime.fromisoformat(run["run_started_at"])
            if observed_at < started_at:
                raise ValueError("Behavior was recorded before this run")
            sandbox["observed_at"] = observed_at.isoformat()
            return sandbox
        except (BadZipFile, KeyError, ValueError, TypeError) as error:
            raise WindowsDemoError("Chưa xác minh được báo cáo hành vi của lượt chạy này.") from error
