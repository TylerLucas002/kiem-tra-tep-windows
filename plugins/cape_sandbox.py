"""Private CAPE v2. Only submit to an operator-configured, isolated instance."""

from dataclasses import dataclass, field
import json
from time import time
from urllib.parse import urlsplit

import httpx


POLL_SECONDS = 20
MAX_WAIT_SECONDS = 240
PROBE_TIMEOUT = 1.5
MAX_REPORT_BYTES = 4 * 1024 * 1024
CAPE_SOURCE = "Máy ảo Windows (CAPE)"
CAPE_LIMIT = "Kết quả chỉ phản ánh lần chạy trong máy ảo cách ly. Một số chức năng có thể chưa được kích hoạt."


@dataclass(frozen=True)
class CapeConfig:
    url: str
    token: str = field(repr=False)

    @classmethod
    def from_settings(cls, get):
        # CAPE can contact external services even if the guest has no Internet.
        # Require a separate operator confirmation for the host's offline policy.
        if str(get("CAPE_OFFLINE")).lower() != "true":
            return None
        url = (get("CAPE_URL") or "").rstrip("/")
        token = get("CAPE_TOKEN") or ""
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").lower().rstrip(".")
            if not host or parsed.username is not None or parsed.query or parsed.fragment or "\\" in url:
                return None
            if host == "virustotal.com" or host.endswith(".virustotal.com"):
                return None
            if parsed.scheme != "https" or not token or not token.isascii() or not token.isalnum():
                return None
            return cls(url, token)
        except ValueError:
            return None

    def client(self):
        return httpx.Client(
            base_url=self.url + "/apiv2/", follow_redirects=False, trust_env=False,
            timeout=httpx.Timeout(10, connect=4),
            headers={"Authorization": f"Token {self.token}", "Accept-Encoding": "identity"},
        )


def read_json(client, method, path, **kwargs):
    with client.stream(method, path, **kwargs) as response:
        response.raise_for_status()
        if response.headers.get("content-encoding", "identity") != "identity":
            raise ValueError("Expected uncompressed CAPE JSON")
        body = bytearray()
        for chunk in response.iter_bytes(chunk_size=65536):
            if len(body) + len(chunk) > MAX_REPORT_BYTES:
                raise ValueError("CAPE report too large")
            body.extend(chunk)
    data = json.loads(body)
    if not isinstance(data, dict) or data.get("error"):
        raise ValueError("Invalid CAPE response")
    return data


def submit_exe(config, sample):
    ready = False
    try:
        with config.client() as client:
            # A health check carries no file, filename or digest. Never queue an
            # upload for later if the private host is offline or busy.
            machines = read_json(client, "GET", "machines/list/", timeout=PROBE_TIMEOUT)["data"]
            ready = isinstance(machines, list) and any(
                isinstance(vm, dict) and vm.get("platform") == "windows"
                and vm.get("locked") is False and vm.get("reserved", False) is False
                and vm.get("status") in (None, "poweroff")
                for vm in machines
            )
            if not ready:
                return {"status": "skipped", "detail": "Chưa có máy ảo Windows sẵn sàng. Web chỉ quét tĩnh."}
            with sample.open("rb") as stream:
                response = read_json(
                    client, "POST", "tasks/create/file/",
                    data={"platform": "windows", "route": "drop", "timeout": "60"},
                    files={"file": ("sample.exe", stream, "application/octet-stream")},
                )
        task_id, = response["data"]["task_ids"]
        if type(task_id) is not int or task_id <= 0:
            raise ValueError("Invalid task ID")
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError, KeyError, TypeError, RecursionError):
        if not ready:
            return {"status": "skipped", "detail": "Chưa kết nối được với CAPE. Web chỉ quét tĩnh và chưa gửi tệp đến máy ảo."}
        # Retrying a POST after a lost response could create a second execution.
        return {"status": "failure", "detail": "Chưa xác nhận được yêu cầu chạy máy ảo. Chỉ có kết quả quét tĩnh."}
    return {
        "status": "pending", "task_id": task_id, "submitted": time(),
        "detail": "Đây là kết quả quét tĩnh. Web sẽ cập nhật khi có báo cáo từ máy ảo.",
    }


def summarize_report(report, task_id, digest):
    info = report["info"]
    if (info["id"] != task_id or info["category"] != "file" or info["route"] != "drop"
            or report["target"]["file"]["sha256"].lower() != digest):
        raise ValueError("Unrelated or unverified CAPE report")
    behavior = report["behavior"]
    tree = behavior["processtree"]
    summary = behavior["summary"]
    if not isinstance(tree, list) or not tree or not all(isinstance(p, dict) and p.get("pid") for p in tree):
        return {"status": "no_report", "detail": "Máy ảo chưa ghi nhận tiến trình chạy tệp."}
    if not isinstance(summary, dict) or not isinstance(report["signatures"], list):
        raise ValueError("Missing behavior summary")
    # No command lines, filenames, URLs or arbitrary report text enter history or the LLM.
    notes = []
    for key, label in (
        ("write_files", "đường dẫn có thao tác ghi tệp"),
        ("delete_files", "đường dẫn có thao tác xóa tệp"),
        ("write_keys", "khóa cài đặt có thao tác ghi"),
        ("created_services", "dịch vụ được tạo"),
    ):
        entries = summary.get(key, [])
        if not isinstance(entries, list):
            raise ValueError("Malformed behavior counts")
        if entries:
            notes.append(f"{len(entries)} {label}")
    detail = "Máy ảo ghi nhận " + ", ".join(notes) + "." if notes else "Máy ảo ghi nhận tiến trình chạy."
    alerts = sum(int(rule["severity"]) >= 3 for rule in report["signatures"])
    if alerts:
        detail += f" CAPE có {alerts} cảnh báo mức 3 trở lên, cần kiểm tra thêm."
    else:
        detail += " CAPE chưa ghi nhận cảnh báo mức 3 trở lên."
    incomplete = bool(info.get("timeout") or report.get("debug", {}).get("errors"))
    if incomplete:
        detail += " Lượt quan sát chưa hoàn tất."
    status = "suspicious" if alerts else "completed"
    return {"status": status, "detail": detail, "incomplete": incomplete, "task_id": task_id}


def poll_report(config, pending, digest):
    if time() - pending["submitted"] >= MAX_WAIT_SECONDS:
        return {"status": "timeout", "detail": "Đã hết thời gian chờ báo cáo hành vi. Chỉ có kết quả quét tĩnh."}
    if config is None:
        return {"status": "failure", "detail": "Kết nối máy ảo đã tắt. Chỉ có kết quả quét tĩnh."}
    task_id = pending["task_id"]
    try:
        with config.client() as client:
            state = read_json(client, "GET", f"tasks/status/{task_id}/", timeout=PROBE_TIMEOUT)
            if state["data"] in {"pending", "running", "completed", "processing", "distributed"}:
                return pending
            if state["data"] != "reported":
                raise ValueError("CAPE task failed")
            report = read_json(client, "GET", f"tasks/get/report/{task_id}/litereport/")
        result = summarize_report(report, task_id, digest)
        if state.get("has_errors") and not result.get("incomplete"):
            result.update(incomplete=True, detail=result["detail"] + " Máy ảo báo lỗi trong lượt chạy.")
        return result
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 429:
            return pending
        return {"status": "failure", "detail": "Máy chủ CAPE chưa trả được báo cáo. Chỉ có kết quả quét tĩnh."}
    except (httpx.TimeoutException, httpx.NetworkError):
        return {"status": "failure", "detail": "Mất kết nối với CAPE. Web giữ kết quả quét tĩnh."}
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        return {"status": "failure", "detail": "Chưa xác minh được báo cáo CAPE cho tệp này. Chỉ có kết quả quét tĩnh."}
