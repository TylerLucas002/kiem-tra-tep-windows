import json
from pathlib import Path


WINDOWS_DEMO_FILE = "windows_vm_demo.exe"
WINDOWS_DEMO_SHA256 = "685f9a2d41893a30e1ae7f0e81e9ddf396f32fafad6c35491b9767db7c762157"
REPORT_PATH = Path(__file__).resolve().parent / "samples" / "windows_vm_demo_report.json"
RUN_URL = "https://github.com/TylerLucas002/kiem-tra-tep-windows/actions/runs/"


def load_windows_demo_report(digest, path=REPORT_PATH):
    if digest != WINDOWS_DEMO_SHA256:
        return None

    try:
        evidence = json.loads(path.read_text(encoding="utf-8"))
        return observed_windows_behavior(evidence)
    except (OSError, ValueError, KeyError, TypeError):
        return {"kind": "windows_vm_demo", "status": "no_report", "detail": "Chưa có báo cáo lần chạy Windows hợp lệ cho mẫu này."}

def observed_windows_behavior(evidence, *, expected_run_id=None):
    run_id = evidence["run_id"]
    if (
        evidence["sha256"] != WINDOWS_DEMO_SHA256 or evidence["os"] != "Windows"
        or type(run_id) is not int or run_id <= 0
        or (expected_run_id is not None and run_id != expected_run_id)
        or evidence["stdout"] != "WINDOWS_VM_DEMO"
        or evidence["file_name"] != "windows-demo-note.txt"
        or evidence["file_content"] != "WINDOWS_DEMO_NOTE"
        or type(evidence["exit_code"]) is not int or evidence["exit_code"] != 0
    ):
        raise ValueError("Windows evidence does not match the approved test")
    return {
        "kind": "windows_vm_demo", "status": "completed", "run_url": f"{RUN_URL}{run_id}",
        "detail": (
            f"Trong máy ảo Windows, mẫu lành đã in {evidence['stdout']}, tạo tệp {evidence['file_name']} "
            f"chứa dòng {evidence['file_content']} trong thư mục tạm và kết thúc với mã {evidence['exit_code']}."
        ),
    }
