from datetime import datetime
import json
from pathlib import Path


ANDROID_SAMPLE_SHA256 = "6e2dd11d231d4e13ad7150ef9af458477439bbe915e2cb8e9fb57b28498b4010"
ANDROID_RUN_LABEL = "Lần chạy Android cách ly"
ANDROID_RUN_LIMIT = "Kết quả chỉ phản ánh lượt thử này trên máy ảo ngắt mạng. Hành vi khi có Internet chưa được quan sát."
REPORT_PATH = Path(__file__).resolve().parent / "samples" / "ryumoto_android_report.json"


def load_android_run(digest, path=REPORT_PATH):
    if digest != ANDROID_SAMPLE_SHA256:
        return None
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
        if report["sha256"] != digest or report["network"] != "disabled":
            return None
        if datetime.fromisoformat(report["observed_at"]).tzinfo is None:
            return None
        if report["outcome"] not in {"confirmed_reset", "inconclusive", "unexpected"}:
            return None
        if type(report["injector_observed"]) is not bool or (report["outcome"] == "confirmed_reset" and not report["injector_observed"]):
            return None
        for field in ("environment", "startup", "injector", "implementation"):
            value = report[field]
            if not isinstance(value, str) or not 1 <= len(value) <= 380:
                return None
        return {**report, "status": "completed" if report["injector_observed"] else "partial", "limit": ANDROID_RUN_LIMIT}
    except (OSError, ValueError, KeyError, TypeError):
        return None
