import json
from pathlib import Path
import subprocess
import sys

PDF_SOURCE = "Đọc hành động PDF"
PDF_SCOPE = "Chỉ đọc khai báo trên đường mở tài liệu. Chưa quan sát PDF khi mở trong trình đọc."
MAX_PDF_MB = 25
MAX_PDF_BYTES = MAX_PDF_MB * 1024 * 1024
WORKER_MEMORY_BYTES = 256 * 1024 * 1024
MAX_ACTION_NODES = 64
OPEN_ACTION_WARNINGS = {
    "/URI": "PDF yêu cầu trình đọc mở một liên kết khi mở tài liệu, trước khi người dùng bấm liên kết.",
    "/JavaScript": "PDF khai báo chạy JavaScript khi mở tài liệu.",
    "/Launch": "PDF yêu cầu trình đọc mở tệp hoặc chạy một chương trình khi mở tài liệu.",
    "/SubmitForm": "PDF yêu cầu trình đọc gửi dữ liệu biểu mẫu khi mở tài liệu.",
}


def read_pdf(sample, size, progress):
    try:
        with sample.open("rb") as source:
            if source.read(5) != b"%PDF-":
                return None
            if size > MAX_PDF_BYTES:
                return {"status": "limited", "detail": f"Phân tích hành động PDF áp dụng tới {MAX_PDF_MB} MB."}
            if progress:
                progress("Đang đọc hành động khi mở PDF…")
            source.seek(0)
            process = subprocess.run(
                [sys.executable, "-I", str(Path(__file__).resolve())], stdin=source,
                capture_output=True, timeout=5, check=True,
            )
            return json.loads(process.stdout)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "detail": "Hết thời gian đọc hành động khi mở PDF."}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"status": "failure", "detail": "Chưa đọc được khai báo hành động khi mở PDF."}


def inspect_pdf(source):
    from pypdf import PdfReader
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

    with PdfReader(source, strict=True, xref_stream_maximum_entries=100_000) as reader:
        if reader.is_encrypted:
            return {"status": "limited", "detail": "PDF có mã hóa. Chưa đọc được hành động khi mở tài liệu."}
        root_action = reader.root_object.get("/OpenAction")
        if isinstance(root_action, IndirectObject):
            root_action = root_action.get_object()
        # An array at the root of OpenAction is a destination within the document.
        if not isinstance(root_action, DictionaryObject):
            return {"status": "completed", "detail": "Không thấy hành động tự động thuộc nhóm đang kiểm tra khi mở PDF."}
        pending = [root_action]
        seen = set()
        warnings = []
        limited = False
        for _ in range(MAX_ACTION_NODES):
            if not pending:
                break
            action = pending.pop()
            if isinstance(action, IndirectObject):
                reference = (action.idnum, action.generation)
                if reference in seen:
                    continue
                seen.add(reference)
                action = action.get_object()
            if isinstance(action, ArrayObject):
                pending.extend(reversed(action[:MAX_ACTION_NODES]))
                limited |= len(action) > MAX_ACTION_NODES
            elif isinstance(action, DictionaryObject):
                kind = action.get("/S")
                if isinstance(kind, str) and (warning := OPEN_ACTION_WARNINGS.get(kind)) and warning not in warnings:
                    warnings.append(warning)
                if next_action := action.get("/Next"):
                    pending.append(next_action)
            else:
                limited = True
        limited |= bool(pending)
        if warnings:
            detail = " ".join(warnings)
        else:
            detail = "Không thấy hành động tự động thuộc nhóm đang kiểm tra khi mở PDF."
        if limited:
            detail += " Chưa đọc hết chuỗi hành động khi mở PDF."
        return {"status": "suspicious" if warnings else "partial" if limited else "completed",
                "detail": detail, "warnings": warnings, "incomplete": limited}


if __name__ == "__main__":
    if sys.platform == "linux":
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (WORKER_MEMORY_BYTES, WORKER_MEMORY_BYTES))
    print(json.dumps(inspect_pdf(sys.stdin.buffer)))
