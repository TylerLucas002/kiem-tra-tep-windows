import asyncio
from datetime import timedelta
import hashlib
import json
import logging
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
from threading import Lock
from urllib.request import Request, urlopen

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import TextContent

from antivirus import ENGINE_MESSAGES, scan_antivirus
from behaviors import PROCESS_INDICATOR, SECTION_INDICATOR, observations, warning_reasons
from cloud_model import REVIEW_TOKENS, run_model
from pe_scan import MAX_FILE_SIZE
from storage import DB_PATH, lookup_signature, prepare_store

HERE = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)
runtime_slot = Lock()
GROQ_MODEL = "openai/gpt-oss-20b"
SIGNAL_TERMS = {
    SECTION_INDICATOR: (("vùng", "phần"), ("ghi", "sửa", "thay đổi"), ("chạy", "thực thi")),
    PROCESS_INDICATOR: (("chương trình khác", "tiến trình khác"), ("sửa", "can thiệp", "thay đổi")),
}


def inspect_file(data):
    process = subprocess.run([sys.executable, str(HERE / "pe_scan.py")], input=data, capture_output=True, timeout=10, check=True)
    return json.loads(process.stdout)


async def call_ghidra_mcp(sample):
    env = {key: os.environ[key] for key in ("PE_GHIDRA_HOME", "PE_RUNTIME_ROOT", "JAVA_HOME") if os.environ.get(key)}
    env.update(PE_MCP_INPUT=str(sample), PYTHONUTF8="1")
    parameters = StdioServerParameters(command=sys.executable, args=[str(HERE / "ghidra_mcp.py")], env=env)
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer, read_timeout_seconds=timedelta(seconds=230)) as session:
            await session.initialize()
            response = await session.call_tool("analyze_uploaded_pe", arguments={})
            if response.isError:
                raise RuntimeError("MCP did not return Ghidra evidence.")
            if response.structuredContent:
                result = response.structuredContent
            elif len(response.content) == 1 and isinstance(response.content[0], TextContent):
                result = json.loads(response.content[0].text)
            else:
                raise RuntimeError("MCP returned an unexpected evidence format.")
            if not isinstance(result, dict) or not {"focus_basis", "calls", "imports"} <= result.keys():
                raise RuntimeError("Ghidra evidence was incomplete.")
            return result


def read_ghidra(data):
    if not runtime_slot.acquire(timeout=3):
        return None, "Ghidra đang xử lý một lượt khác. Có thể thử lại sau."
    try:
        with tempfile.TemporaryDirectory(prefix="pe-upload-") as temporary:
            sample = Path(temporary) / "sample.exe"
            sample.write_bytes(data)
            result = asyncio.run(call_ghidra_mcp(sample))
            return result, None
    except Exception:
        logger.exception("Ghidra MCP analysis failed")
        return None, "Ghidra/MCP chưa trả bằng chứng. Báo cáo chỉ sử dụng dữ liệu PE và chữ ký đã đọc được."
    finally:
        runtime_slot.release()


def read_model_text(report, field):
    value = report[field]
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = " ".join(value.split())
    if not 15 <= len(value) <= 520:
        raise ValueError(f"{field} must contain a short explanation")
    return value


def validate_warning_review(result, assessment, missing):
    text = assessment.casefold()
    for indicator in result["indicators"]:
        if any(not any(term in text for term in group) for group in SIGNAL_TERMS.get(indicator, ())):
            raise ValueError("Assessment omitted an observed warning")
    if not any(term in missing.casefold() for term in ("chưa", "thiếu", "cần", "không rõ")):
        raise ValueError("Assessment omitted the evidence gap")


def recommended_action(result):
    signature = result["signature"]
    antivirus = result.get("antivirus", {}).get("status")
    if antivirus == "test":
        return "Có thể chọn một tệp khác để kiểm tra. EICAR chỉ dùng để thử bộ quét."
    if antivirus == "detected":
        return "Giữ tệp ở nguyên vị trí, đừng mở và nhờ người phụ trách an toàn thông tin kiểm tra."
    if signature and signature["simulated"]:
        return "Thử một tệp mẫu khác để xem kết quả khi danh sách chưa có tệp trùng."
    if signature:
        return "Để riêng tệp và đọc cảnh báo gốc trước khi xử lý."
    if antivirus in {"partial", "unavailable"}:
        return "Có thể thử lại hoặc dùng bộ quét virus trên máy tính trước khi mở tệp."
    return "Nếu chưa biết tệp đến từ đâu, hãy hỏi người gửi hoặc kiểm tra lại nơi tải trước khi mở."


def generate_report(result, api_key, ollama_url=""):
    antivirus = result["antivirus"]["status"]
    signature = result["signature"]
    reasons = warning_reasons(result) if antivirus not in {"test", "detected"} else []
    facts = [ENGINE_MESSAGES[antivirus]]
    if signature and signature["simulated"]:
        facts.append("Danh sách thử của web nhận ra một tệp lành dùng để minh họa.")
    elif signature:
        facts.append(f"Dấu vân tay SHA-256 khớp tệp đã công bố thuộc họ {signature['family']}.")
    missing_fact = {
        "clear": "Chưa biết nguồn của tệp hoặc tệp làm gì khi chạy, nên chưa thể chắc chắn tệp an toàn.",
        "detected": "Chưa xác định được tệp sẽ làm gì nếu chạy hoặc nó đã từng được mở hay chưa.",
        "test": "Mẫu chuẩn này chỉ kiểm tra bộ quét có nhận ra EICAR. Thử nghiệm chưa đo khả năng nhận diện mã độc thật.",
        "partial": "Cần đọc được toàn bộ nội dung trước khi biết bộ quét có tìm thấy mã độc hay không.",
        "unavailable": "Cần quét lại để có kết quả từ bộ quét virus.",
    }[antivirus]
    properties = {"assessment": {"type": "string"}, "missing_information": {"type": "string"}}
    static_instruction = static_evidence = ""
    if reasons:
        properties["static_assessment"] = {"type": "string"}
        static_instruction = (
            "static_assessment viết lại mục DẤU HIỆU BỔ SUNG trong tối đa hai câu, nêu mỗi dấu hiệu làm được gì. "
            "Nói rõ còn thiếu quan sát hành vi khi chạy. "
        )
        static_evidence = "\n\nDẤU HIỆU BỔ SUNG\n" + "\n".join(reasons)
    schema = {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}
    messages = [
        {"role": "system", "content": (
            "Viết tiếng Việt đơn giản cho người ít dùng máy tính. Trả JSON với các trường được yêu cầu. "
            "assessment giải thích KẾT QUẢ QUÉT bằng tối đa hai câu. Giữ tên ClamAV ở đầu câu. "
            "missing_information viết lại mục GIỚI HẠN bằng một câu. "
            + static_instruction +
            "Chỉ dùng dữ kiện được đưa. Không cam đoan an toàn, không đề nghị mở hoặc chạy tệp."
        )},
        {"role": "user", "content": "KẾT QUẢ QUÉT\n" + "\n".join(facts) + "\n\nGIỚI HẠN\n" + missing_fact + static_evidence},
    ]
    try:
        if api_key or ollama_url:
            report, model = request_provider(messages, schema, api_key, ollama_url)
        elif platform.system() == "Linux" and platform.machine() == "x86_64":
            if not runtime_slot.acquire(timeout=3):
                raise RuntimeError("The CPU is busy processing another Ghidra or LLM request.")
            try:
                report, model = run_model(messages, schema, narrative=True)
            finally:
                runtime_slot.release()
        else:
            return None, "Chưa cấu hình LLM. Kết quả quét vẫn hiển thị ở trên."
        assessment = read_model_text(report, "assessment")
        missing = read_model_text(report, "missing_information")
        text = assessment.casefold()
        required_terms = {
            "clear": ("chưa phát hiện", "không phát hiện", "chưa tìm thấy", "không tìm thấy", "chưa thấy", "không thấy"),
            "detected": ("mã độc", "độc hại"),
            "test": ("eicar",),
            "partial": ("chưa", "giới hạn", "bị khóa"),
            "unavailable": ("chưa", "không thể", "lỗi"),
        }[antivirus]
        if "clamav" not in text or not any(term in text for term in required_terms):
            raise ValueError("The report omitted the antivirus result")
        codes = ["AV"]
        if signature:
            codes.append("SHA")
        review = {
            "model": model, "assessment": assessment, "missing_information": missing,
            "next_step": recommended_action(result),
            "evidence_ids": codes,
        }
        if reasons:
            try:
                static_assessment = read_model_text(report, "static_assessment")
                validate_warning_review(result, static_assessment, missing)
                review["static_assessment"] = static_assessment
                codes.extend(item["id"] for item in result["evidence"] if item["id"].startswith("FLAG"))
            except (KeyError, ValueError):
                logger.info("Additional LLM explanation did not include the observed warning")
        return review, None
    except (OSError, RuntimeError, subprocess.SubprocessError, KeyError, IndexError, AttributeError, TypeError, ValueError) as error:
        logger.warning("LLM report unavailable (%s, HTTP status %s)", type(error).__name__, getattr(error, "code", None))
        if not api_key and not ollama_url:
            logger.warning("CPU model details: %s", error)
        return None, "LLM chưa trả được báo cáo hợp lệ. Kết quả quét và bằng chứng vẫn hiển thị."


def request_provider(messages, schema, api_key, ollama_url):
    headers = {"Content-Type": "application/json"}
    if api_key:
        model = GROQ_MODEL
        endpoint = "https://api.groq.com/openai/v1/chat/completions"
        headers["Authorization"] = f"Bearer {api_key}"
        body = {
            "model": model, "messages": messages, "reasoning_effort": "low", "max_completion_tokens": 750,
            "response_format": {"type": "json_schema", "json_schema": {"name": "file_assessment", "strict": True, "schema": schema}},
        }
    else:
        model = os.environ.get("PE_OLLAMA_MODEL", "qwen2.5-coder:3b")
        endpoint = f"{ollama_url.rstrip('/')}/api/chat"
        body = {
            "model": model, "messages": messages, "stream": False, "format": schema,
            "options": {"num_predict": REVIEW_TOKENS if "assessment" in schema["properties"] else 140, "temperature": 0},
        }
    request = Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers)
    with urlopen(request, timeout=25 if api_key else 90) as response:
        outer = json.loads(response.read(65_536))
    message = outer["choices"][0]["message"] if api_key else outer["message"]
    return json.loads(message["content"]), model


def check_upload(data, api_key="", ollama_url="", db_path=DB_PATH, progress=None):
    if not data:
        return {"status": "unavailable", "error": "Tệp trống. Hãy chọn một tệp có nội dung."}
    if len(data) > MAX_FILE_SIZE:
        return {"status": "unavailable", "error": "Tệp vượt quá 10 MB. Hãy chọn tệp nhỏ hơn."}
    if progress:
        progress("ClamAV đang quét virus. Lần đầu có thể mất thêm thời gian để tải dữ liệu nhận diện…")
    if runtime_slot.acquire(timeout=12):
        try:
            antivirus = scan_antivirus(data)
        finally:
            runtime_slot.release()
    else:
        antivirus = {"engine": "ClamAV", "status": "unavailable", "signature": None, "database_checked_at": None}
    av_status = antivirus["status"]
    result = {
        "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "type": "Tệp tải lên",
        "bits": None, "entry": None, "section_count": 0, "import_count": 0,
        "indicators": [], "api_names": [], "imports": [],
    }
    av_flagged = av_status in {"test", "detected"}
    if not av_flagged and data.startswith(b"MZ"):
        try:
            pe = inspect_file(data)
            if "error" not in pe:
                result = pe
        except (OSError, subprocess.SubprocessError, ValueError):
            logger.warning("Additional PE inspection failed")

    signature = None
    lookup_notice = None
    try:
        prepare_store(db_path)
        signature = lookup_signature(result["sha256"], db_path)
    except (sqlite3.Error, OSError):
        logger.exception("Signature lookup failed")
        lookup_notice = "Chưa đối chiếu được với danh sách tệp đã biết của web."

    engine_detail = ENGINE_MESSAGES[av_status]
    if progress:
        progress(engine_detail)
    ghidra = ghidra_notice = None
    if result["bits"]:
        if progress:
            progress("Đang đọc thêm cấu trúc chương trình Windows…")
        ghidra, ghidra_notice = read_ghidra(data)
    status = av_status if av_flagged else "match" if signature else "no_match"
    result.update(status=status, signature=signature, ghidra=ghidra, ghidra_notice=ghidra_notice, antivirus=antivirus)
    result["warning_reasons"] = warning_reasons(result)
    result["evidence"] = observations(result, ghidra, signature)
    if lookup_notice:
        result["evidence"][0]["detail"] = lookup_notice
    result["evidence"].insert(0, {"id": "AV", "label": "Kết quả từ bộ quét virus", "detail": engine_detail})
    if progress:
        progress("AI đang chuẩn bị phần giải thích…")
    result["report"], result["report_notice"] = generate_report(result, api_key, ollama_url)
    return result
