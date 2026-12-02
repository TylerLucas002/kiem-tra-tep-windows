import asyncio
from datetime import timedelta
import json
import logging
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from threading import Lock
from urllib.error import URLError
from urllib.request import Request, urlopen

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import TextContent

from behaviors import observations
from pe_scan import MAX_FILE_SIZE
from storage import DB_PATH, lookup_signature, prepare_store

HERE = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)
ghidra_slot = Lock()
GROQ_MODEL = "openai/gpt-oss-20b"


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
    if not ghidra_slot.acquire(timeout=3):
        return None, "Ghidra đang xử lý một lượt khác. Em có thể quét lại sau."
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
        ghidra_slot.release()


def report_schema(evidence):
    properties = {
        "explanation": {"type": "string", "description": "Một hoặc hai câu giải thích bằng tiếng Việt."},
        "evidence_ids": {"type": "array", "items": {"type": "string", "enum": [item["id"] for item in evidence]}},
    }
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def grounded_assessment(result, evidence_ids):
    signature = result["signature"]
    if signature and signature["simulated"]:
        assessment = "Khớp chữ ký mô phỏng. Đây là tệp lành dùng để minh họa luồng kiểm tra."
        next_step = "Thử mẫu còn lại để so sánh kết quả khi SHA-256 chưa khớp."
    elif signature:
        assessment = f"SHA-256 khớp mẫu {signature['family']} đã được công bố ({signature['type']})."
        next_step = "Cô lập tệp và kiểm tra cảnh báo gốc trước khi xử lý."
    elif result["indicators"]:
        assessment = "Có dấu hiệu cần xem xét. Chưa có chữ ký khớp để xác định họ mã độc."
        next_step = "Kiểm tra thêm đường gọi từ điểm vào và đối chiếu với nguồn của tệp."
    else:
        assessment = "Chưa có chữ ký khớp hay dấu hiệu trong phạm vi đã đọc. Chưa đủ bằng chứng để xác nhận độ an toàn."
        next_step = "Xác minh nguồn của tệp và phân tích thêm nếu tệp vẫn đáng ngờ."

    candidates = [item for item in result["evidence"] if item["detail"].startswith("Có thể ")]
    selected = [item for item in candidates if item["id"] in evidence_ids] or candidates[:4]
    if selected:
        actions = "\n".join(f"• {item['detail']} ({item['label']})" for item in selected)
    elif signature and not signature["simulated"]:
        actions = "Cảnh báo CISA mô tả Akira là ransomware có thể mã hóa dữ liệu. Chữ ký xác định mẫu, còn lượt quét này chỉ đọc tĩnh."
    else:
        actions = "Bằng chứng đọc được chưa đủ để nêu một hành vi cụ thể."
    return assessment, actions, next_step, selected


def generate_report(result, api_key, ollama_url=""):
    if not api_key and not ollama_url:
        return None, "Chưa cấu hình LLM. Kết quả quét vẫn hiển thị ở trên."

    evidence = result["evidence"]
    schema = report_schema(evidence)
    signature = result.get("signature")
    summary = {
        "scan_status": result["status"], "file_type": result.get("type"), "size_bytes": result.get("size"),
        "signature_label": signature["label"] if signature else None,
        "known_family": signature["family"] if signature else None,
        "signature_simulated": bool(signature and signature["simulated"]),
        "static_findings": evidence,
    }
    messages = [
        {"role": "system", "content": (
            "Viết bằng tiếng Việt có dấu. Tạo một hoặc hai câu explanation để giải thích lý do kết quả quét dựa trên dữ kiện có sẵn. "
            "Nêu một khả năng từ dữ kiện cụ thể nếu có, và phân biệt import với lời gọi đã thấy. "
            "Nếu khớp chữ ký mô phỏng, ghi rõ đây là mẫu lành trong mô phỏng. Nếu chưa khớp, diễn đạt ví dụ: "
            "‘Danh sách hiện tại chưa có mã SHA-256 trùng. Phép kiểm tra này chưa đủ để xác nhận tệp an toàn.’ "
            "Không tự xác định họ mã độc, không khẳng định hành vi đã xảy ra, không thêm chi tiết ngoài dữ kiện. "
            "Trong evidence_ids, chọn ít nhất một mã dữ kiện được trích dẫn."
        )},
        {"role": "user", "content": json.dumps(summary, ensure_ascii=False)},
    ]
    if api_key:
        model = GROQ_MODEL
        endpoint = "https://api.groq.com/openai/v1/chat/completions"
        body = {
            "model": model, "messages": messages, "reasoning_effort": "low", "max_completion_tokens": 1200,
            "response_format": {"type": "json_schema", "json_schema": {"name": "file_assessment", "strict": True, "schema": schema}},
        }
    else:
        model = os.environ.get("PE_OLLAMA_MODEL", "qwen2.5-coder:3b")
        endpoint = f"{ollama_url.rstrip('/')}/api/chat"
        body = {"model": model, "messages": messages, "stream": False, "format": schema, "options": {"num_predict": 700}}
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers)
    try:
        with urlopen(request, timeout=25 if api_key else 90) as response:
            outer = json.loads(response.read(65_536))
        message = outer["choices"][0]["message"] if api_key else outer["message"]
        report = json.loads(message["content"])
        explanation = report["explanation"]
        if not isinstance(explanation, str) or not explanation.strip():
            raise ValueError("The explanation must contain text")
        codes = report["evidence_ids"]
        allowed_ids = {item["id"] for item in evidence}
        if not isinstance(codes, list) or not codes or any(not isinstance(code, str) or code not in allowed_ids for code in codes):
            raise ValueError("Report must cite input evidence IDs")
        assessment, actions, next_step, selected = grounded_assessment(result, codes)
        codes = list(dict.fromkeys(["SHA", *codes, *(item["id"] for item in selected)]))
        return {
            "model": model, "assessment": assessment, "possible_actions": actions, "next_step": next_step,
            "explanation": explanation.strip()[:900], "evidence_ids": codes,
        }, None
    except (URLError, TimeoutError, KeyError, IndexError, AttributeError, TypeError, ValueError) as error:
        logger.warning("LLM report unavailable (%s, HTTP status %s)", type(error).__name__, getattr(error, "code", None))
        return None, "LLM chưa trả được báo cáo hợp lệ. Kết quả quét và bằng chứng vẫn hiển thị."


def check_upload(data, api_key="", ollama_url="", db_path=DB_PATH, progress=None):
    if len(data) > MAX_FILE_SIZE:
        return {"status": "unavailable", "error": "Chọn tệp nhỏ hơn hoặc bằng 10 MB."}
    try:
        result = inspect_file(data)
    except (OSError, subprocess.SubprocessError, ValueError):
        return {"status": "unavailable", "error": "Không đọc được cấu trúc tệp Windows."}
    if "error" in result:
        return {"status": "unavailable", **result}
    try:
        prepare_store(db_path)
        signature = lookup_signature(result["sha256"], db_path)
    except (sqlite3.Error, OSError):
        logger.exception("Signature lookup failed")
        return {"status": "unavailable", "error": "Không truy vấn được kho chữ ký SQLite.", **result}

    if progress:
        progress("Đang đọc bằng chứng bằng Ghidra qua MCP…")
    ghidra, ghidra_notice = read_ghidra(data)
    result.update(status="match" if signature else "no_match", signature=signature, ghidra=ghidra, ghidra_notice=ghidra_notice)
    result["evidence"] = observations(result, ghidra, signature)
    if progress and (api_key or ollama_url):
        progress("LLM đang viết nhận định từ bằng chứng…")
    result["report"], result["report_notice"] = generate_report(result, api_key, ollama_url)
    return result
