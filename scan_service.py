import asyncio
from datetime import timedelta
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

from behaviors import PLAIN_INDICATORS, PROCESS_INDICATOR, SECTION_INDICATOR, observations, warning_reasons
from cloud_model import REVIEW_TOKENS, run_model
from pe_scan import MAX_FILE_SIZE
from signatures import MALWARE_FAMILIES
from storage import DB_PATH, lookup_signature, prepare_store

HERE = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)
ghidra_slot = Lock()
GROQ_MODEL = "openai/gpt-oss-20b"
MISSING_RUNTIME_EVIDENCE = {
    SECTION_INDICATOR: "Chưa quan sát vùng có quyền sửa và chạy có thực sự bị sửa rồi được dùng để chạy lệnh hay không.",
    PROCESS_INDICATOR: "Chưa quan sát tệp có thực sự dùng các chức năng đó để can thiệp vào chương trình khác hay không.",
}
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
    if not ghidra_slot.acquire(timeout=3):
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
        ghidra_slot.release()


def report_schema(evidence, narrative):
    if narrative:
        properties = {"assessment": {"type": "string"}, "missing_information": {"type": "string"}}
    else:
        properties = {
            "evidence_ids": {"type": "array", "items": {"type": "string", "enum": [item["id"] for item in evidence]}},
        }
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def unknown_review_evidence(result):
    background = {"SHA"} if result["indicators"] else {"SHA", "PE", "GHIDRA"}
    return [item for item in result["evidence"] if item["id"] in background or item["id"].startswith("FLAG")]


def unknown_review_messages(result, evidence):
    indicators = sorted(result["indicators"], key=lambda indicator: indicator != SECTION_INDICATOR)
    signals = [indicator if indicator == SECTION_INDICATOR else PLAIN_INDICATORS.get(indicator, indicator) for indicator in indicators]
    missing = [
        MISSING_RUNTIME_EVIDENCE.get(indicator, "Chưa quan sát dấu hiệu này có dẫn đến hành vi thực tế khi tệp chạy hay không.")
        for indicator in indicators
    ]
    if len(signals) == 2:
        observed = f"{signals[0]} Ngoài ra, {signals[1][0].lower()}{signals[1][1:]}"
        length = "bằng hai câu, một câu cho mỗi dấu hiệu"
    else:
        observed = "\n".join(f"- {signal}" for signal in signals) or "- Chưa có dấu hiệu nào bật cảnh báo trong phần cấu trúc đã đọc."
        length = "bằng một hoặc hai câu"
    if not missing:
        missing.append("Chưa biết nguồn tệp và tệp thực sự làm gì khi chạy.")
    unknown = "\n".join(f"- {item}" for item in missing)
    context = " ".join(item["detail"] for item in evidence if item["id"] in {"SHA", "GHIDRA", "PE"})
    return [
        {"role": "system", "content": (
            "Viết bằng tiếng Việt dễ hiểu. Trả JSON có hai trường. "
            f"assessment viết lại đầy đủ mục DẤU HIỆU ĐÃ THẤY {length}. "
            "missing_information diễn đạt mục DỮ LIỆU CÒN THIẾU bằng một hoặc hai câu. "
            "Phần BỐI CẢNH chỉ để hiểu phạm vi kiểm tra. Không lặp lại kết quả tra chữ ký trong assessment. "
            "Chưa đủ căn cứ để kết luận tệp độc hại hoặc an toàn. Không yêu cầu mở tệp. "
            "Giải thích vì sao dấu hiệu đáng xem thêm. Có thể hiểu ghi là sửa nội dung và thực thi là chạy nội dung như lệnh."
        )},
        {"role": "user", "content": (
            f"DẤU HIỆU ĐÃ THẤY\n{observed}\n\n"
            f"DỮ LIỆU CÒN THIẾU\n{unknown}\n\n"
            f"BỐI CẢNH\nChỉ đọc tệp, chưa chạy. {context}"
        )},
    ]


def read_model_text(report, field):
    value = report[field]
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = " ".join(value.split())
    if not 15 <= len(value) <= 520:
        raise ValueError(f"{field} must contain a short explanation")
    return value


def read_unknown_review(result, report):
    assessment = read_model_text(report, "assessment")
    missing = read_model_text(report, "missing_information")
    text = assessment.casefold()
    for indicator in result["indicators"]:
        if any(not any(term in text for term in group) for group in SIGNAL_TERMS.get(indicator, ())):
            raise ValueError("Assessment omitted an observed warning")
    if not result["indicators"]:
        no_warning = ("chưa có", "không có", "chưa thấy", "không thấy", "chưa phát hiện", "không phát hiện")
        if not any(term in text for term in no_warning) or not any(term in text for term in ("dấu hiệu", "cảnh báo")):
            raise ValueError("Assessment omitted the no-warning finding")
    if not any(term in missing.casefold() for term in ("chưa", "thiếu", "cần", "không rõ")):
        raise ValueError("Assessment omitted the evidence gap")
    return assessment, missing


def recommended_action(result):
    signature = result["signature"]
    if signature and signature["simulated"]:
        return "Thử một tệp mẫu khác để xem kết quả khi danh sách chưa có tệp trùng."
    if signature:
        return "Để riêng tệp và xem thông báo từ nguồn công bố trước khi xử lý."
    return "Nếu chưa rõ nguồn gốc, hãy xác nhận người gửi hoặc nơi tải trước khi mở tệp."


def grounded_assessment(result, evidence_ids):
    signature = result["signature"]
    if signature and signature["simulated"]:
        assessment = "Web đã nhận ra một tệp lành dùng để thử chức năng nhận diện."
    elif signature:
        assessment = f"SHA-256 khớp mẫu {signature['family']} đã được công bố ({signature['type']})."
    elif result["indicators"]:
        assessment = "Có dấu hiệu cần kiểm tra thêm. Chưa thể kết luận tệp có mã độc."
    else:
        assessment = "Chưa thấy dấu hiệu trong lần kiểm tra này. Kết quả chưa xác nhận tệp an toàn."

    selected = [
        item for item in result["evidence"]
        if item["id"] in evidence_ids and item["detail"].startswith("Có thể ")
    ]
    actions = [f"• {item['detail']} ({item['label']})" for item in selected]
    if signature and not signature["simulated"]:
        if family := MALWARE_FAMILIES.get(signature["family"]):
            actions.append(f"Theo {family.publisher}, {family.description}")
    return assessment, "\n".join(actions) or "Bằng chứng đọc được chưa đủ để nêu một hành vi cụ thể."


def generate_report(result, api_key, ollama_url=""):
    narrative = result["status"] == "no_match"
    evidence = unknown_review_evidence(result) if narrative else result["evidence"]
    schema = report_schema(evidence, narrative)
    if narrative:
        messages = unknown_review_messages(result, evidence)
    else:
        signature = result["signature"]
        summary = {
            "scan_status": result["status"], "file_type": result["type"], "size_bytes": result["size"],
            "signature_label": signature["label"],
            "known_family": signature["family"] if not signature["simulated"] else None,
            "signature_simulated": bool(signature["simulated"]),
            "static_findings": evidence,
        }
        messages = [
            {"role": "system", "content": (
                "Chọn một đến bốn mã bằng chứng cho báo cáo phân tích tĩnh. Chọn SHA để dẫn căn cứ đối chiếu. "
                "Nếu có hàm API, hãy chọn một hàm cho thấy tệp có thể làm gì. Ưu tiên lời gọi trực tiếp. "
                "Chỉ trả JSON với mảng evidence_ids chứa các mã có sẵn."
            )},
            {"role": "user", "content": json.dumps(summary, ensure_ascii=False)},
        ]
    try:
        if api_key or ollama_url:
            report, model = request_provider(messages, schema, api_key, ollama_url)
        elif platform.system() == "Linux" and platform.machine() == "x86_64":
            if not ghidra_slot.acquire(timeout=3):
                raise RuntimeError("The CPU is busy processing another Ghidra or LLM request.")
            try:
                report, model = run_model(messages, schema, narrative=narrative)
            finally:
                ghidra_slot.release()
        else:
            return None, "Chưa cấu hình LLM. Kết quả quét vẫn hiển thị ở trên."
        if narrative:
            codes = [item["id"] for item in evidence]
        else:
            codes = report["evidence_ids"]
            allowed_ids = {item["id"] for item in evidence}
            if not isinstance(codes, list) or not codes or any(not isinstance(code, str) or code not in allowed_ids for code in codes):
                raise ValueError("Report must cite input evidence IDs")
            codes = list(dict.fromkeys(codes))[:6]
        assessment, actions = grounded_assessment(result, codes)
        result_report = {
            "model": model, "assessment": assessment, "possible_actions": actions,
            "next_step": recommended_action(result),
            "evidence_ids": codes,
        }
        if narrative:
            result_report["assessment"], result_report["missing_information"] = read_unknown_review(result, report)
        return result_report, None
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
        progress("Đang đọc chi tiết chương trình bằng Ghidra qua MCP…")
    ghidra, ghidra_notice = read_ghidra(data)
    result.update(status="match" if signature else "no_match", signature=signature, ghidra=ghidra, ghidra_notice=ghidra_notice)
    result["warning_reasons"] = warning_reasons(result)
    result["evidence"] = observations(result, ghidra, signature)
    if progress:
        progress("Đang viết nhận định từ bằng chứng…" if signature is None else "Đang dùng AI để chọn chi tiết giải thích…")
    result["report"], result["report_notice"] = generate_report(result, api_key, ollama_url)
    return result
