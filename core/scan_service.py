import asyncio
from concurrent.futures import Future, InvalidStateError, ThreadPoolExecutor
from datetime import timedelta
import hashlib
from io import BytesIO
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
from time import monotonic, time
from urllib.request import Request, urlopen

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import TextContent

from scanners.android.android_vm_report import ANDROID_RUN_LABEL, load_android_run
from scanners.antivirus import prepare_clamav, scan_antivirus, select_database
from scanners.android.apk_scan import APK_SCAN_SECONDS, APP_STORE_RELEASES, apk_installation_context
from core.paths import PROJECT_ROOT
from core.behaviors import ghidra_indicators, installer_signature_match, observations, warning_reasons, zip_known_signature
from plugins.cape_sandbox import CAPE_SOURCE, poll_report, submit_exe
from ai.cloud_model import REVIEW_TOKENS, run_model
from scanners.windows.installer_scan import scan_installer
from ai.llm_review import (
    evidence_context, make_apk_release_request, make_compact_review_request, make_review_request, read_model_text,
    validate_review,
)
from scanners.documents.pdf_scan import read_pdf
from scanners.documents.python_scan import MAX_SOURCE_BYTES, source_language
from scanners.windows.release_provenance import lookup_winget_release, verified_release, verify_authenticode
from plugins.sandbox_demo import DEMO_SHA256, run_sandbox_demo
from core.scan_limits import (
    CLAMAV_EXTENDED_MIN_BYTES, CLAMAV_EXTENDED_SCAN_SECONDS, MAX_GHIDRA_IMAGE_MB, MAX_PE_ANALYSIS_BYTES,
    MAX_UPLOAD_BYTES, MAX_UPLOAD_MB, MAX_ZIP_APK_CANDIDATE_BYTES, MAX_ZIP_APK_FILES,
    MAX_ZIP_PE_FILES, MIB, ZIP_APK_ANALYSIS_SECONDS,
)
from core.scan_outcomes import antivirus_detail, provenance_rows
from database.signatures import EXE_REVIEW_DEMO_SHA256, ZIP_BOMB_TYPE
from database.storage import DB_PATH, lookup_signature, lookup_signatures, prepare_store, published_zip_bomb
from scanners.windows.windows_vm_report import WINDOWS_DEMO_SHA256, load_windows_demo_report
from scanners.yara_scan import scan_with_yara
from scanners.archives.zip_profile import inspect_zip_profile

logger = logging.getLogger(__name__)
runtime_slot = Lock()
clamav_scan_slot = Lock()
clamav_preload = None
clamav_preload_profile = None
startup_scan_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="startup-clamav-scan")
GROQ_MODEL = "openai/gpt-oss-20b"
REVIEW_ERRORS = (OSError, RuntimeError, subprocess.SubprocessError, KeyError, IndexError, AttributeError, TypeError, ValueError)
GHIDRA_TIMEOUT_NOTICE = "Ghidra qua MCP hết thời gian phân tích."
GHIDRA_IMAGE_NOTICE = f"Vùng chương trình được nạp vượt giới hạn phân tích sâu {MAX_GHIDRA_IMAGE_MB} MB."


def start_clamav_preload(executor):
    global clamav_preload, clamav_preload_profile
    clamav_preload_profile = Future()
    clamav_preload = executor.submit(preload_clamav, clamav_preload_profile)


def preload_clamav(profile):
    started = monotonic()
    logger.info("Preparing ClamAV signatures at startup")
    try:
        database, _ = select_database(loading_at_startup=True)
        if not database:
            return
        # While the first file is being selected, let its scan choose the matching signature profile.
        try:
            detect_pua = profile.result(timeout=1)
        except TimeoutError:
            detect_pua = False
        if prepare_clamav(database, detect_pua=detect_pua):
            logger.info("Prepared ClamAV signatures at startup in %.1fs", monotonic() - started)
    except (OSError, subprocess.SubprocessError) as error:
        logger.warning("ClamAV signature preload failed (%s)", type(error).__name__)


def scan_with_clamav(sample, digest, *, extended=False, detect_pua=False, overlap_analysis=False):
    started = monotonic()
    wait = 0
    if (preload := clamav_preload) is not None and not preload.done():
        if (profile := clamav_preload_profile) is not None:
            try:
                profile.set_result(detect_pua)
            except InvalidStateError:
                pass
        preload.result()
        wait = monotonic() - started
    antivirus = {"engine": "ClamAV", "status": "unavailable", "signature": None, "database_checked_at": None, "reason": "runtime"}
    if clamav_scan_slot.acquire(timeout=12):
        try:
            if overlap_analysis or runtime_slot.acquire(timeout=12):
                try:
                    antivirus = scan_antivirus(
                        sample, digest, extended=extended, detect_pua=detect_pua,
                        prefer_resident=platform.system() == "Linux" and not extended,
                    )
                finally:
                    if not overlap_analysis:
                        runtime_slot.release()
        finally:
            clamav_scan_slot.release()
    timings = {"clamav": round(monotonic() - started, 2)}
    if wait >= 0.1:
        timings["clamav_preload_wait"] = round(wait, 2)
    return antivirus, timings


def inspect_file(sample, *, headers_only=False):
    command = [sys.executable, "-m", "scanners.windows.pe_scan"]
    if headers_only:
        command.append("--headers-only")
    elif sample.stat().st_size > MAX_PE_ANALYSIS_BYTES:
        process = subprocess.run(
            [*command, "--file", str(sample.resolve())], cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True,
        )
        return json.loads(process.stdout)
    with sample.open("rb") as source:
        process = subprocess.run(command, cwd=PROJECT_ROOT, stdin=source, capture_output=True, timeout=10, check=True)
    return json.loads(process.stdout)


def read_apk(sample, *, deadline=None):
    timeout = min(3, max(0, deadline - monotonic())) if deadline is not None else 3
    if not runtime_slot.acquire(timeout=timeout):
        return {"status": "failure", "incomplete": True, "detail": "Máy chủ đang bận. Chưa đọc được quyền và mã Android."}
    try:
        timeout = APK_SCAN_SECONDS if deadline is None else min(APK_SCAN_SECONDS, deadline - monotonic())
        if timeout <= 0:
            raise subprocess.TimeoutExpired("apk_scan.py", 0)
        process = subprocess.run(
            [sys.executable, "-m", "scanners.android.apk_scan", str(sample.resolve())], cwd=PROJECT_ROOT,
            capture_output=True, timeout=timeout, check=True,
        )
        return json.loads(process.stdout)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "incomplete": True, "detail": "Hết thời gian đọc quyền và mã Android."}
    except (OSError, subprocess.SubprocessError, ValueError):
        logger.warning("Android APK inspection failed")
        return {"status": "failure", "incomplete": True, "detail": "Chưa đọc được quyền và mã Android trong lần này."}
    finally:
        runtime_slot.release()


def explain_apk_origin(apk, digest):
    if installation := apk_installation_context(apk, digest):
        apk["installation"] = installation
        apk["fact"] = f"{installation['detail']} {apk['fact']}"
        if not apk.get("warnings") and not apk.get("reset_from_button"):
            apk["capability"] = installation["capability"]


def analyze_zip_apks(candidates, members):
    deadline = monotonic() + ZIP_APK_ANALYSIS_SECONDS
    files = []
    with tempfile.TemporaryDirectory(prefix="zip-apk-") as directory:
        sample = Path(directory) / "member.apk"
        for index, data in candidates:
            if monotonic() >= deadline:
                break
            try:
                sample.write_bytes(data)
                apk = read_apk(sample, deadline=deadline)
            except OSError:
                logger.warning("Could not stage APK from ZIP")
                apk = {"status": "failure", "incomplete": True, "detail": "Chưa chuẩn bị được APK để đọc mã."}
            explain_apk_origin(apk, members[index - 1]["sha256"])
            files.append({"member_index": index, "apk": apk})
    return files


async def call_ghidra_mcp(sample, *, batch=False):
    env = {key: os.environ[key] for key in ("PE_GHIDRA_HOME", "PE_RUNTIME_ROOT", "JAVA_HOME") if os.environ.get(key)}
    env.update(PE_MCP_INPUT=str(sample.resolve()), PYTHONUTF8="1")
    parameters = StdioServerParameters(
        command=sys.executable, args=["-m", "plugins.ghidra_mcp"], cwd=PROJECT_ROOT, env=env,
    )
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer, read_timeout_seconds=timedelta(seconds=230)) as session:
            await session.initialize()
            tool = "analyze_uploaded_zip_pe" if batch else "analyze_uploaded_pe"
            response = await session.call_tool(tool, arguments={})
            if response.isError:
                raise RuntimeError("MCP did not return Ghidra evidence.")
            if response.structuredContent:
                result = response.structuredContent
            elif len(response.content) == 1 and isinstance(response.content[0], TextContent):
                result = json.loads(response.content[0].text)
            else:
                raise RuntimeError("MCP returned an unexpected evidence format.")
            if not batch and isinstance(result, dict) and result.get("status") in {"limited", "timeout"}:
                return result
            required = {"files"} if batch else {"focus_basis", "calls", "imports"}
            if not isinstance(result, dict) or not required <= result.keys():
                raise RuntimeError("Ghidra evidence was incomplete.")
            return result


def read_ghidra(sample, *, batch=False):
    if not runtime_slot.acquire(timeout=3):
        return None, "Ghidra đang xử lý một lượt khác. Có thể thử lại sau."
    try:
        result = asyncio.run(call_ghidra_mcp(sample, batch=batch))
        if not batch:
            if result.get("status") == "limited":
                return None, GHIDRA_IMAGE_NOTICE
            if result.get("status") == "timeout":
                return None, GHIDRA_TIMEOUT_NOTICE
        return result, None
    except TimeoutError:
        return None, GHIDRA_TIMEOUT_NOTICE
    except Exception:
        logger.exception("Ghidra MCP analysis failed")
        return None, "Ghidra qua MCP chưa trả dữ liệu. Báo cáo dựa trên các kết quả đã có."
    finally:
        runtime_slot.release()


def recommended_action(result, review=None):
    signature = result["signature"]
    antivirus = result.get("antivirus", {}).get("status")
    if antivirus == "test":
        return "Có thể chọn một tệp khác để kiểm tra. EICAR chỉ dùng để thử bộ quét."
    if antivirus == "detected":
        return "Giữ tệp ở nguyên vị trí, đừng mở và nhờ người phụ trách an toàn thông tin kiểm tra."
    if zip_known_signature(result):
        return "Giữ nguyên tệp ZIP và nhờ người phụ trách an toàn thông tin kiểm tra."
    if antivirus == "pua":
        return "Khoan mở tệp. Hãy kiểm tra nguồn tải và mục đích của phần mềm."
    if signature and signature["simulated"]:
        return "Thử một tệp mẫu khác để xem kết quả khi danh sách chưa có tệp trùng."
    if (signature and signature["type"] == ZIP_BOMB_TYPE) or (result.get("zip_profile") or {}).get("status") == "suspicious":
        return "Giữ nguyên tệp và không giải nén. Nhờ người phụ trách an toàn thông tin kiểm tra nếu cần xử lý."
    if signature:
        return "Để riêng tệp và đọc cảnh báo gốc trước khi xử lý."
    if review and review.get("verdict") == "no_signs" and verified_release(result):
        return "Khi cần tải lại bộ cài, hãy dùng trang chính thức của nhà phát hành."
    if verified_release(result) and antivirus in {"partial", "unavailable"}:
        return "Có thể đối chiếu cảnh báo với nguồn tải chính thức. ClamAV vẫn chưa kiểm tra hết nội dung."
    if antivirus in {"partial", "unavailable"}:
        return "Có thể thử lại hoặc dùng bộ quét virus trên máy tính trước khi mở tệp."
    return "Nếu chưa biết tệp đến từ đâu, hãy hỏi người gửi hoặc kiểm tra lại nơi tải trước khi mở."


def request_review_model(messages, schema, api_key, ollama_url, *, max_tokens=None, small_model=False):
    if api_key or ollama_url:
        return request_provider(messages, schema, api_key, ollama_url)
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        return None, None
    if not runtime_slot.acquire(timeout=3):
        raise RuntimeError("The CPU is busy processing another Ghidra or LLM request.")
    try:
        return run_model(messages, schema, narrative=not small_model, max_tokens=max_tokens)
    finally:
        runtime_slot.release()


def draft_apk_explanation(result, api_key, ollama_url):
    apk = result.get("apk") or {}
    installation = apk.get("installation") or {}
    if not installation.get("source") or apk.get("incomplete") or apk.get("warnings"):
        return None
    summary = installation["detail"]
    messages, schema = make_apk_release_request(summary)
    try:
        report, model = request_review_model(messages, schema, api_key, ollama_url, max_tokens=96)
        if report is not None:
            read_model_text(report, "explanation")
            return summary, report, model
    except REVIEW_ERRORS as error:
        logger.info("APK explanation will be requested after scanning (%s)", type(error).__name__)
    return None


def try_compact_review(context):
    if not (request := make_compact_review_request(context)):
        return None
    with_ghidra = "GHIDRA" in context.facts
    try:
        report, model = request_review_model(*request, "", "", small_model=not with_ghidra,
                                             max_tokens=96 if with_ghidra else 64)
        if report is not None:
            decision = {
                "verdict": report["verdict"], "supporting_evidence": report["supporting_evidence"],
                "malware_type": "unknown", "secondary_evidence": report["secondary_evidence"] if with_ghidra else "none",
            }
            if with_ghidra and len(context.capabilities) == 1:
                decision["capability_evidence"] = next(iter(context.capabilities))
            elif with_ghidra and context.capabilities:
                capability = report["capability_evidence"]
                if capability not in context.capabilities:
                    raise ValueError("Capability was not observed")
                decision["capability_evidence"] = capability
            return validate_review(decision, context), model
    except REVIEW_ERRORS as error:
        logger.info("Compact review failed (%s); retrying with the main model", type(error).__name__)
    return None


def generate_report(result, api_key, ollama_url="", *, apk_draft=None):
    try:
        context = evidence_context(result)
        compact_review = try_compact_review(context) if not (api_key or ollama_url) else None
        if compact_review:
            review, model = compact_review
        else:
            if apk_draft and context.apk_release_summary == apk_draft[0]:
                _, report, model = apk_draft
            else:
                messages, schema = make_review_request(context)
                report, model = request_review_model(
                    messages, schema, api_key, ollama_url, max_tokens=96 if context.apk_release_summary else None,
                )
            if report is None:
                return None, "Chưa cấu hình LLM. Kết quả quét vẫn hiển thị ở trên."
            review = validate_review(report, context)
        for item in result.get("evidence", []):
            if item["id"] == review.get("supporting_evidence") and "zip_member_index" in item:
                review["zip_member_index"] = item["zip_member_index"]
                break
        review.update(model=model, next_step=recommended_action(result, review))
        return review, None
    except REVIEW_ERRORS as error:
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
            "options": {"num_predict": REVIEW_TOKENS, "temperature": 0},
        }
    request = Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers)
    with urlopen(request, timeout=25 if api_key else 90) as response:
        outer = json.loads(response.read(65_536))
    message = outer["choices"][0]["message"] if api_key else outer["message"]
    return json.loads(message["content"]), model


def stage_upload(source, sample):
    size = 0
    digest = hashlib.sha256()
    with sample.open("wb") as target:
        while chunk := source.read(min(MIB, MAX_UPLOAD_BYTES - size + 1)):
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                raise ValueError(f"Tệp vượt quá {MAX_UPLOAD_MB} MB. Hãy chọn tệp nhỏ hơn.")
            digest.update(chunk)
            target.write(chunk)
    if not size:
        raise ValueError("Tệp trống. Hãy chọn một tệp có nội dung.")
    return size, digest.hexdigest()


def check_upload(data, api_key="", ollama_url="", db_path=DB_PATH, progress=None, *, verify_publisher=True, filename="", cape_config=None):
    source = BytesIO(data) if isinstance(data, bytes) else data
    with tempfile.TemporaryDirectory(prefix="scan-upload-") as directory:
        try:
            source.seek(0)
            looks_like_pe = source.read(2) == b"MZ"
            source.seek(0)
            sample = Path(directory) / ("sample.exe" if looks_like_pe else "sample.bin")
            size, digest = stage_upload(source, sample)
        except ValueError as error:
            return {"status": "unavailable", "error": str(error)}
        except OSError:
            logger.exception("Staging the upload failed")
            return {"status": "unavailable", "error": "Chưa chuẩn bị được tệp để quét. Hãy thử lại sau."}
        return scan_staged_file(
            sample, size, digest, looks_like_pe, api_key, ollama_url, db_path, progress,
            verify_publisher=verify_publisher, filename=filename, cape_config=cape_config,
        )


def read_script_source(sample, size, filename, result, progress):
    language = source_language(filename, b"")
    try:
        with sample.open("rb", buffering=0) as source:
            language = source_language(filename, source.read(256).split(b"\n", 1)[0])
            if language is None:
                return
            result["source_language"] = language
            if language != "Python":
                return
            if size > MAX_SOURCE_BYTES:
                result["python"] = {"status": "limited", "detail": "Bộ đọc mã Python áp dụng cho tệp tới 512 KiB."}
                return
            if progress:
                progress("Đang đọc cú pháp Python…")
            source.seek(0)
            process = subprocess.run(
                [sys.executable, "-I", str(PROJECT_ROOT / "scanners" / "documents" / "python_scan.py")], stdin=source,
                capture_output=True, timeout=5, check=True,
            )
            result["python"] = json.loads(process.stdout)
    except subprocess.TimeoutExpired:
        result["python"] = {"status": "timeout", "detail": "Hết thời gian phân tích cú pháp Python."}
    except (OSError, subprocess.SubprocessError, ValueError):
        logger.warning("Script source inspection failed")
        if language == "Python":
            result["source_language"] = language
            result["python"] = {"status": "failure", "detail": "Chưa đọc được mã Python trong lượt này."}


def scan_result(size, digest):
    return {
        "sha256": digest, "size": size, "type": "Tệp tải lên",
        "bits": None, "entry": None, "section_count": 0, "import_count": 0,
        "indicators": [], "api_names": [], "imports": [],
    }


def scan_yara_and_zip_members(sample, size, result, db_path):
    members = []
    pending = []
    candidates = {}
    priority_candidates = {}
    apk_candidates = []
    apk_bytes_left = MAX_ZIP_APK_CANDIDATE_BYTES
    executable_count = 0
    apk_count = 0

    def collect_member(path, data):
        nonlocal executable_count
        names = ["".join(ch for ch in name if ch.isprintable())[:120] or "Tệp trong ZIP" for name in path]
        digest = hashlib.sha256(data).hexdigest()
        zip_bomb = published_zip_bomb(digest)
        member = {"name": " › ".join(names), "sha256": digest}
        members.append(member)
        if zip_bomb:
            member.update(signature=zip_bomb, hash_checked=True)
            return len(members), True
        pending.append(member)
        # Confirm the PE signature before spending a Ghidra slot on this member.
        if data.startswith(b"MZ") and len(data) >= 64:
            pe_offset = int.from_bytes(data[60:64], "little")
            if pe_offset >= 64 and data[pe_offset:pe_offset + 4] == b"PE\x00\x00":
                member["windows_pe"] = True
                executable_count += 1
                if len(candidates) < MAX_ZIP_PE_FILES:
                    candidates.setdefault(digest, (len(members), data))
        return len(members), False

    def prioritize_executable(index, data):
        member = members[index - 1]
        if member.get("windows_pe") and len(priority_candidates) < MAX_ZIP_PE_FILES:
            digest = member["sha256"]
            priority_candidates.setdefault(digest, candidates.get(digest, (index, data)))

    def collect_apk(index, data):
        nonlocal apk_count, apk_bytes_left
        apk_count += 1
        if index is None:
            return
        members[index - 1].update(android_apk=True, apk_number=apk_count)
        if len(apk_candidates) < MAX_ZIP_APK_FILES and len(data) <= apk_bytes_left:
            apk_candidates.append((index, data))
            apk_bytes_left -= len(data)

    def check_batch_signatures():
        if not pending:
            return
        batch_checked = True
        try:
            matches = lookup_signatures((member["sha256"] for member in pending), db_path)
        except (sqlite3.Error, OSError):
            logger.exception("ZIP member signature lookup failed")
            result["zip_hash_failed"] = True
            batch_checked = False
            matches = {}
        for member in pending:
            digest = member["sha256"]
            member["signature"] = matches.get(digest)
            member["hash_checked"] = batch_checked or bool(member["signature"])
        pending.clear()

    nested_apk = None if (result.get("zip_profile") or {}).get("android_manifest") else collect_apk
    yara = scan_with_yara(
        sample, size, on_member=collect_member, on_batch=check_batch_signatures,
        on_nested_apk=nested_apk, on_member_match=prioritize_executable,
    )
    result["yara"] = yara
    if yara.get("archive_detail"):
        result["zip_members"] = members
        result["zip_pe_count"] = executable_count
    if apk_count:
        result["zip_apk"] = {"total": apk_count, "files": []}
    # Each Ghidra slot covers one distinct binary. Rule matches still go first.
    for digest, candidate in candidates.items():
        if len(priority_candidates) >= MAX_ZIP_PE_FILES:
            break
        priority_candidates.setdefault(digest, candidate)
    return list(priority_candidates.values()), apk_candidates


def collect_content_evidence(sample, result, db_path, timings, progress, *, looks_like_pe, av_flagged):
    if not looks_like_pe:
        try:
            if profile := inspect_zip_profile(sample, result["size"]):
                result.update(type="Tệp nén ZIP", zip_profile=profile)
                if profile["status"] == "suspicious":
                    result["indicators"].append(profile["detail"])
        except OSError:
            logger.warning("ZIP metadata inspection failed")

    zip_candidates = []
    if not av_flagged:
        if (result.get("zip_profile") or {}).get("status") == "suspicious":
            result["yara"] = {"status": "skipped", "detail": "YARA dừng ở bảng thông tin vì ZIP đã có dấu hiệu nguy hiểm."}
        else:
            yara_started = monotonic()
            zip_candidates, apk_candidates = scan_yara_and_zip_members(sample, result["size"], result, db_path)
            timings["yara_sha256"] = round(monotonic() - yara_started, 2)
            if apk_candidates and zip_known_signature(result):
                result.pop("zip_apk")
            elif apk_candidates:
                if progress:
                    progress("Đang đọc quyền và mã Android của APK bên trong ZIP…")
                android_started = monotonic()
                try:
                    result["zip_apk"]["files"] = analyze_zip_apks(apk_candidates, result["zip_members"])
                except OSError:
                    logger.warning("Could not prepare temporary APK directory")
                timings["zip_android"] = round(monotonic() - android_started, 2)
            if looks_like_pe:
                installer_started = monotonic()
                if installer := scan_installer(sample, db_path, progress):
                    result["installer"] = installer
                    timings["installer"] = round(monotonic() - installer_started, 2)
    if (result.get("zip_profile") or {}).get("android_manifest"):
        if av_flagged:
            result["apk"] = {"status": "skipped", "detail": "Dừng đọc APK sau khi ClamAV đã nhận diện tệp."}
        else:
            if progress:
                progress("Đang đọc quyền và tham chiếu trong mã Android…")
            android_started = monotonic()
            result["apk"] = read_apk(sample)
            timings["android"] = round(monotonic() - android_started, 2)
        apk = result["apk"]
        if apk.get("package"):
            result["type"] = "Gói ứng dụng Android (APK)"
        explain_apk_origin(apk, result["sha256"])
    return zip_candidates


def analyze_zip_executables(candidates, members):
    response = None
    notice = None
    # The MCP tool reads staged filenames in order, regardless of ZIP member indexes.
    staged = [(index, f"member-{position:04d}.exe", data) for position, (index, data) in enumerate(candidates, 1)]
    try:
        with tempfile.TemporaryDirectory(prefix="zip-pe-") as directory:
            folder = Path(directory)
            for _, filename, data in staged:
                (folder / filename).write_bytes(data)
            response, notice = read_ghidra(folder, batch=True)
    except OSError:
        logger.exception("Could not stage the ZIP members for Ghidra")
        notice = "Chưa chuẩn bị được các tệp Windows bên trong ZIP cho Ghidra."

    files = (response or {}).get("files")
    if not isinstance(files, dict):
        files = {}
    findings_by_digest = {}
    for index, filename, _ in staged:
        item = files.get(filename)
        if not isinstance(item, dict):
            item = {}
        evidence = item.get("evidence")
        if item.get("status") == "completed" and isinstance(evidence, dict) and {"focus_basis", "calls", "imports"} <= evidence.keys():
            finding = {
                "member_index": index, "status": "completed", "evidence": evidence,
                "indicators": ghidra_indicators(evidence),
            }
        else:
            status = "timeout" if item.get("status") == "timeout" else "failure"
            finding = {"member_index": index, "status": status}
        findings_by_digest[members[index - 1]["sha256"]] = finding

    findings = []
    for index, member in enumerate(members, 1):
        if not member.get("windows_pe") or not (finding := findings_by_digest.get(member["sha256"])):
            continue
        if index == finding["member_index"]:
            findings.append(finding)
        else:
            alias = {"member_index": index, "status": finding["status"]}
            if finding["status"] == "completed":
                alias["reused_from_member_index"] = finding["member_index"]
            findings.append(alias)
    return findings, notice


def known_zip_bomb_result(signature, size=None):
    result = scan_result(size, signature["sha256"])
    antivirus = {"engine": "ClamAV", "status": "skipped", "signature": None, "database_checked_at": None}
    result.update(
        type="Tệp nén ZIP", status="match", signature=signature, antivirus=antivirus,
        zip_profile={"status": "skipped", "detail": "Web dừng ở bước nhận diện SHA-256 và giữ nguyên nội dung nén."},
        pe_state="unsupported", ghidra=None, ghidra_notice=None, ghidra_state=None, lookup_failed=False,
        warning_reasons=[], report=None, report_notice=None,
    )
    result["evidence"] = [
        {"id": "AV", "label": "Trạng thái bộ quét virus", "detail": antivirus_detail(antivirus)},
        *observations(result, None, signature),
    ]
    return result


def finish_cape_scan(result, config, api_key="", ollama_url=""):
    pending = result["cape"]
    if pending["status"] != "pending":
        return result
    cape = poll_report(config, pending, result["sha256"])
    if cape["status"] == "pending":
        return result
    timings = dict(result["timing_seconds"])
    wait = round(max(0, time() - pending["submitted"]), 2)
    timings["cape"] = round(timings.get("cape", 0) + wait, 2)
    timings["total"] = round(timings["total"] + wait, 2)
    updated = {**result, "cape": cape, "timing_seconds": timings}
    if cape["status"] in {"suspicious", "completed"}:
        observation = {"id": "CAPE", "label": CAPE_SOURCE, "detail": cape["detail"]}
        updated["evidence"] = [*result["evidence"], observation]
    # Reuse the static assessment on disconnect. Older pending records have
    # no initial assessment and still need one.
    if cape["status"] in {"suspicious", "completed"} or not result.get("report"):
        started = monotonic()
        updated["report"], updated["report_notice"] = generate_report(updated, api_key, ollama_url)
        elapsed = monotonic() - started
        timings["llm"] = round(timings.get("llm", 0) + elapsed, 2)
        timings["total"] = round(timings["total"] + elapsed, 2)
    return updated


def scan_staged_file(
    sample, size, digest, looks_like_pe, api_key="", ollama_url="", db_path=DB_PATH, progress=None,
    *, verify_publisher=True, filename="", cape_config=None,
):
    started = monotonic()
    if progress:
        progress("Đang đối chiếu dấu vân tay SHA-256…")
    signature = published_zip_bomb(digest)
    lookup_notice = None
    try:
        prepare_store(db_path)
        if signature is None:
            signature = lookup_signature(digest, db_path)
    except (sqlite3.Error, OSError):
        logger.exception("Signature lookup failed")
        if signature is None:
            lookup_notice = "Chưa đối chiếu được với danh sách tệp đã biết của web."

    if signature and not signature["simulated"] and signature["type"] == ZIP_BOMB_TYPE:
        result = known_zip_bomb_result(signature, size)
        if progress:
            progress("Đã nhận diện ZIP bomb theo SHA-256. AI đang giải thích kết quả…")
        result["report"], result["report_notice"] = generate_report(result, api_key, ollama_url)
        return result

    result = scan_result(size, digest)
    timings = {}
    early_apk = None
    apk_draft = None
    early_ghidra = None
    if (digest in APP_STORE_RELEASES and not looks_like_pe and signature is None and not lookup_notice
            and clamav_preload is not None and not clamav_preload.done()):
        # A pinned official APK can be read while ClamAV loads. Its draft only explains the app's purpose.
        early_apk = scan_result(size, digest)
        startup_scan = startup_scan_executor.submit(scan_with_clamav, sample, digest, overlap_analysis=True)
        try:
            zip_candidates = collect_content_evidence(
                sample, early_apk, db_path, timings, progress, looks_like_pe=False, av_flagged=False,
            )
            draft_started = monotonic()
            apk_draft = draft_apk_explanation(early_apk, api_key, ollama_url)
            timings["llm"] = round(monotonic() - draft_started, 2)
        finally:
            # Finish scanning before the caller removes the staged file, even if APK analysis failed.
            antivirus, av_timings = startup_scan.result()
        timings.update(av_timings)
    elif looks_like_pe and not verify_publisher and digest == EXE_REVIEW_DEMO_SHA256 and signature is None:
        if progress:
            progress("ClamAV và Ghidra qua MCP đang kiểm tra tệp mẫu…")
        # The exact bundled example is benign. Other EXEs still go through ClamAV first.
        startup_scan = startup_scan_executor.submit(
            scan_with_clamav, sample, digest, detect_pua=True, overlap_analysis=True,
        )
        try:
            ghidra_started = monotonic()
            early_ghidra = read_ghidra(sample)
            timings["ghidra"] = round(monotonic() - ghidra_started, 2)
        finally:
            antivirus, av_timings = startup_scan.result()
        timings.update(av_timings)
        result["exe_demo_parallel"] = True
    release = None
    if verify_publisher and looks_like_pe and size >= CLAMAV_EXTENDED_MIN_BYTES and signature is None:
        if progress:
            progress("Đang đối chiếu nguồn bộ cài Windows lớn…")
        release = lookup_winget_release(digest)
        if release["status"] == "matched":
            result.update(winget=release, authenticode=verify_authenticode(sample))
    extended_scan = verified_release(result)
    antivirus_started = early_apk is not None or early_ghidra is not None
    if progress and not antivirus_started:
        if extended_scan:
            progress(f"ClamAV đang quét kỹ bộ cài đã xác minh. Bước quét có tối đa {CLAMAV_EXTENDED_SCAN_SECONDS // 60} phút…")
        else:
            progress("ClamAV đang quét virus. Lần đầu có thể mất thêm thời gian để tải dữ liệu nhận diện…")
    if not antivirus_started:
        antivirus, av_timings = scan_with_clamav(
            sample, digest, extended=extended_scan, detect_pua=looks_like_pe and size <= MAX_PE_ANALYSIS_BYTES,
        )
        timings.update(av_timings)
    av_status = antivirus["status"]
    engine_detail = antivirus_detail(antivirus)
    if progress:
        progress(engine_detail)
    av_flagged = av_status in {"test", "detected"}
    pe_state = "unsupported"
    if looks_like_pe and av_flagged:
        pe_state = "skipped"
    elif looks_like_pe:
        pe_state = "failure"
        try:
            pe = inspect_file(sample)
            if "error" not in pe:
                result.update(pe)
                pe_state = "completed"
        except subprocess.TimeoutExpired:
            pe_state = "timeout"
        except (OSError, subprocess.SubprocessError, ValueError):
            logger.warning("Additional PE inspection failed")
        if pe_state != "completed" and size > MAX_PE_ANALYSIS_BYTES:
            try:
                header = inspect_file(sample, headers_only=True)
                if "error" not in header:
                    result.update(header)
                    pe_state = "headers"
            except (OSError, subprocess.SubprocessError, ValueError):
                logger.warning("Fallback PE header inspection failed")
    if early_apk is not None and not av_flagged:
        result.update(early_apk)
    else:
        zip_candidates = collect_content_evidence(
            sample, result, db_path, timings, progress, looks_like_pe=looks_like_pe, av_flagged=av_flagged,
        )
    if early_apk is not None:
        result["apk_startup_parallel"] = True
    if not looks_like_pe and not result.get("zip_profile") and not av_flagged:
        source_started = monotonic()
        if pdf := read_pdf(sample, size, progress):
            result.update(type="Tài liệu PDF", pdf=pdf)
            timings["pdf"] = round(monotonic() - source_started, 2)
        else:
            read_script_source(sample, size, filename, result, progress)
            if result.get("python"):
                timings["python"] = round(monotonic() - source_started, 2)

    if verify_publisher and result["bits"] and "authenticode" not in result:
        if progress:
            progress("Đang kiểm tra chữ ký số và đối chiếu SHA-256 với manifest WinGet…")
        result["authenticode"] = verify_authenticode(sample)
        result["winget"] = release or lookup_winget_release(digest)
    if digest == DEMO_SHA256 and av_status != "detected":
        if progress:
            progress("Đang chạy mẫu lành trong bộ giả lập x64…")
        result["sandbox"] = run_sandbox_demo(sample)
    elif digest == WINDOWS_DEMO_SHA256 and av_status != "detected":
        result["sandbox"] = load_windows_demo_report(digest)
    ghidra = ghidra_notice = None
    ghidra_state = None
    if result["bits"]:
        if early_ghidra and early_ghidra[0] is not None:
            ghidra, ghidra_notice = early_ghidra
        else:
            if progress:
                progress("Đang đọc thêm cấu trúc chương trình Windows…")
            started_ghidra = monotonic()
            ghidra, ghidra_notice = read_ghidra(sample)
            timings["ghidra"] = round(timings.get("ghidra", 0) + monotonic() - started_ghidra, 2)
        ghidra_state = "completed" if ghidra else "failure"
        if ghidra and ("focused_functions" in ghidra or ghidra.get("analysis_timed_out")):
            ghidra_state = "partial"
        elif ghidra_notice == GHIDRA_TIMEOUT_NOTICE:
            ghidra_state = "timeout"
        elif ghidra_notice == GHIDRA_IMAGE_NOTICE:
            ghidra_state = "limited"
    elif zip_candidates:
        if progress:
            progress("Ghidra đang đọc các tệp Windows bên trong ZIP…")
        started_ghidra = monotonic()
        result["zip_ghidra"], ghidra_notice = analyze_zip_executables(zip_candidates, result["zip_members"])
        timings["ghidra"] = round(monotonic() - started_ghidra, 2)
    matched = signature or zip_known_signature(result) or installer_signature_match(result)
    status = av_status if av_flagged else "match" if matched else "no_match"
    result.update(status=status, signature=signature, ghidra=ghidra, ghidra_notice=ghidra_notice, antivirus=antivirus)
    result.update(pe_state=pe_state, ghidra_state=ghidra_state, lookup_failed=bool(lookup_notice))
    result["ghidra_indicators"] = ghidra_indicators(ghidra)
    result["warning_reasons"] = warning_reasons(result)
    result["evidence"] = observations(result, ghidra, signature)
    if android_run := load_android_run(digest):
        result["android_run"] = android_run
        result["evidence"].append({
            "id": "ANDROID_RUN", "label": ANDROID_RUN_LABEL,
            "detail": f"Lúc mở app: {android_run['startup']} Lúc bấm INJECTOR: {android_run['injector']} {android_run['implementation']}",
        })
    if lookup_notice:
        result["evidence"][0]["detail"] = lookup_notice
    result["evidence"].insert(0, {"id": "AV", "label": "Kết quả từ bộ quét virus", "detail": engine_detail})
    result["evidence"].extend(
        {"id": row["id"], "label": row["source"], "detail": row["detail"]}
        for row in provenance_rows(result)
        if row["status"] in {"verified", "suspicious"}
    )
    # Static review is independent of the optional sandbox, even during a job.
    if progress:
        progress("AI đang xem bằng chứng để đưa ra nhận định…")
    report_started = monotonic()
    draft_options = {"apk_draft": apk_draft} if apk_draft else {}
    result["report"], result["report_notice"] = generate_report(result, api_key, ollama_url, **draft_options)
    timings["llm"] = round(timings.get("llm", 0) + monotonic() - report_started, 2)
    # Only the outer, verified PE of a direct upload is eligible. Never send
    # bundled demos, a known detection, a trusted release or an archive member.
    if (result["bits"] and filename.lower().endswith(".exe") and verify_publisher
            and status == "no_match" and not lookup_notice and not result.get("sandbox")
            and digest not in {DEMO_SHA256, WINDOWS_DEMO_SHA256, EXE_REVIEW_DEMO_SHA256}
            and not verified_release(result)):
        if cape_config is None:
            result["cape"] = {"status": "skipped", "detail": "Chỉ quét tĩnh. Web chưa kết nối máy ảo CAPE."}
        else:
            if progress:
                progress("Đang kiểm tra máy ảo Windows có sẵn sàng không…")
            probe_started = monotonic()
            result["cape"] = submit_exe(cape_config, sample)
            timings["cape"] = round(monotonic() - probe_started, 2)
    timings["total"] = round(monotonic() - started, 2)
    result["timing_seconds"] = timings
    return result
