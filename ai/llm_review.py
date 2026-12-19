from dataclasses import dataclass, field
import json
import re

from scanners.android.apk_scan import APK_SOURCE
from core.behaviors import API_BEHAVIORS, FORGE_SOURCE, PLAIN_INDICATORS, YARA_SOURCE, installer_signature_match, zip_known_signature
from plugins.cape_sandbox import CAPE_LIMIT
from scanners.documents.pdf_scan import PDF_SCOPE, PDF_SOURCE
from scanners.documents.python_scan import PYTHON_SOURCE
from scanners.windows.release_provenance import occt_purpose, verified_release
from core.scan_outcomes import LIMITED_CHECKS, coverage_notes, script_review_limit, verified_apk_store, zip_apk_row, zip_ghidra_incomplete
from database.signatures import MALWARE_FAMILIES, TROJAN_DEMO_LABEL, ZIP_BOMB_TYPE


VERDICT_LABELS = {
    "no_signs": "Chưa thấy dấu hiệu mã độc",
    "suspicious": "Có dấu hiệu đáng ngờ",
    "malware_likely": "Có căn cứ cho thấy tệp có thể chứa mã độc",
    "known_zip_bomb": "Khớp mẫu ZIP bomb đã biết",
    "inconclusive": "Chưa đủ dữ liệu để nhận định",
    "test_sample": "Mẫu kiểm thử lành",
}
MALWARE_TYPE_LABELS = {
    "unknown": "Chưa xác định",
    "virus": "Virus lây nhiễm tệp",
    "ransomware": "Mã độc tống tiền (Ransomware)",
    "infostealer": "Mã độc đánh cắp thông tin (Infostealer)",
    "rat": "Mã độc điều khiển từ xa (RAT)",
    "trojan": "Mã độc ngụy trang (Trojan)",
    "worm": "Sâu máy tính (Worm)",
    "backdoor": "Mã độc mở cửa hậu (Backdoor)",
    "spyware": "Phần mềm gián điệp (Spyware)",
    "keylogger": "Phần mềm ghi phím (Keylogger)",
    "adware": "Phần mềm quảng cáo (Adware)",
    "rootkit": "Mã độc che giấu hoạt động (Rootkit)",
    "botnet": "Mã độc đưa thiết bị vào mạng botnet",
    "zipbomb": "Tệp nén gây quá tải khi giải nén (ZIP bomb)",
}
APK_RESET_FACT = (
    "Mã DEX nối lệnh xóa dữ liệu ứng dụng với sự kiện bấm nút. "
    "Hộp thoại báo trước việc xóa dữ liệu, phù hợp với chức năng đặt lại ứng dụng."
)


def clamav_category(status, signature):
    # ClamAV names use platform.category.name, with a separate PUA namespace.
    parts = signature.casefold().split(".")
    if status == "pua":
        return "adware" if parts[0] == "pua" and "adware" in parts[1:3] else None
    if status != "detected" or len(parts) < 3 or parts[0] in {"pua", "heuristics"}:
        return None
    category = "botnet" if parts[1] == "ircbot" else parts[1]
    return category if category in MALWARE_TYPE_LABELS and category != "unknown" else None


def signature_categories(signature):
    if signature.get("simulated"):
        return ()
    family = MALWARE_FAMILIES.get(signature.get("family"))
    primary = signature.get("type") or ""
    categories = (primary, *(family.related_categories if family else ()))
    return tuple(
        key for category in categories
        if (key := category.casefold()) in MALWARE_TYPE_LABELS and key != "unknown"
    )


@dataclass(frozen=True)
class ReviewContext:
    facts: dict[str, str]
    capabilities: dict[str, str]
    verdicts: list[str]
    finding_sources: set[str]
    type_sources: dict[str, str]
    limit: str
    trojan_demo: bool
    verified_origin: bool
    scan_timed_out: bool
    coverage: tuple[str, ...]
    apk_release_summary: str = ""
    encrypted_content: bool = False
    installer_contexts: dict[str, str] = field(default_factory=dict)

    @property
    def type_field(self):
        return "simulated_type" if self.trojan_demo else "malware_type"

    @property
    def catalog_types(self):
        if self.trojan_demo or self.known_zip_bomb:
            return ()
        return tuple(
            category for category, source in self.type_sources.items()
            if source in {"SHA", "ZIP_SHA", "INSTALLER_SHA"} and source in self.finding_sources and source in self.facts
        )

    @property
    def secondary_sources(self):
        return ["GHIDRA"] if "GHIDRA" in self.facts else ["none"]

    @property
    def known_zip_bomb(self):
        return self.verdicts == ["known_zip_bomb"]

    @property
    def confirmed_release(self):
        return self.finding_sources == {"WINGET"}

    @property
    def windows_demo_live(self):
        return self.verdicts == ["test_sample"] and self.facts.keys() == {"SANDBOX"}

    @property
    def explains_local_scan(self):
        return "test_sample" not in self.verdicts and not self.known_zip_bomb

    @property
    def fixed_limit(self):
        return (
            self.trojan_demo or self.known_zip_bomb or self.confirmed_release or self.scan_timed_out or self.encrypted_content
            or "ANDROID" in self.facts
            or "ANDROID_RUN" in self.facts
            or "PYTHON" in self.facts or "SCRIPT" in self.facts or "INSTALLER" in self.facts
            or "SANDBOX" in self.finding_sources or "CAPE" in self.facts
            or (self.verdicts == ["suspicious"] and self.finding_sources == {"AV"})
        )


def is_trojan_demo(result):
    signature = result.get("signature")
    return bool(
        signature and signature["simulated"] and signature.get("label") == TROJAN_DEMO_LABEL
        and signature["type"] == "Trojan" and result.get("antivirus", {}).get("status") == "clear"
        and not result.get("indicators")
    )


def evidence_context(result):
    antivirus = result["antivirus"]
    apk = result.get("apk") or {}
    python = result.get("python") or {}
    android_run = result.get("android_run") or {}
    av_status = antivirus["status"]
    scan_timed_out = antivirus.get("reason") == "timeout"
    encrypted_content = "encrypted" in (antivirus.get("reason"), antivirus.get("coverage_reason"))
    signature = result["signature"]
    inner_signature = zip_known_signature(result)
    installer_match = installer_signature_match(result)
    installer = result.get("installer") or {}
    facts = {item["id"]: item["detail"] for item in result["evidence"] if item["id"] not in {"VT", "SANDBOX"}}
    pdf = result.get("pdf") or {}
    if apk.get("reset_from_button") and "ANDROID" in facts:
        facts["ANDROID"] = APK_RESET_FACT
    if purpose := occt_purpose(result):
        capabilities = {"OCCT_PURPOSE": purpose}
    else:
        capabilities = {code: f"Tệp có thể {API_BEHAVIORS[code]}." for code in facts if code in API_BEHAVIORS}
        if android_capability := apk.get("capability"):
            capabilities["ANDROID_CODE"] = android_capability
        if python_capability := python.get("capability"):
            capabilities["PYTHON_CODE"] = python_capability
    coverage = coverage_notes(result) if "pe_state" in result else []
    sandbox = result.get("sandbox") or {}
    cape = result.get("cape") or {}
    if cape.get("status") not in {"completed", "suspicious"}:
        facts.pop("CAPE", None)
    demo_kind = sandbox.get("kind")
    sandbox_demo = demo_kind in {"demo", "windows_vm_demo"} and sandbox.get("status") == "completed"
    if sandbox_demo:
        facts["SANDBOX"] = sandbox["detail"] + " Dữ liệu hành vi chỉ phản ánh các lần chạy đã được quan sát."
    flags = {item["id"]: item["label"] for item in result["evidence"] if item["id"].startswith("FLAG")}
    installer_contexts = {
        item["id"]: item["installer_context"] for item in result["evidence"] if item.get("installer_context")
    }
    apk_release_summary = ""
    for code, source in flags.items():
        detail = PLAIN_INDICATORS.get(facts[code], facts[code])
        if source in {YARA_SOURCE, FORGE_SOURCE}:
            if installer_context := installer_contexts.get(code):
                detail += " " + installer_context
            facts[code] = detail if source == FORGE_SOURCE else f"Quy tắc YARA khớp dấu hiệu sau. {detail}"
            continue
        if source in {APK_SOURCE, PYTHON_SOURCE}:
            continue
        intro = "Ghidra qua MCP cho thấy" if source == "Ghidra qua MCP" else "Khi đọc cấu trúc tệp, web thấy"
        facts[code] = f"{intro} {detail[0].lower()}{detail[1:]}"
    if av_status in {"detected", "pua"} and antivirus["signature"] and antivirus["signature"] not in facts["AV"]:
        facts["AV"] += f" Tên nhận diện ClamAV là {antivirus['signature']}."
    trojan_demo = is_trojan_demo(result)
    if trojan_demo:
        facts["SHA"] = (
            f"Dấu vân tay SHA-256 khớp {TROJAN_DEMO_LABEL}, một mẫu lành trong kho mô phỏng của web. "
            "Kho thử gắn nhãn Trojan cho mẫu này để minh họa cách AI đọc căn cứ phân loại."
        )
    elif signature and signature["simulated"]:
        facts["SHA"] = "Khớp dấu vân tay của một tệp lành dùng để minh họa."
    elif signature is None:
        # An unmatched hash describes the scope of the lookup and adds no evidence about harm.
        facts.pop("SHA", None)

    verified_origin = verified_release(result)
    if verified_origin:
        publisher = result["authenticode"]["publisher"]
        release = result["winget"]
        facts["CERT"] = f"Chữ ký số hợp lệ xác nhận {publisher} là bên ký bộ cài và phần dữ liệu đã ký còn nguyên vẹn."
        facts["WINGET"] = (
            f"Mã SHA-256 trùng với gói {release['package']} phiên bản {release['version']} trên WinGet. "
            "Tệp tải lên có cùng nội dung với bộ cài được WinGet ghi nhận."
        )

    # An explicit class label can support a type. Generic alerts and individual API calls cannot.
    type_sources = {}
    if trojan_demo:
        type_sources["trojan"] = "SHA"
    elif signature and not signature["simulated"]:
        type_sources = dict.fromkeys(signature_categories(signature), "SHA")
    elif category := clamav_category(av_status, antivirus.get("signature") or ""):
        type_sources[category] = "AV"
    elif inner_signature or installer_match:
        matched = inner_signature or installer_match[1]
        type_sources = dict.fromkeys(signature_categories(matched), "ZIP_SHA" if inner_signature else "INSTALLER_SHA")

    if signature and not signature["simulated"] and signature["type"] == ZIP_BOMB_TYPE and av_status == "skipped":
        verdicts = ["known_zip_bomb"]
        finding_sources = {"SHA"}
        limit = "Web dừng sau khi đối chiếu SHA-256. ClamAV chưa chạy và nội dung nén được giữ nguyên."
    elif av_status == "test" or (signature and signature["simulated"] and av_status == "clear" and not flags):
        verdicts = ["test_sample"]
        finding_sources = {"AV"} if av_status == "test" else {"SHA"}
        limit = "Ca này chỉ thử mẫu lành chuẩn bị sẵn. Chưa đo khả năng phát hiện mã độc thật."
        if trojan_demo:
            limit = "Ca này chỉ minh họa AI đọc nhãn Trojan từ kho mô phỏng. Chưa đo khả năng phát hiện Trojan thật."
    elif signature and not signature["simulated"]:
        verdicts = ["malware_likely", "suspicious"]
        finding_sources = {"SHA"}
        if signature["type"] == ZIP_BOMB_TYPE:
            limit = "Dấu vân tay khớp tệp ZIP bomb đã biết. Nội dung bên trong vẫn được giữ nguyên và chưa được giải nén để kiểm tra."
        else:
            limit = "Chưa quan sát chương trình thực sự làm gì khi chạy."
    elif av_status == "detected":
        verdicts = ["malware_likely", "suspicious"]
        finding_sources = {"AV"}
        limit = "Chưa quan sát chương trình thực sự làm gì khi chạy."
    elif inner_signature or installer_match:
        verdicts = ["malware_likely", "suspicious"]
        finding_sources = {"ZIP_SHA" if inner_signature else "INSTALLER_SHA"}
        limit = "Dấu vân tay xác định đúng một tệp bên trong gói. Chưa quan sát hành vi khi mở tệp."
    elif av_status == "pua":
        verdicts = ["suspicious"]
        finding_sources = {"AV"}
        limit = "Cần kiểm tra nguồn tải và mục đích ứng dụng. Dữ liệu hiện có chỉ hỗ trợ cảnh báo ứng dụng có thể không mong muốn."
        if antivirus.get("coverage_reason"):
            limit += " ClamAV chưa đọc được toàn bộ nội dung."
    elif sandbox_demo:
        verdicts = ["test_sample"]
        finding_sources = {"SANDBOX"}
        limit = "Kết quả minh họa hành vi của đúng mẫu lành trong bộ giả lập x64, với quyền truy cập giới hạn ở bộ nhớ ảo."
        if demo_kind == "windows_vm_demo":
            limit = "Nhận định chỉ dựa trên hành vi ghi được trong lần chạy mẫu lành này trên máy ảo Windows."
    elif (result.get("authenticode") or {}).get("status") == "bad_digest":
        verdicts = ["suspicious", "inconclusive"]
        finding_sources = {"CERT"}
        limit = "Cần đối chiếu với tệp tải trực tiếp từ nhà phát hành để xác minh vì sao chữ ký không khớp."
    elif flags:
        verdicts = ["suspicious", "inconclusive"]
        finding_sources = set(flags)
        if (result.get("zip_profile") or {}).get("status") == "suspicious":
            limit = "Chưa xác minh nội dung và tổng dung lượng sau khi giải nén các lớp ZIP."
        elif APK_SOURCE in flags.values():
            limit = "Bằng chứng hiện có đến từ việc đọc quyền, mã hoặc cấu trúc tệp. Chưa quan sát thao tác khi ứng dụng chạy trên Android."
        elif PDF_SOURCE in flags.values():
            limit = PDF_SCOPE
        elif result.get("source_language"):
            limit = script_review_limit(result)
        elif installer.get("findings"):
            limit = "Quy tắc ghi nhận dấu hiệu trong tệp con. Chưa quan sát thư viện hoặc chương trình đó khi chạy."
        else:
            limit = "Chưa biết tệp có thực sự dùng dấu hiệu này khi chạy, nên chưa đủ căn cứ để xác định loại mã độc."
    elif installer:
        verdicts = ["inconclusive"] if installer["incomplete"] or av_status != "clear" else ["no_signs", "inconclusive"]
        finding_sources = {"INSTALLER"}
        limit = "Kết quả áp dụng cho các tệp con đã đưa qua bộ quy tắc. Chưa quan sát hành vi khi chạy."
    elif verified_apk_store(result):
        verdicts = ["no_signs"]
        finding_sources = {"ANDROID"}
        apk_release_summary = apk["installation"]["detail"]
        limit = "Chưa quan sát ứng dụng khi chạy trên Android."
        if (result.get("yara") or {}).get("archive_incomplete"):
            limit += " YARA chưa kiểm tra hết nội dung gói APK."
    elif (result.get("yara") or {}).get("archive_incomplete"):
        verdicts = ["inconclusive"]
        finding_sources = {"AV"}
        limit = "YARA chưa đọc hết nội dung ZIP."
    elif zip_ghidra_incomplete(result) or result.get("zip_hash_failed") or (result.get("ghidra_member") and not result.get("ghidra")):
        verdicts = ["inconclusive"]
        finding_sources = {"AV"}
        limit = "Chưa có đủ kết quả đối chiếu hoặc đọc mã của tệp bên trong ZIP."
    elif (nested := zip_apk_row(result)) and nested["incomplete"]:
        verdicts = ["inconclusive"]
        finding_sources = {"AV"}
        limit = "Chưa đọc hết quyền và mã của các APK tìm thấy trong ZIP."
    elif apk.get("incomplete"):
        verdicts = ["inconclusive"]
        finding_sources = {"ANDROID"}
        limit = f"{apk['detail']} Chưa quan sát ứng dụng khi chạy trên Android."
    elif python.get("status") in LIMITED_CHECKS:
        verdicts = ["inconclusive"]
        finding_sources = {"PYTHON"}
        limit = python["detail"]
    elif pdf.get("status") in LIMITED_CHECKS:
        verdicts = ["inconclusive"]
        finding_sources = {"PDF"}
        limit = pdf["detail"]
    elif av_status == "clear" and not result.get("lookup_failed") and (result.get("zip_profile") or {}).get("status") not in {"partial", "failure"}:
        if android_run and "ANDROID_RUN" in facts:
            verdicts = {"confirmed_reset": ["no_signs"], "inconclusive": ["inconclusive"], "unexpected": ["suspicious", "inconclusive"]}[android_run["outcome"]]
            finding_sources = {"ANDROID_RUN"}
            limit = android_run["limit"]
        elif verified_origin:
            verdicts = ["no_signs"]
            finding_sources = {"WINGET"}
            limit = "Kết quả áp dụng cho các bước đã hoàn tất trong lần quét này. Hành vi của tệp khi chạy chưa được quan sát."
        elif apk.get("status") == "completed":
            verdicts = ["no_signs"] if apk.get("reset_from_button") else ["no_signs", "inconclusive"]
            finding_sources = {"ANDROID"}
            if apk.get("reset_from_button"):
                limit = "Đã đọc đường gọi từ nút được bấm. Chưa quan sát ứng dụng khi chạy, nên chưa biết lệnh có thực thi thành công."
            elif apk.get("resource_overlay"):
                limit = "Chưa xác minh nguồn phát hành hoặc quan sát tác động khi Android áp dụng tài nguyên."
            else:
                limit = "Chưa quan sát ứng dụng khi chạy trên Android. Quyền và tham chiếu chỉ cho biết chức năng có thể có."
        elif result.get("source_language"):
            verdicts = ["no_signs"] if not coverage else ["inconclusive"]
            finding_sources = {"PYTHON"} if python else {"AV"}
            limit = script_review_limit(result)
        elif pdf.get("status") == "completed":
            verdicts = ["no_signs"] if not coverage else ["inconclusive"]
            finding_sources = {"PDF"}
            limit = PDF_SCOPE
        else:
            verdicts = ["no_signs", "inconclusive"]
            finding_sources = {"AV"}
            limit = "Chưa biết nguồn tệp hoặc hành vi thực tế khi chạy. Kết quả chỉ áp dụng cho lượt quét này."
    else:
        verdicts = ["inconclusive"]
        finding_sources = {"AV"}
        limit = "Cần có kết quả quét đầy đủ để đánh giá thêm."

    if "CAPE" in facts:
        limit = CAPE_LIMIT
        if cape["status"] == "suspicious":
            verdicts = ["suspicious", "inconclusive"]
            finding_sources = {"CAPE"}
        elif finding_sources in ({"AV"}, {"INSTALLER"}) and av_status != "pua":
            finding_sources = {"CAPE"}
            verdicts = ["inconclusive"] if coverage else ["no_signs", "inconclusive"]
    if scan_timed_out:
        limit += " ClamAV hết thời gian nên tệp chưa được quét đầy đủ."
    if encrypted_content:
        limit = "Một phần nội dung bị khóa bằng mật khẩu nên chưa đọc được. " + limit

    # Keep the context compact and describe what Ghidra observed without arbitrary strings from the file.
    for item in result["evidence"]:
        if item["id"] in facts.keys() - {"AV", "GHIDRA", "PE", "SHA", "ZIP_SHA", "INSTALLER", "INSTALLER_SHA", "CERT", "WINGET", "SANDBOX", "CAPE", "ANDROID", "ANDROID_RUN", "PYTHON", "SCRIPT", "PDF"} - flags.keys():
            facts[item["id"]] += " Nguồn quan sát — " + item["label"].split(" · ", 1)[-1] + "."
    return ReviewContext(
        facts, capabilities, verdicts, finding_sources, type_sources, limit, trojan_demo, verified_origin,
        scan_timed_out, tuple(coverage), apk_release_summary, encrypted_content=encrypted_content,
        installer_contexts=installer_contexts,
    )


def make_apk_release_request(summary):
    return [
        {"role": "system", "content": (
            "Trả JSON với duy nhất trường explanation. Viết một câu tiếng Việt ngắn, kết thúc bằng dấu chấm. "
            "Dựa vào vai trò của kho ứng dụng, giải thích vì sao tệp có chức năng cài app. "
            "Không đưa ra bảo đảm an toàn hoặc suy đoán hành vi."
        )},
        {"role": "user", "content": summary + " Kho ứng dụng giúp người dùng tìm, tải và cài ứng dụng Android."},
    ], {
        "type": "object",
        "properties": {"explanation": {"type": "string", "minLength": 25, "maxLength": 160}},
        "required": ["explanation"],
        "additionalProperties": False,
    }


def make_compact_review_request(context):
    sources = sorted(context.finding_sources)
    with_ghidra = "GHIDRA" in context.facts
    expected_facts = {"AV", "GHIDRA", *context.capabilities} if with_ghidra else {"AV"}
    if (
        context.verdicts != ["suspicious", "inconclusive"] or context.type_sources
        or not 1 <= len(sources) <= 3 or not all(code.startswith("FLAG") for code in sources)
        or (context.capabilities and not with_ghidra)
        or context.facts.keys() - context.finding_sources != expected_facts
    ):
        return None
    instructions = (
        "Chọn mức cảnh báo từ dữ liệu tĩnh. Nếu FLAG ghi nhận một dấu hiệu hoặc một quy tắc đã khớp, "
        "chọn suspicious kể cả khi ClamAV mới quét một phần. Chỉ chọn inconclusive nếu FLAG không đủ rõ. "
        "Chọn mã FLAG làm căn cứ chính. Trả JSON."
    )
    properties = {
        "verdict": {"type": "string", "enum": context.verdicts},
        "supporting_evidence": {"type": "string", "enum": sources},
    }
    if with_ghidra:
        instructions += " Dẫn GHIDRA làm căn cứ phụ. Các hàm đã đọc chỉ cho biết khả năng của tệp."
        properties["secondary_evidence"] = {"type": "string", "enum": context.secondary_sources}
        if len(context.capabilities) > 1:
            instructions += " Chọn một mã hàm đã quan sát để giải thích tệp có thể làm gì."
            properties["capability_evidence"] = {"type": "string", "enum": list(context.capabilities)}
    messages = [
        {"role": "system", "content": instructions},
        {"role": "user", "content": json.dumps(context.facts, ensure_ascii=False, separators=(",", ":"))},
    ]
    return messages, {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def make_review_request(context):
    if context.apk_release_summary:
        return make_apk_release_request(context.apk_release_summary)
    if context.windows_demo_live:
        return [
            {"role": "system", "content": (
                "Giải thích hành vi vừa ghi nhận của một mẫu lành trong hai câu tiếng Việt dễ hiểu. "
                "Nêu dòng chữ mẫu đã in, tên tệp mẫu đã tạo và giải thích mã thoát 0 là kết thúc bình thường. "
                "Giữ nguyên dòng chữ và tên tệp từ dữ liệu. Chỉ nói về hành vi đã quan sát. "
                "Trả JSON với duy nhất trường behavior_explanation chứa lời giải thích."
            )},
            {"role": "user", "content": context.facts["SANDBOX"]},
        ], {
            "type": "object",
            "properties": {"behavior_explanation": {"type": "string", "minLength": 30, "maxLength": 420}},
            "required": ["behavior_explanation"],
            "additionalProperties": False,
        }
    catalog_types = context.catalog_types
    types = [catalog_types[0]] if catalog_types else sorted(context.type_sources)
    if not catalog_types and not context.known_zip_bomb:
        types.append("unknown")
    properties = {
        "verdict": {"type": "string", "enum": context.verdicts},
        context.type_field: {"type": "string", "enum": types},
        "supporting_evidence": {"type": "string", "enum": sorted(context.finding_sources)},
        "secondary_evidence": {"type": "string", "enum": context.secondary_sources},
    }
    if not context.fixed_limit:
        properties["missing_information"] = {"type": "string"}
    if context.explains_local_scan:
        properties["explanation"] = {"type": "string", "minLength": 25, "maxLength": 300}
    if context.capabilities:
        properties["capability_evidence"] = {"type": "string", "enum": list(context.capabilities)}
    schema = {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}
    data = {
        "verdict_options": {verdict: VERDICT_LABELS[verdict] for verdict in context.verdicts},
        "type_evidence": {
            category: {"label": MALWARE_TYPE_LABELS[category], "id": code}
            for category, code in context.type_sources.items()
        },
        "facts": context.facts,
        "review_limit": context.limit,
        "unavailable_checks": context.coverage,
    }
    if context.capabilities:
        data["possible_capabilities"] = context.capabilities
    type_instruction = "Chọn malware_type theo type_evidence nếu có căn cứ, nếu thiếu chọn unknown. "
    if catalog_types:
        type_instruction = "SHA-256 đã xác định loại của đúng mẫu. Giữ giá trị malware_type cố định trong schema và giải thích căn cứ chính. "
    limit_instruction = "" if context.fixed_limit else "missing_information viết lại review_limit bằng một câu. "
    capability_instruction = (
        "capability_evidence chọn một mục trong possible_capabilities. Đó là khả năng của tệp, "
        "chỉ CAPE hoặc SANDBOX cung cấp hành vi đã quan sát trong máy ảo Windows. "
        if context.capabilities else ""
    )
    explanation_instruction = (
        "explanation là một câu tiếng Việt ngắn, kết thúc bằng dấu chấm. "
        "Chỉ diễn giải căn cứ chính đã chọn trong facts bằng lời dễ hiểu. "
        "Không ghi mã như FLAG1 hay GHIDRA, không kể dữ liệu phụ và không suy đoán tệp đã làm gì khi chạy. "
        if context.explains_local_scan else ""
    )
    if context.installer_contexts:
        explanation_instruction += (
            "Khi căn cứ chính là cảnh báo trong bộ cài, giải thích vì sao các quy tắc cho kết quả khác nhau. "
            "Dùng chức năng thư viện và phạm vi chữ ký đã xác minh trong căn cứ. "
            "Chỉ nêu khả năng báo nhầm nếu căn cứ có nêu, và giữ mức cảnh báo khi hành vi chưa được quan sát. "
        )
    if context.trojan_demo:
        type_instruction = (
            "Đây là bài thử phân loại nhãn mô phỏng. simulated_type ghi loại được gắn trong type_evidence, "
            "chọn unknown chỉ khi danh sách type_evidence trống. verdict vẫn là test_sample cho tệp lành. "
        )
    decision_instruction = "Chọn verdict phù hợp nhất. Khi có FLAG là dấu hiệu bất thường nhưng chưa xác nhận mã độc, ưu tiên suspicious. "
    if "CAPE" in context.facts:
        decision_instruction += (
            "CAPE mô tả một lần chạy Windows cách ly. Phân biệt thao tác đã ghi nhận với khả năng trong mã. "
            "Việc ghi tệp thông thường chưa chứng minh mã độc. Chỉ giải thích cảnh báo có trong dữ liệu. "
        )
        if context.finding_sources == {"CAPE"} and "suspicious" in context.verdicts:
            decision_instruction += (
                "Khi CAPE ghi nhận cảnh báo mức 3 trở lên, ưu tiên suspicious và dẫn cảnh báo trong explanation. "
                "Mức này chỉ có nghĩa cần kiểm tra thêm, chưa xác nhận mã độc. "
            )
    if context.confirmed_release:
        decision_instruction = (
            "Chọn no_signs và WINGET. Chữ ký số xác minh bên ký, SHA-256 xác minh tệp trùng bản bộ cài trên WinGet, "
            "và ClamAV đã quét mà chưa phát hiện mã độc. Hành vi khi chạy vẫn chưa được quan sát. "
        )
    elif "SANDBOX" in context.finding_sources:
        if "test_sample" in context.verdicts:
            decision_instruction = "Dẫn SANDBOX. Chọn test_sample cho mẫu lành và diễn giải hành vi đã quan sát trong môi trường cách ly. "
        else:
            decision_instruction = "Dẫn SANDBOX. Cảnh báo từ lần chạy sandbox là căn cứ để chọn suspicious và cần xác minh thêm. "
    if context.known_zip_bomb:
        decision_instruction = "SHA-256 khớp chính xác một mẫu ZIP bomb đã biết. Chọn known_zip_bomb và dẫn bằng chứng SHA. "
        type_instruction = "Chọn zipbomb theo bằng chứng SHA. "
    android_instruction = ""
    if "ANDROID" in context.facts:
        android_instruction = (
            "Với APK, quyền khai báo, mã DEX và bảng hàm hoặc vùng ELF chỉ là căn cứ tĩnh. "
            "Phân biệt tham chiếu hàm với vị trí có lệnh gọi. Nếu mã có lệnh xóa dữ liệu, nêu khả năng đặt lại ứng dụng và "
            "việc chưa quan sát lệnh chạy. Nếu dẫn ANDROID, giải thích một căn cứ cụ thể thay vì chỉ nêu số lượng tệp đã đọc. "
            "Quyền cài và lời gọi xác nhận phiên cài cho biết một chức năng của ứng dụng. "
            "Khi ANDROID nêu SHA-256 khớp kho ứng dụng chính thức, giải thích vì sao chức năng cài phù hợp với vai trò của kho. "
            "Khi có FLAG độc lập, đánh giá FLAG theo bằng chứng của nó. "
        )
        if context.facts["ANDROID"] == APK_RESET_FACT and context.finding_sources == {"ANDROID"}:
            android_instruction += "Trong explanation, nói vì sao đây là chức năng đặt lại, nêu cả nút bấm và thông báo xóa dữ liệu. "
    if "ANDROID_RUN" in context.facts:
        android_instruction = (
            "ANDROID_RUN ghi lại lượt chạy trong máy ảo ngắt mạng. Phân biệt những gì đã thấy lúc mở app và sau khi bấm INJECTOR. "
            "Chỉ nói xóa dữ liệu thành công nếu kết quả xác nhận. Chưa thử được một bước thì ghi rõ phần chưa quan sát. "
            "Khi đã quan sát đặt lại dữ liệu, explanation nói rõ kết quả xảy ra sau khi bấm INJECTOR. "
        )
    messages = [
        {"role": "system", "content": (
            "Bạn nhận định tệp dựa trên bằng chứng bên dưới. Viết tiếng Việt đơn giản và trả JSON. "
            f"{decision_instruction}"
            f"{type_instruction}"
            "supporting_evidence chọn mã chính giải thích quyết định. secondary_evidence xác nhận dữ liệu Ghidra nếu có. "
            "Một bước kiểm tra bị lỗi, quá thời gian hoặc không hỗ trợ là thiếu dữ liệu. "
            "Không đoán họ mã độc, cam đoan tệp an toàn hay xem lời gọi là hành vi đã xảy ra. "
            f"{explanation_instruction}"
            f"{capability_instruction}"
            f"{android_instruction}"
            f"{limit_instruction}Không yêu cầu chạy tệp."
        )},
        {"role": "user", "content": json.dumps(data, ensure_ascii=False, separators=(",", ":"))},
    ]
    return messages, schema


def read_model_text(report, field):
    value = report[field]
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = " ".join(value.split())
    if not 15 <= len(value) <= 520:
        raise ValueError(f"{field} must contain a short explanation")
    return value


def validate_review(report, context):
    if context.windows_demo_live:
        return {
            "verdict": "test_sample",
            "malware_type": "unknown",
            "assessment": read_model_text(report, "behavior_explanation"),
            "missing_information": context.limit,
            "coverage": list(context.coverage),
            "evidence_ids": ["SANDBOX"],
            "supporting_evidence": "SANDBOX",
        }
    if context.apk_release_summary:
        report = {
            "explanation": read_model_text(report, "explanation"),
            "verdict": "no_signs", "malware_type": "unknown", "supporting_evidence": "ANDROID",
            "secondary_evidence": "none", "capability_evidence": "ANDROID_CODE",
        }
    verdict = report["verdict"]
    catalog_types = context.catalog_types
    category = report.get(context.type_field, "unknown") if catalog_types else report[context.type_field]
    if catalog_types and category == "unknown":
        category = catalog_types[0]
    supporting = report["supporting_evidence"]
    secondary = report["secondary_evidence"]
    if verdict not in context.verdicts:
        raise ValueError("Assessment is inconsistent with the available evidence")
    if supporting not in context.finding_sources or secondary not in context.secondary_sources:
        raise ValueError("Assessment cited evidence that was not collected")
    cited = [supporting] if context.known_zip_bomb or "AV" not in context.facts else ["AV", supporting]
    if context.confirmed_release:
        cited.insert(1, "CERT")
    elif context.verified_origin and not context.known_zip_bomb:
        cited.extend(("CERT", "WINGET"))
    if "SANDBOX" in context.facts and not context.known_zip_bomb:
        cited.append("SANDBOX")
    if "CAPE" in context.facts and "CAPE" not in cited:
        cited.append("CAPE")
    assessment_sources = ("CERT", "WINGET", "AV", *cited) if context.confirmed_release else tuple(cited)
    installer_context = context.installer_contexts.get(supporting)
    if installer_context and "CERT" in context.facts:
        cited.append("CERT")
    if secondary != "none":
        cited.append(secondary)
    if (category != "unknown" or context.known_zip_bomb) and context.type_sources.get(category) not in cited:
        raise ValueError("Malware category lacks a supporting signature")
    missing = context.limit
    if not context.fixed_limit:
        try:
            missing = read_model_text(report, "missing_information")
        except (KeyError, ValueError):
            pass
    review = {
        "verdict": verdict,
        "malware_type": "unknown" if context.trojan_demo else category,
        "assessment": " ".join(context.facts[code] for code in dict.fromkeys(assessment_sources)),
        "missing_information": missing,
        "coverage": list(context.coverage),
        "evidence_ids": list(dict.fromkeys(cited)),
        "supporting_evidence": supporting,
    }
    if catalog_types:
        review["malware_types"] = list(catalog_types)
    if installer_context:
        review["installer_context"] = installer_context
    capability = report.get("capability_evidence")
    if isinstance(capability, str) and capability in context.capabilities:
        review["capability_evidence"] = capability
        review["capability"] = context.capabilities[capability]
    if context.explains_local_scan and "explanation" in report:
        try:
            explanation = read_model_text(report, "explanation")
        except ValueError:
            pass
        else:
            explanation = re.split(r"(?<=[.!?])\s+", explanation, maxsplit=1)[0]
            required_reset_detail = context.facts.get("ANDROID") == APK_RESET_FACT and supporting == "ANDROID"
            explains_reset = "nút" in explanation.casefold() and ("đặt lại" in explanation.casefold() or "xóa dữ liệu" in explanation.casefold())
            runtime_reset = supporting == "ANDROID_RUN" and context.verdicts == ["no_signs"]
            describes_runtime = "injector" in explanation.casefold() and ("xóa" in explanation.casefold() or "đặt lại" in explanation.casefold())
            if (explanation.endswith(".") and len(explanation.split()) <= 35
                    and not re.search(r"\b(?:FLAG\d+|GHIDRA)\b", explanation)
                    and (not required_reset_detail or explains_reset) and (not runtime_reset or describes_runtime)):
                review["explanation"] = explanation
    if context.trojan_demo:
        review["simulated_type"] = category
    return review
