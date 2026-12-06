from dataclasses import dataclass
import json
import re

from behaviors import PLAIN_INDICATORS
from release_provenance import verified_release
from scan_outcomes import coverage_notes
from signatures import TROJAN_DEMO_LABEL, ZIP_BOMB_TYPE
from vendor_report import heuristic_only, vendor_findings


VERDICT_LABELS = {
    "no_signs": "Chưa thấy dấu hiệu mã độc",
    "suspicious": "Có dấu hiệu đáng ngờ",
    "malware_likely": "Có căn cứ cho thấy tệp có thể chứa mã độc",
    "possible_false_positive": "Có thể là báo nhầm",
    "known_zip_bomb": "Khớp mẫu ZIP bomb đã biết",
    "inconclusive": "Chưa đủ dữ liệu để nhận định",
    "test_sample": "Mẫu kiểm thử lành",
}
MALWARE_TYPE_LABELS = {
    "unknown": "Chưa xác định",
    "ransomware": "Mã độc tống tiền (Ransomware)",
    "infostealer": "Mã độc đánh cắp thông tin (Infostealer)",
    "rat": "Mã độc điều khiển từ xa (RAT)",
    "trojan": "Mã độc ngụy trang (Trojan)",
    "worm": "Sâu máy tính (Worm)",
    "backdoor": "Mã độc mở cửa hậu (Backdoor)",
    "spyware": "Phần mềm gián điệp (Spyware)",
    "zipbomb": "Tệp nén gây quá tải khi giải nén (ZIP bomb)",
}


@dataclass(frozen=True)
class ReviewContext:
    facts: dict[str, str]
    verdicts: list[str]
    finding_sources: set[str]
    type_sources: dict[str, str]
    limit: str
    trojan_demo: bool
    verified_origin: bool
    scan_timed_out: bool
    av_clear: bool
    vendor_examples: tuple[str, ...]
    coverage: tuple[str, ...]

    @property
    def type_field(self):
        return "simulated_type" if self.trojan_demo else "malware_type"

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
    def fixed_limit(self):
        return (
            self.trojan_demo or self.known_zip_bomb or self.confirmed_release or self.scan_timed_out
            or (self.verified_origin and "VT" in self.finding_sources) or "SANDBOX" in self.finding_sources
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
    av_status = antivirus["status"]
    scan_timed_out = antivirus.get("reason") == "timeout"
    signature = result["signature"]
    facts = {item["id"]: item["detail"] for item in result["evidence"]}
    coverage = coverage_notes(result) if "pe_state" in result else []
    local_checks_limited = bool(coverage)
    sandbox = result.get("sandbox") or {}
    demo_kind = sandbox.get("kind")
    sandbox_demo = demo_kind in {"demo", "windows_vm_demo"} and sandbox.get("status") == "completed"
    if sandbox_demo or sandbox.get("runs"):
        facts["SANDBOX"] = sandbox["detail"] + " Dữ liệu hành vi chỉ phản ánh các lần chạy đã được quan sát."
    vendor_report = result.get("vendor_report")
    flagged = []
    generic_flags = False
    vendor_examples = []
    if vendor_report:
        flagged, missing = vendor_findings(vendor_report)
        completed = len(vendor_report["engines"]) - missing
        heuristic_alerts, named_alerts = [], []
        for row in flagged:
            if heuristic_only((row,)):
                heuristic_alerts.append(row)
            elif row["label"]:
                named_alerts.append(row)
        generic_flags = bool(flagged) and len(heuristic_alerts) == len(flagged)
        for alerts, kind in ((heuristic_alerts, "suy đoán"), (named_alerts, "cụ thể")):
            if alerts:
                row = alerts[0]
                vendor_examples.append(f"{row['engine']} dùng nhãn {kind} {row['label']}.")
        if generic_flags:
            warning = " Tên các cảnh báo đều là nhãn suy đoán hoặc nhãn chung."
        elif named_alerts:
            warning = " Có bộ quét đưa ra tên nhận diện cụ thể."
        else:
            warning = ""
        source = "Báo cáo VirusTotal" if vendor_report["source"] == "VirusTotal API" else "Báo cáo JSON đã nhập"
        facts["VT"] = f"{source} ghi {len(flagged)}/{completed} bộ quét có kết quả đã gắn cờ, {missing} mục thiếu kết quả.{warning}"
        if missing:
            coverage.append(f"VirusTotal · {missing} bộ quét bị lỗi, quá thời gian, không hỗ trợ hoặc chưa phân loại.")
    flags = {item["id"] for item in result["evidence"] if item["id"].startswith("FLAG")}
    for code in flags:
        detail = PLAIN_INDICATORS.get(facts[code], facts[code])
        facts[code] = f"Khi đọc cấu trúc tệp, web thấy {detail[0].lower()}{detail[1:]}"
    if av_status == "detected" and antivirus["signature"] and antivirus["signature"] not in facts["AV"]:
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
        category = (signature["type"] or "").casefold()
        if category in MALWARE_TYPE_LABELS and category != "unknown":
            type_sources[category] = "SHA"
    elif av_status == "detected" and antivirus["signature"]:
        signature_words = set(re.findall(r"[a-z0-9]+", antivirus["signature"].casefold()))
        categories = (signature_words & MALWARE_TYPE_LABELS.keys()) - {"unknown"}
        if len(categories) == 1:
            type_sources[categories.pop()] = "AV"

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
    elif sandbox.get("flagged"):
        verdicts = ["suspicious"]
        finding_sources = {"SANDBOX"}
        limit = "Cần kiểm tra hành vi cụ thể đứng sau cảnh báo sandbox và xem tiến trình nào đã thực hiện hành vi đó."
    elif flagged:
        verdicts = ["suspicious", "inconclusive"]
        finding_sources = {"VT"}
        limit = "Cần kiểm tra nguồn tải, chữ ký số hoặc dấu vân tay từ nhà phát hành để phân biệt báo nhầm với mã độc."
        if verified_origin:
            limit = "Chưa đủ căn cứ phân biệt báo nhầm với mã độc thật. Cần thêm bằng chứng về hành vi của tệp."
            if sandbox.get("runs"):
                limit = "Chưa đủ căn cứ phân biệt báo nhầm với mã độc thật. Sandbox chỉ quan sát được hành vi trong các lần chạy đã ghi nhận."
            elif sandbox:
                limit += " " + sandbox["detail"]
        if generic_flags and not flags and len(flagged) <= 2:
            unflagged = vendor_report["counts"].get("undetected", 0) + vendor_report["counts"].get("harmless", 0)
            if verified_origin and (scan_timed_out or av_status == "clear"):
                verdicts = ["possible_false_positive", "inconclusive"]
                limit = "Cảnh báo dùng nhãn chung và tệp trùng bộ cài đã xác minh, nên có khả năng báo nhầm. Cần thêm kết quả quét hoặc phân tích hành vi để xác nhận."
            elif av_status == "clear" and not local_checks_limited and unflagged >= 10:
                verdicts = ["possible_false_positive", "inconclusive"]
    elif flags:
        verdicts = ["suspicious", "inconclusive"]
        finding_sources = flags
        if result.get("zip_profile"):
            limit = "Chưa xác minh nội dung và tổng dung lượng sau khi giải nén các lớp ZIP."
        else:
            limit = "Chưa biết tệp có thực sự dùng dấu hiệu này khi chạy, nên chưa đủ căn cứ để xác định loại mã độc."
    elif av_status == "clear" and not result.get("lookup_failed") and (result.get("zip_profile") or {}).get("status") not in {"partial", "failure"}:
        if verified_origin:
            verdicts = ["no_signs"]
            finding_sources = {"WINGET"}
            limit = "Kết quả áp dụng cho các bước đã hoàn tất trong lần quét này. Hành vi của tệp khi chạy chưa được quan sát."
        else:
            verdicts = ["no_signs", "inconclusive"]
            finding_sources = {"AV"}
            limit = "Chưa biết nguồn tệp hoặc hành vi thực tế khi chạy. Kết quả chỉ áp dụng cho lượt quét này."
    else:
        verdicts = ["inconclusive"]
        finding_sources = {"AV"}
        limit = "Cần có kết quả quét đầy đủ để đánh giá thêm."

    if scan_timed_out:
        limit += " ClamAV hết thời gian nên tệp chưa được quét đầy đủ."
        if not vendor_report and (lookup := result.get("vendor_lookup")):
            limit += " " + lookup["detail"]

    # Keep the context compact and describe what Ghidra observed without arbitrary strings from the file.
    for item in result["evidence"]:
        if item["id"] not in {"AV", "GHIDRA", "PE", "SHA", "CERT", "WINGET"} | flags:
            facts[item["id"]] += " Nguồn quan sát — " + item["label"].split(" · ", 1)[-1] + "."
    return ReviewContext(
        facts, verdicts, finding_sources, type_sources, limit, trojan_demo, verified_origin,
        scan_timed_out, av_status == "clear", tuple(vendor_examples), tuple(coverage),
    )


def make_review_request(context):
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
    types = sorted(context.type_sources)
    if not context.known_zip_bomb:
        types.append("unknown")
    properties = {
        "verdict": {"type": "string", "enum": context.verdicts},
        context.type_field: {"type": "string", "enum": types},
        "supporting_evidence": {"type": "string", "enum": sorted(context.finding_sources)},
        "secondary_evidence": {"type": "string", "enum": context.secondary_sources},
    }
    if not context.fixed_limit:
        properties["missing_information"] = {"type": "string"}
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
    type_instruction = "Chọn malware_type theo type_evidence nếu có căn cứ, nếu thiếu chọn unknown. "
    limit_instruction = "" if context.fixed_limit else "missing_information viết lại review_limit bằng một câu. "
    if context.trojan_demo:
        type_instruction = (
            "Đây là bài thử phân loại nhãn mô phỏng. simulated_type ghi loại được gắn trong type_evidence, "
            "chọn unknown chỉ khi danh sách type_evidence trống. verdict vẫn là test_sample cho tệp lành. "
        )
    decision_instruction = "Chọn verdict phù hợp nhất. Khi có FLAG là dấu hiệu bất thường nhưng chưa xác nhận mã độc, ưu tiên suspicious. "
    if context.confirmed_release:
        decision_instruction = (
            "Chọn no_signs và WINGET. Chữ ký số xác minh bên ký, SHA-256 xác minh tệp trùng bản bộ cài trên WinGet, "
            "và ClamAV đã quét mà chưa phát hiện mã độc. Hành vi khi chạy vẫn chưa được quan sát. "
        )
    elif "possible_false_positive" in context.verdicts and context.scan_timed_out:
        decision_instruction = (
            "ClamAV hết thời gian. VirusTotal có ít cảnh báo dùng nhãn chung, chữ ký hợp lệ và tệp trùng bản trên WinGet. "
            "Chọn possible_false_positive nếu các bằng chứng này ủng hộ khả năng báo nhầm. Dẫn VT. "
        )
    elif "possible_false_positive" in context.verdicts:
        decision_instruction = (
            "Đây là trường hợp có ít cảnh báo chung, ClamAV chưa phát hiện và chưa có dấu hiệu khác hỗ trợ cảnh báo. "
            "Chọn possible_false_positive nếu các bằng chứng này gợi ý khả năng báo nhầm; "
            "chọn inconclusive nếu thấy còn có thông tin mâu thuẫn. "
        )
    elif "VT" in context.finding_sources:
        decision_instruction = (
            "Dẫn VT. Ưu tiên suspicious khi báo cáo có cảnh báo về đúng SHA-256 cần xác minh. "
            "Cân nhắc dấu hiệu mâu thuẫn, nguồn bộ cài và phạm vi kiểm tra trước khi nhận định. "
        )
        if context.verified_origin:
            decision_instruction += (
                "Chữ ký và WinGet xác nhận nguồn bộ cài và giúp cân nhắc khả năng báo nhầm. "
                "Nhãn nhận diện của bộ quét chỉ phản ánh cảnh báo chưa được xác minh bằng hành vi. "
            )
    elif "SANDBOX" in context.finding_sources:
        if "test_sample" in context.verdicts:
            decision_instruction = "Dẫn SANDBOX. Chọn test_sample cho mẫu lành và diễn giải hành vi đã quan sát trong môi trường cách ly. "
        else:
            decision_instruction = "Dẫn SANDBOX. Cảnh báo từ lần chạy sandbox là căn cứ để chọn suspicious và cần xác minh thêm. "
    if context.known_zip_bomb:
        decision_instruction = "SHA-256 khớp chính xác một mẫu ZIP bomb đã biết. Chọn known_zip_bomb và dẫn bằng chứng SHA. "
        type_instruction = "Chọn zipbomb theo bằng chứng SHA. "
    messages = [
        {"role": "system", "content": (
            "Bạn nhận định tệp dựa trên bằng chứng bên dưới. Viết tiếng Việt đơn giản và trả JSON. "
            f"{decision_instruction}"
            f"{type_instruction}"
            "supporting_evidence chọn mã chính giải thích quyết định. secondary_evidence xác nhận dữ liệu Ghidra nếu có. "
            "Một mục bị lỗi, quá thời gian hoặc không hỗ trợ là thiếu dữ liệu. Tỷ lệ gắn cờ thấp tự nó chưa đủ để kết luận báo nhầm. "
            "Khả năng báo nhầm vẫn cần đối chiếu với nguồn chính thức. "
            "Không đoán họ mã độc, cam đoan tệp an toàn hay xem lời gọi là hành vi đã xảy ra. "
            f"{limit_instruction}Không yêu cầu chạy tệp."
        )},
        {"role": "user", "content": json.dumps(data, ensure_ascii=False)},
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
        }
    verdict = report["verdict"]
    category = report[context.type_field]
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
    if "VT" in context.facts and not context.known_zip_bomb:
        cited.append("VT")
    if "SANDBOX" in context.facts and not context.known_zip_bomb:
        cited.append("SANDBOX")
    assessment_sources = ("CERT", "WINGET", "AV", *cited) if context.confirmed_release else tuple(cited)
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
    }
    if context.verified_origin and supporting == "VT" and verdict in {"suspicious", "inconclusive"}:
        warning_detail = " ".join((context.facts["VT"], *context.vendor_examples))
        origin_detail = (
            f"{context.facts['CERT']} {context.facts['WINGET']} "
            "Nguồn bộ cài đã được xác minh nên có căn cứ để xem xét khả năng báo nhầm."
        )
        if context.av_clear:
            origin_detail += f" {context.facts['AV']} Đây là thêm một căn cứ để xem xét khả năng báo nhầm."
        review["assessment_points"] = [
            ("Vì sao vẫn cần kiểm tra", warning_detail),
            ("Vì sao có thể là báo nhầm", origin_detail),
        ]
        review["assessment"] = f"{warning_detail} {origin_detail}"
        if sandbox_detail := context.facts.get("SANDBOX"):
            review["assessment_points"].append(("Sandbox ghi nhận gì", sandbox_detail))
            review["assessment"] += f" {sandbox_detail}"
        if not context.av_clear:
            review["assessment"] += f" {context.facts['AV']}"
    if context.trojan_demo:
        review["simulated_type"] = category
    return review
