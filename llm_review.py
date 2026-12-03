from dataclasses import dataclass
import json
import re

from behaviors import PLAIN_INDICATORS


VERDICT_LABELS = {
    "no_signs": "Chưa thấy dấu hiệu mã độc",
    "suspicious": "Có dấu hiệu đáng ngờ",
    "malware_likely": "Có căn cứ cho thấy tệp có thể chứa mã độc",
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
}


@dataclass(frozen=True)
class ReviewContext:
    facts: dict[str, str]
    verdicts: list[str]
    finding_sources: set[str]
    type_sources: dict[str, str]
    limit: str

    @property
    def secondary_sources(self):
        return ["GHIDRA"] if "GHIDRA" in self.facts else ["none"]


def evidence_context(result):
    antivirus = result["antivirus"]
    av_status = antivirus["status"]
    signature = result["signature"]
    facts = {item["id"]: item["detail"] for item in result["evidence"]}
    flags = {item["id"] for item in result["evidence"] if item["id"].startswith("FLAG")}
    for code in flags:
        facts[code] = "Bộ đọc cấu trúc PE ghi nhận dấu hiệu sau. " + PLAIN_INDICATORS.get(facts[code], facts[code])
    if av_status == "detected" and antivirus["signature"]:
        facts["AV"] += f" Tên nhận diện ClamAV là {antivirus['signature']}."
    if signature and signature["simulated"]:
        facts["SHA"] = "Khớp dấu vân tay của một tệp lành dùng để minh họa."
    elif signature is None:
        # An unmatched hash describes the scope of the lookup and adds no evidence about harm.
        facts.pop("SHA", None)

    # An explicit class label can support a type. Generic alerts and individual API calls cannot.
    type_sources = {}
    if signature and not signature["simulated"]:
        category = (signature["type"] or "").casefold()
        if category in MALWARE_TYPE_LABELS and category != "unknown":
            type_sources[category] = "SHA"
    elif av_status == "detected" and antivirus["signature"]:
        signature_words = set(re.findall(r"[a-z0-9]+", antivirus["signature"].casefold()))
        categories = (signature_words & MALWARE_TYPE_LABELS.keys()) - {"unknown"}
        if len(categories) == 1:
            type_sources[categories.pop()] = "AV"

    if av_status == "test" or (signature and signature["simulated"] and av_status == "clear" and not flags):
        verdicts = ["test_sample"]
        finding_sources = {"AV"} if av_status == "test" else {"SHA"}
        limit = "Ca này chỉ thử mẫu lành chuẩn bị sẵn. Chưa đo khả năng phát hiện mã độc thật."
    elif signature and not signature["simulated"]:
        verdicts = ["malware_likely", "suspicious"]
        finding_sources = {"SHA"}
        limit = "Chưa quan sát chương trình thực sự làm gì khi chạy."
    elif av_status == "detected":
        verdicts = ["malware_likely", "suspicious"]
        finding_sources = {"AV"}
        limit = "Chưa quan sát chương trình thực sự làm gì khi chạy."
    elif flags:
        verdicts = ["suspicious", "inconclusive"]
        finding_sources = flags
        limit = "Chưa biết tệp có thực sự dùng dấu hiệu này khi chạy, nên chưa đủ căn cứ để xác định loại mã độc."
    elif av_status == "clear":
        verdicts = ["no_signs", "inconclusive"]
        finding_sources = {"AV"}
        limit = "Chưa biết nguồn tệp hoặc hành vi thực tế khi chạy. Kết quả chỉ áp dụng cho lượt quét này."
    else:
        verdicts = ["inconclusive"]
        finding_sources = {"AV"}
        limit = "Cần có kết quả quét đầy đủ để đánh giá thêm."

    # Keep the context compact and describe what Ghidra observed without arbitrary strings from the file.
    for item in result["evidence"]:
        if item["id"] not in {"AV", "GHIDRA", "PE", "SHA"} | flags:
            facts[item["id"]] += " Nguồn quan sát — " + item["label"].split(" · ", 1)[-1] + "."
    return ReviewContext(facts, verdicts, finding_sources, type_sources, limit)


def make_review_request(context):
    properties = {
        "verdict": {"type": "string", "enum": context.verdicts},
        "malware_type": {"type": "string", "enum": [*sorted(context.type_sources), "unknown"]},
        "supporting_evidence": {"type": "string", "enum": sorted(context.finding_sources)},
        "secondary_evidence": {"type": "string", "enum": context.secondary_sources},
        "assessment": {"type": "string"},
        "missing_information": {"type": "string"},
    }
    schema = {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}
    data = {
        "verdict_options": {verdict: VERDICT_LABELS[verdict] for verdict in context.verdicts},
        "type_evidence": {
            category: {"label": MALWARE_TYPE_LABELS[category], "id": code}
            for category, code in context.type_sources.items()
        },
        "facts": context.facts,
        "review_limit": context.limit,
    }
    flag_instruction = ""
    if any(code.startswith("FLAG") for code in context.finding_sources):
        flag_instruction = "Dùng cụm 'Khi đọc cấu trúc tệp, web thấy' để nêu dấu hiệu FLAG. Ghidra cung cấp dữ liệu về các hàm. "
    messages = [
        {"role": "system", "content": (
            "Bạn nhận định tệp dựa trên bằng chứng bên dưới. Viết tiếng Việt đơn giản và trả JSON. "
            "Chọn verdict phù hợp nhất. Khi có FLAG là dấu hiệu bất thường nhưng chưa xác nhận mã độc, ưu tiên suspicious. "
            "Chọn malware_type chỉ khi có bằng chứng ghi trong type_evidence, nếu thiếu chọn unknown. "
            "supporting_evidence chọn mã chính giải thích quyết định. secondary_evidence xác nhận dữ liệu Ghidra nếu có. "
            "assessment viết 1 hoặc 2 câu ngắn về ClamAV và dấu hiệu quan trọng trong supporting_evidence. "
            f"{flag_instruction}"
            "Với mẫu thử, nói rõ đó là mẫu lành dùng để minh họa. Bỏ qua hàm thông thường khi nêu lý do. "
            "Không đoán họ mã độc, cam đoan tệp an toàn hay xem lời gọi là hành vi đã xảy ra. "
            "missing_information viết lại review_limit bằng một câu. Không yêu cầu chạy tệp."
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
    verdict = report["verdict"]
    malware_type = report["malware_type"]
    supporting = report["supporting_evidence"]
    secondary = report["secondary_evidence"]
    if verdict not in context.verdicts:
        raise ValueError("Assessment is inconsistent with the available evidence")
    if supporting not in context.finding_sources or secondary not in context.secondary_sources:
        raise ValueError("Assessment cited evidence that was not collected")
    cited = ["AV", supporting]
    if secondary != "none":
        cited.append(secondary)
    if malware_type != "unknown" and context.type_sources.get(malware_type) not in cited:
        raise ValueError("Malware category lacks a supporting signature")
    return {
        "verdict": verdict,
        "malware_type": malware_type,
        "assessment": read_model_text(report, "assessment"),
        "missing_information": read_model_text(report, "missing_information"),
        "evidence_ids": list(dict.fromkeys(cited)),
    }
