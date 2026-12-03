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


def evidence_context(result):
    antivirus = result["antivirus"]
    av_status = antivirus["status"]
    signature = result["signature"]
    facts = {item["id"]: item["detail"] for item in result["evidence"]}
    flags = {item["id"] for item in result["evidence"] if item["id"].startswith("FLAG")}
    for code in flags:
        facts[code] = PLAIN_INDICATORS.get(facts[code], facts[code])
    if av_status == "detected" and antivirus["signature"]:
        facts["AV"] += f" Tên nhận diện ClamAV là {antivirus['signature']}."
    if signature and signature["simulated"]:
        facts["SHA"] = "Khớp dấu vân tay của một tệp lành dùng để minh họa."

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
    elif signature and not signature["simulated"]:
        verdicts = ["malware_likely", "suspicious"]
        finding_sources = {"SHA"}
    elif av_status == "detected":
        verdicts = ["malware_likely", "suspicious"]
        finding_sources = {"AV"}
    elif flags:
        verdicts = ["suspicious", "inconclusive"]
        finding_sources = flags
    elif av_status == "clear":
        verdicts = ["no_signs", "inconclusive"]
        finding_sources = {"AV"}
    else:
        verdicts = ["inconclusive"]
        finding_sources = {"AV"}

    # Keep the context compact and describe what Ghidra observed without arbitrary strings from the file.
    for item in result["evidence"]:
        if item["id"] not in {"AV", "GHIDRA", "PE", "SHA"} | flags:
            facts[item["id"]] += " Nguồn quan sát — " + item["label"].split(" · ", 1)[-1] + "."
    return facts, verdicts, finding_sources, type_sources


def make_review_request(context):
    facts, verdicts, finding_sources, type_sources = context
    properties = {
        "verdict": {"type": "string", "enum": verdicts},
        "malware_type": {"type": "string", "enum": [*sorted(type_sources), "unknown"]},
        "evidence_ids": {"type": "array", "items": {"type": "string", "enum": list(facts)}},
        "assessment": {"type": "string"},
        "missing_information": {"type": "string"},
    }
    schema = {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}
    data = {
        "verdict_options": {verdict: VERDICT_LABELS[verdict] for verdict in verdicts},
        "required_evidence": sorted(finding_sources),
        "type_evidence": {category: {"label": MALWARE_TYPE_LABELS[category], "id": code} for category, code in type_sources.items()},
        "facts": facts,
    }
    messages = [
        {"role": "system", "content": (
            "Bạn nhận định tệp dựa trên bằng chứng bên dưới. Viết tiếng Việt đơn giản và trả JSON. "
            "Chọn verdict phù hợp nhất. Khi có FLAG là dấu hiệu bất thường nhưng chưa xác nhận mã độc, ưu tiên suspicious. "
            "Chọn malware_type chỉ khi có bằng chứng ghi trong type_evidence, nếu thiếu chọn unknown. "
            "evidence_ids gồm AV, một mã trong required_evidence và GHIDRA nếu có. Có thể thêm một lời gọi liên quan. "
            "assessment giải thích bằng 1 hoặc 2 câu, nói cụ thể ClamAV thấy gì và dấu hiệu bổ sung nếu có. "
            "Khi loại là unknown, dùng cụm chưa xác định loại và không đoán tên loại hay họ mã độc. "
            "Một chức năng được khai báo hay gọi trong mã chưa chứng minh hành vi đã xảy ra. "
            "missing_information viết một câu về điều còn thiếu. Không cam đoan an toàn hay yêu cầu chạy tệp."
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
    facts, verdicts, finding_sources, type_sources = context
    verdict = report["verdict"]
    malware_type = report["malware_type"]
    cited = report["evidence_ids"]
    if verdict not in verdicts:
        raise ValueError("Assessment is inconsistent with the available evidence")
    if not isinstance(cited, list) or not cited or any(not isinstance(code, str) or code not in facts for code in cited):
        raise ValueError("Assessment cited evidence that was not collected")
    if not finding_sources.intersection(cited) or "AV" not in cited:
        raise ValueError("Assessment is missing a supporting source")
    if malware_type != "unknown" and type_sources.get(malware_type) not in cited:
        raise ValueError("Malware category lacks a supporting signature")
    return {
        "verdict": verdict,
        "malware_type": malware_type,
        "assessment": read_model_text(report, "assessment"),
        "missing_information": read_model_text(report, "missing_information"),
        "evidence_ids": list(dict.fromkeys(cited)),
    }
