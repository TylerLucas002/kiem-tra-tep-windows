import json
import os
from pathlib import Path
import re
import secrets
import sqlite3

import streamlit as st

from behaviors import PLAIN_INDICATORS, warning_reasons
from scan_service import check_upload, recommended_action
from signatures import FAMILY_DEMOS, MALWARE_FAMILIES
from storage import list_scans, load_scan, lookup_signature, prepare_store, save_scan

HERE = Path(__file__).resolve().parent
SAMPLES = {
    "In một dòng chữ": "hello.exe",
    "Đọc kích thước màn hình · DEMO-01": "entry_import_demo.exe",
    "Trojan mô phỏng · DEMO-02": "demo_trojan.exe",
    "Tệp lành có dấu hiệu cần xem thêm": "demo_can_kiem_tra.exe",
    **{f"{family} mô phỏng · {label}": filename for family, (filename, label) in FAMILY_DEMOS.items()},
}
STATUS_LABELS = {"match": "Khớp chữ ký", "no_match": "Không có chữ ký khớp", "unavailable": "Không thể quét"}


def groq_key():
    key = os.environ.get("GROQ_API_KEY", "").strip()
    if key:
        return key
    try:
        return str(st.secrets.get("GROQ_API_KEY", "") or "").strip()
    except FileNotFoundError:
        return ""


def clear_result():
    st.session_state.pop("scan_result", None)


def run_scan(data, filename, visitor):
    with st.status("Đang kiểm tra tệp…", expanded=True) as status:
        st.write("Đang tìm tệp trùng trong danh sách đã biết.")
        result = check_upload(data, groq_key(), os.environ.get("PE_OLLAMA_URL", ""), progress=st.write)
        status.update(label="Đã kiểm tra tệp" if result["status"] != "unavailable" else "Không thể quét", state="complete" if result["status"] != "unavailable" else "error", expanded=False)
    st.session_state["scan_result"] = (filename, result)
    try:
        save_scan(visitor, filename, result)
    except (sqlite3.Error, OSError):
        st.warning("Chưa lưu được lượt quét vào lịch sử. Vẫn có thể tải kết quả về.")


def render_result(filename, result):
    st.subheader("Kết quả kiểm tra")
    st.text(filename)
    if result["status"] == "unavailable":
        st.error(STATUS_LABELS["unavailable"])
        st.write(result["error"])
        return

    signature = result["signature"]
    family = MALWARE_FAMILIES.get(signature["family"]) if signature else None
    reasons = result.get("warning_reasons")
    if reasons is None:
        reasons = warning_reasons(result)
    if signature and signature["simulated"]:
        st.info(f"Đã nhận ra tệp thử · {signature['label']}")
        if family:
            st.write(f"Nhãn minh họa **{signature['family']} · {family.plain_type}**")
        elif signature["type"]:
            st.write(f"Nhãn minh họa **{signature['type']}**")
        st.write("Đây là tệp lành dùng để thử chức năng nhận diện.")
    elif signature:
        st.error(f"Tệp trùng mẫu mã độc đã biết · {signature['family']}")
        st.write("Dấu vân tay của tệp trùng với một mẫu trong danh sách công bố.")
        st.write(f"**{family.plain_type}** ({signature['type']})" if family else signature["type"])
        st.link_button("Xem nguồn công bố", signature["source"])
    elif reasons:
        st.warning("Có dấu hiệu cần kiểm tra thêm")
        st.write("Web chưa tìm thấy tệp trùng trong danh sách đã biết. Chưa thể kết luận tệp có mã độc.")
    else:
        st.info("Chưa thấy dấu hiệu trong lần kiểm tra này")
        st.write("Web chưa tìm thấy tệp trùng trong danh sách đã biết. Kết quả này chưa xác nhận tệp an toàn.")

    if result["ghidra_notice"]:
        st.caption("Lần này công cụ đọc chi tiết tệp chưa trả kết quả. Web hiển thị những gì đã đọc được.")

    report = result["report"]
    ai_review = report and "missing_information" in report
    with st.expander("Xem giải thích", expanded=bool(reasons or ai_review)):
        if ai_review:
            st.markdown("**Nhận định do AI viết**")
            st.text(report["assessment"])
            st.markdown("**Dựa vào bằng chứng nào?**")
            for item in result["evidence"]:
                if item["id"] in report["evidence_ids"]:
                    detail = PLAIN_INDICATORS.get(item["detail"], item["detail"])
                    st.write(f"**{item['label']}** — {detail}")
            st.markdown("**Còn thiếu gì để kết luận?**")
            st.text(report["missing_information"])
        elif reasons:
            st.markdown("**Vì sao web cảnh báo?**")
            for reason in reasons:
                st.write(reason)
        if report and not ai_review:
            abilities = [
                item["detail"] for item in result["evidence"]
                if item["id"] in report["evidence_ids"] and item["detail"].startswith("Có thể ")
            ]
            if abilities:
                st.markdown("**Thông tin bổ sung do AI chọn**")
                st.markdown("\n".join(f"- {ability}" for ability in abilities))
                st.caption("Các chức năng này được tìm thấy trong phần mã đã đọc.")
        if report:
            st.caption(f"Mô hình AI · {report['model']}")
        else:
            st.caption("AI chưa có thông tin bổ sung cho lần kiểm tra này.")
        if signature and not signature["simulated"] and family:
            st.write(f"Theo {family.publisher}, {family.description}")
        if not signature or not signature["simulated"]:
            st.markdown("**Nên làm gì tiếp?**")
            st.write(recommended_action(result))

    with st.expander("Xem bằng chứng kỹ thuật"):
        st.caption(f"{result['type']} · {result['bits']}-bit · {result['size']:,} byte")
        st.caption("Mã SHA‑256")
        st.code(result["sha256"], language=None)
        st.write(f"Điểm vào (RVA) `{result['entry']}` · {result['section_count']} vùng · {result['import_count']} mục import")
        if ghidra := result["ghidra"]:
            st.caption("Ghidra Headless · tool `analyze_uploaded_pe` qua MCP stdio")
            if ghidra.get("function"):
                st.text(f"Hàm được xem: {ghidra['function']} ({ghidra['address']})")
            if ghidra.get("calls"):
                st.text("Lời gọi trực tiếp: " + ", ".join(ghidra["calls"]))
        elif result["ghidra_notice"]:
            st.write("Ghidra qua MCP chưa trả dữ liệu cho lần kiểm tra này.")
        if result["report"]:
            st.caption("Mục bằng chứng dùng cho nhận định" if ai_review else "Mục bằng chứng AI đã chọn")
            st.text(", ".join(result["report"]["evidence_ids"]))
        elif result["report_notice"]:
            st.write(result["report_notice"])
        for item in result["evidence"]:
            st.text(f"{item['label']} — {item['detail']}")
        if result["imports"]:
            st.dataframe(result["imports"], hide_index=True)

    st.download_button("Tải kết quả JSON", json.dumps({"file": filename, **result}, ensure_ascii=False, indent=2), file_name="ket-qua-kiem-tra.json", mime="application/json")


def render_scan(visitor):
    with st.container(border=True):
        upload = st.file_uploader("Chọn tệp .exe", type=["exe"], max_upload_size=10, on_change=clear_result)
        st.caption("Tệp tối đa 10 MB. Web chỉ đọc tệp.")
        scan_upload = st.button("Kiểm tra ngay", type="primary", disabled=upload is None)

    results = st.container()
    with st.expander("Tệp mẫu và chữ ký minh họa"):
        sample = st.selectbox("Chọn tệp lành để thử", list(SAMPLES))
        filename = SAMPLES[sample]
        sample_data = (HERE / "samples" / filename).read_bytes()
        scan_sample = st.button("Kiểm tra tệp mẫu")
        st.download_button("Tải tệp mẫu", sample_data, file_name=filename, mime="application/octet-stream", on_click="ignore")

        public_family = st.selectbox("Chọn họ mã độc để tra SHA‑256 công bố", list(MALWARE_FAMILIES))
        if st.button("Tra chữ ký"):
            try:
                prepare_store()
                info = MALWARE_FAMILIES[public_family]
                if entry := lookup_signature(info.hashes[0]):
                    st.success(f"Khớp chữ ký mã độc · {entry['family']} · {entry['type']}")
                    st.write(info.description)
                    st.caption("Kết quả tra cứu một mã SHA‑256 đã công bố.")
                    st.link_button(f"Xem nguồn {info.publisher}", entry["source"])
                else:
                    st.info(STATUS_LABELS["no_match"])
            except (OSError, sqlite3.Error):
                st.error("Không thể tra chữ ký trong SQLite.")

    with results:
        if scan_upload:
            run_scan(upload.getvalue(), upload.name, visitor)
        elif scan_sample:
            run_scan(sample_data, filename, visitor)
        if saved := st.session_state.get("scan_result"):
            render_result(*saved)


def render_history(visitor):
    try:
        prepare_store()
        rows = list_scans(visitor)
    except (sqlite3.Error, OSError):
        st.error("Chưa đọc được lịch sử quét.")
        return
    if rows:
        options = {row["id"]: row for row in rows}
        selected = st.selectbox("Chọn một lượt quét", list(options), format_func=lambda key: f"{options[key]['filename']} · {options[key]['scanned_at']} · {STATUS_LABELS[options[key]['status']]}")
        try:
            if saved := load_scan(visitor, selected):
                render_result(*saved)
        except (sqlite3.Error, OSError):
            st.warning("Chưa mở được lượt quét này.")
    else:
        st.info("Chưa có lượt quét trong lịch sử này.")

    with st.expander("Mở lịch sử trên thiết bị khác"):
        st.caption("Mã riêng mở tối đa 30 lượt quét gần nhất. Streamlit có thể đặt lại ổ lưu trữ. Tải JSON nếu cần giữ kết quả.")
        st.code(visitor, language=None)
        with st.form("restore_history"):
            code = st.text_input("Nhập mã lịch sử đã lưu", type="password")
            if st.form_submit_button("Mở lịch sử"):
                if not re.fullmatch(r"[0-9a-f]{48}", code.strip()):
                    st.error("Mã lịch sử gồm 48 ký tự chữ thường và số.")
                else:
                    try:
                        if list_scans(code.strip()):
                            clear_result()
                            st.session_state["visitor"] = code.strip()
                            st.rerun()
                        st.warning("Không tìm thấy lượt quét cho mã này.")
                    except (sqlite3.Error, OSError):
                        st.error("Chưa mở được lịch sử.")


st.set_page_config(page_title="Kiểm tra tệp Windows", page_icon="🛡️", layout="centered")
st.title("Kiểm tra tệp Windows")
if "visitor" not in st.session_state:
    st.session_state["visitor"] = secrets.token_hex(24)
visitor = st.session_state["visitor"]
view = st.radio("Điều hướng", ["Kiểm tra", "Lịch sử"], horizontal=True, label_visibility="collapsed")
if view == "Kiểm tra":
    st.write("Tải tệp `.exe` lên để kiểm tra dấu hiệu mã độc.")
    render_scan(visitor)
else:
    render_history(visitor)
