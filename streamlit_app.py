import json
import os
from pathlib import Path
import re
import secrets
import sqlite3

import streamlit as st

from pe_scan import DEMO_HASH
from scan_service import check_upload
from storage import list_scans, load_scan, lookup_signature, prepare_store, save_scan, save_survey, survey_summary

HERE = Path(__file__).resolve().parent
SAMPLES = {
    "In một dòng chữ": "hello.exe",
    "Đọc kích thước màn hình · DEMO-01": "entry_import_demo.exe",
    "Trojan mô phỏng · DEMO-02": "demo_trojan.exe",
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
        st.write("Đọc cấu trúc PE và đối chiếu SHA-256 trong SQLite.")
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
    if signature and signature["simulated"]:
        st.success(f"Khớp chữ ký mô phỏng · {signature['label']}")
        if signature["type"]:
            st.write(f"Loại mô phỏng **{signature['type']}**")
        st.write(signature["description"])
    elif signature:
        st.error(f"Khớp chữ ký mã độc · {signature['family']}")
        st.write(f"Loại mã độc **{signature['type']}**")
        st.write(signature["description"])
        st.link_button("Xem nguồn chữ ký CISA", signature["source"])
    elif result["indicators"]:
        st.warning("Có dấu hiệu cần xem xét. Chưa xác định được họ mã độc.")
        st.caption(STATUS_LABELS["no_match"])
    else:
        st.info(STATUS_LABELS["no_match"])
        st.write("Kết quả này chưa đủ để xác nhận tệp an toàn.")

    st.caption(f"{result['type']} · {result['bits']}-bit · {result['size']:,} byte")
    if result["ghidra_notice"]:
        st.warning(result["ghidra_notice"])

    report_area = st.container() if signature or result["indicators"] else st.expander("Xem giải thích")
    with report_area:
        st.subheader("Nhận định từ LLM")
        if report := result["report"]:
            st.caption(report["model"])
            for label, field in (("Có dấu hiệu mã độc không?", "assessment"), ("Tệp có thể làm gì?", "possible_actions"), ("Nên kiểm tra gì tiếp?", "next_step")):
                st.markdown(f"**{label}**")
                st.text(report[field])
            st.markdown("**Nhận định dựa vào đâu?**")
            for item in result["evidence"]:
                if item["id"] in report["evidence_ids"]:
                    st.text(f"{item['label']} — {item['detail']}")
        else:
            st.info(result["report_notice"])

    with st.expander("Xem bằng chứng kỹ thuật"):
        st.caption("Mã SHA‑256")
        st.code(result["sha256"], language=None)
        st.write(f"Điểm vào (RVA) `{result['entry']}` · {result['section_count']} vùng · {result['import_count']} mục import")
        if ghidra := result["ghidra"]:
            st.caption("Ghidra Headless · tool `analyze_uploaded_pe` qua MCP stdio")
            if ghidra.get("function"):
                st.text(f"Hàm được xem: {ghidra['function']} ({ghidra['address']})")
            if ghidra.get("calls"):
                st.text("Lời gọi trực tiếp: " + ", ".join(ghidra["calls"]))
        for item in result["evidence"]:
            st.text(f"{item['label']} — {item['detail']}")
        if result["imports"]:
            st.dataframe(result["imports"], hide_index=True)

    st.download_button("Tải kết quả JSON", json.dumps({"file": filename, **result}, ensure_ascii=False, indent=2), file_name="ket-qua-kiem-tra.json", mime="application/json")


def render_scan(visitor):
    with st.container(border=True):
        upload = st.file_uploader("Chọn tệp .exe", type=["exe"], max_upload_size=10, on_change=clear_result)
        st.caption("Tệp tối đa 10 MB. Web chỉ đọc cấu trúc tệp.")
        scan_upload = st.button("Kiểm tra ngay", type="primary", disabled=upload is None)

    results = st.container()
    with st.expander("Tệp mẫu và chữ ký minh họa"):
        sample = st.selectbox("Chọn tệp lành để thử", list(SAMPLES))
        scan_sample = st.button("Kiểm tra tệp mẫu")
        if st.button("Thử hash CISA"):
            try:
                prepare_store()
                if entry := lookup_signature(DEMO_HASH):
                    st.success(f"Khớp chữ ký mã độc · {entry['family']} · {entry['type']}")
                    st.caption("Kết quả tra cứu mã SHA‑256 đã công bố.")
                    st.link_button("Xem nguồn CISA", entry["source"])
                else:
                    st.info(STATUS_LABELS["no_match"])
            except (OSError, sqlite3.Error):
                st.error("Không thể tra chữ ký trong SQLite.")

    with results:
        if scan_upload:
            run_scan(upload.getvalue(), upload.name, visitor)
        elif scan_sample:
            filename = SAMPLES[sample]
            run_scan((HERE / "samples" / filename).read_bytes(), filename, visitor)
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


def render_survey(visitor):
    st.subheader("Kết quả nào dễ hiểu hơn?")
    if "survey_order" not in st.session_state:
        st.session_state["survey_order"] = "AB" if secrets.randbelow(2) == 0 else "BA"
    order = st.session_state["survey_order"]
    answers, scores = {}, {}
    choices = ["Danh sách hiện tại chưa có chữ ký trùng", "Tệp đã được xác nhận an toàn", "Không hoàn tất lượt quét"]
    with st.form("clarity_survey"):
        for position, version in enumerate(order, 1):
            st.markdown(f"**Cách trình bày {position}**")
            st.info("Không có chữ ký khớp. Mã SHA‑256 của tệp chưa xuất hiện trong danh sách.")
            if version == "B":
                st.write("Danh sách chỉ chứa một số mẫu đã biết. Chưa khớp vẫn có thể cần xem thêm bằng chứng trước khi quyết định có mở tệp hay không.")
            answers[version] = st.radio("Không có chữ ký khớp nghĩa là gì?", choices, index=None, key=f"meaning_{version}")
            scores[version] = st.select_slider("Mức độ rõ ràng", options=[1, 2, 3, 4, 5], value=3, key=f"clarity_{version}")
        if st.form_submit_button("Gửi đánh giá"):
            if all(answers.values()):
                try:
                    prepare_store()
                    save_survey(visitor, order, answers["A"], answers["B"], scores["A"], scores["B"])
                    st.success("Đã lưu đánh giá.")
                except (sqlite3.Error, OSError):
                    st.error("Chưa lưu được đánh giá.")
            else:
                st.warning("Chọn một câu trả lời ở mỗi cách trình bày.")
    try:
        prepare_store()
        summary = survey_summary()
        if summary["total"]:
            st.caption(f"{summary['total']} lượt phản hồi · Chỉ trạng thái và lý do {summary['a']:.1f}/5 · Có giải thích {summary['b']:.1f}/5")
    except (sqlite3.Error, OSError):
        pass


st.set_page_config(page_title="Kiểm tra tệp Windows", page_icon="🛡️", layout="centered")
st.title("Kiểm tra tệp Windows")
if "visitor" not in st.session_state:
    st.session_state["visitor"] = secrets.token_hex(24)
visitor = st.session_state["visitor"]
view = st.radio("Điều hướng", ["Kiểm tra", "Lịch sử", "Khảo sát"], horizontal=True, label_visibility="collapsed")
if view == "Kiểm tra":
    st.write("Tải tệp `.exe` lên để kiểm tra dấu hiệu mã độc.")
    render_scan(visitor)
elif view == "Lịch sử":
    render_history(visitor)
else:
    render_survey(visitor)
