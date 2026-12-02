import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import streamlit as st

from pe_scan import DEMO_HASH, MAX_FILE_SIZE, detect_known_hash

HERE = Path(__file__).resolve().parent
SAMPLES = {
    "In một dòng chữ": "hello.exe",
    "Đọc kích thước màn hình": "entry_import_demo.exe",
}


def scan(data):
    if len(data) > MAX_FILE_SIZE:
        return {"error": "Chọn tệp nhỏ hơn hoặc bằng 10 MB."}
    try:
        process = subprocess.run(
            [sys.executable, str(HERE / "pe_scan.py")], input=data, capture_output=True,
            timeout=10, check=True,
        )
        return json.loads(process.stdout)
    except subprocess.TimeoutExpired:
        return {"error": "Tệp mất quá nhiều thời gian để đọc. Hãy thử tệp khác."}
    except (OSError, subprocess.CalledProcessError, ValueError):
        return {"error": "Không đọc được cấu trúc của tệp. Hãy thử một tệp .exe Windows khác."}


def llm_summary(result, api_key):
    # Only fixed labels and derived metadata are sent to the model.
    evidence = {"known_family": result["match"]["family"]} if result["match"] else {
        key: result[key] for key in ("bits", "entry", "section_count", "import_count", "indicators")
    }
    body = {
        "model": "openai/gpt-oss-20b",
        "reasoning_effort": "low",
        "max_completion_tokens": 650,
        "messages": [
            {"role": "system", "content": (
                "Viết 2 đến 3 câu tiếng Việt dễ hiểu cho người dùng đang kiểm tra tệp Windows. "
                "Chỉ giải thích bằng chứng được cung cấp. Nếu có known_family, nói rõ đây là kết quả "
                "đối chiếu SHA-256. Nếu thiếu trường này, không suy đoán họ mã độc hoặc khẳng định "
                "tệp an toàn. Trả lời bằng văn bản thường."
            )},
            {"role": "user", "content": json.dumps(evidence, ensure_ascii=False)},
        ],
    }
    request = Request(
        "https://api.groq.com/openai/v1/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=18) as response:
            content = json.load(response)["choices"][0]["message"]["content"]
        return content.strip()
    except (HTTPError, URLError, TimeoutError, KeyError, IndexError, AttributeError, ValueError):
        return ""


def render_result(result, filename, sample_name):
    st.subheader("Kết quả kiểm tra")
    st.text(filename)
    match = result["match"]
    if match:
        st.error(f"Khớp chữ ký mã độc · {match['family']}")
        st.write(f"Loại mã độc: **{match['type']}**")
        st.write("Mã SHA-256 trùng với mẫu Windows đã công bố trong danh sách đối chiếu.")
        st.link_button("Xem nguồn chữ ký CISA", match["source"])
    elif result["indicators"]:
        st.warning("Cần xem xét · Chưa xác định được họ")
        for indicator in result["indicators"]:
            st.write(indicator)
    else:
        st.info("Chưa tìm thấy dấu hiệu trong phạm vi kiểm tra")
        st.write("Tệp chưa khớp danh sách mẫu đã biết. Kết quả này chưa đủ để xác nhận tệp an toàn.")

    with st.expander("Xem bằng chứng kỹ thuật"):
        st.caption("Mã SHA-256")
        st.code(result["sha256"], language=None)
        if "entry" in result:
            st.write(f"Windows {result['bits']}-bit · Điểm vào (RVA) `{result['entry']}` · {result['section_count']} vùng")
            st.write(f"{result['import_count']} hàm được khai báo trong bảng import")
            if result["imports"]:
                st.dataframe(result["imports"], hide_index=True)
                if result["import_count"] > len(result["imports"]):
                    st.caption(f"Hiển thị {len(result['imports'])} mục đầu.")

    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if api_key:
        if st.button("Giải thích kết quả bằng AI", key=f"explain_{result['sha256']}"):
            with st.spinner("Đang viết giải thích…"):
                explanation = llm_summary(result, api_key)
            if explanation:
                st.session_state["ai_report"] = explanation
            else:
                st.info("Chưa lấy được giải thích từ AI. Kết quả kiểm tra vẫn hiển thị ở trên.")
        if report := st.session_state.get("ai_report"):
            st.subheader("Giải thích bằng AI")
            st.text(report)
            return
    if sample_name:
        reports = json.loads((HERE / "samples" / "reports.json").read_text(encoding="utf-8"))
        if report := reports.get(sample_name):
            st.subheader("Giải thích bằng AI")
            st.caption("Báo cáo mẫu đã lưu từ lần phân tích bằng Ghidra và Ollama.")
            st.write(report["observation"])
            for item in report["evidence"]:
                st.write(f"• {item}")
            st.caption(report["scope"])


def clear_result():
    st.session_state.pop("scan_result", None)
    st.session_state.pop("ai_report", None)


st.set_page_config(page_title="Kiểm tra tệp Windows", page_icon="🛡️", layout="centered")
st.title("Kiểm tra tệp Windows")
st.write("Chọn tệp `.exe` để kiểm tra dấu hiệu mã độc và xem bằng chứng.")

mode = st.radio(
    "Chọn cách kiểm tra", ["Tệp của em", "Tệp mẫu", "Thử chữ ký mã độc"],
    horizontal=True, on_change=clear_result,
)

with st.container(border=True):
    if mode == "Tệp của em":
        upload = st.file_uploader("Chọn tệp .exe", type=["exe"], max_upload_size=10, on_change=clear_result)
        st.caption("Tối đa 10 MB. Web chỉ đọc cấu trúc và chữ ký, tệp không được chạy.")
        clicked = st.button("Kiểm tra ngay", type="primary", disabled=upload is None)
        if clicked:
            with st.spinner("Đang đọc tệp…"):
                st.session_state["scan_result"] = (scan(upload.getvalue()), upload.name, None)
    elif mode == "Tệp mẫu":
        sample = st.selectbox("Chọn một tệp mẫu an toàn", SAMPLES, on_change=clear_result)
        if clicked := st.button("Kiểm tra ngay", type="primary"):
            filename = SAMPLES[sample]
            st.session_state["scan_result"] = (scan((HERE / "samples" / filename).read_bytes()), filename, filename)
    else:
        st.write("Xem cách web hiện tên họ mã độc khi chữ ký trùng khớp. Chế độ này chỉ dùng mã SHA-256 mẫu từ CISA.")
        if clicked := st.button("Đối chiếu chữ ký mẫu", type="primary"):
            result = {"sha256": DEMO_HASH, "match": detect_known_hash(DEMO_HASH)}
            st.session_state["scan_result"] = (result, "Mã SHA-256 mẫu", None)

if clicked:
    st.session_state.pop("ai_report", None)
if saved := st.session_state.get("scan_result"):
    result, filename, sample_name = saved
    if error := result.get("error"):
        st.error(error)
    else:
        render_result(result, filename, sample_name)
