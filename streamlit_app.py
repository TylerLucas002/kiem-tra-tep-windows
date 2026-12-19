from datetime import datetime, timedelta, timezone
from html import escape
import json
import logging
import os
import re
import secrets
import sqlite3
import string
from time import monotonic, time

import streamlit as st

from scanners.antivirus import fetch_eicar
from core.paths import ASSETS_DIR, SAMPLES_DIR
from core.behaviors import CANONICAL_NAMES, PLAIN_INDICATORS, import_call_sites
from plugins.cape_sandbox import CapeConfig, POLL_SECONDS
from ai.llm_review import MALWARE_TYPE_LABELS, VERDICT_LABELS, signature_categories
from scanners.documents.python_password_flow import password_flow_note
from scanners.windows.release_provenance import OCCT_DOCS, occt_purpose
from core.sample_review import SAMPLE_NAME, WAIT_SECONDS, prepare_demo_runtime, start_sample_review
from plugins.sandbox_demo import DEMO_FILE
from core.scan_limits import MAX_UPLOAD_BYTES, MAX_UPLOAD_MB, UPLOAD_PART_BYTES
from core.scan_outcomes import CHECK_LABELS, coverage_notes, detection_answer, review_evidence, review_gap, scan_rows, scan_summary
from core.scan_service import check_upload, finish_cape_scan, generate_report, known_zip_bomb_result, scan_staged_file
from database.signatures import FAMILY_DEMOS, MALWARE_FAMILIES, TROJAN_DEMO_FILE, ZIP_BOMB_TYPE
from database.storage import list_scans, load_scan, local_scan_record, lookup_signature, prepare_store, published_zip_bomb, save_cape_result, save_scan
from core.upload_parts import UploadParts, read_part
from plugins.windows_demo_actions import WindowsDemoActions, WindowsDemoError
from scanners.windows.windows_vm_report import WINDOWS_DEMO_FILE
from scanners.archives.zip_labels import format_zip_member_detail, zip_member_location

logger = logging.getLogger(__name__)
APP_TITLE = "Kiểm tra tệp virus"
QUICK_SAMPLES = {
    "Tệp lành": ("hello.exe", "Tệp này chỉ in một dòng chữ."),
    "Tệp có dấu hiệu cần xem thêm": (SAMPLE_NAME, "Xem AI giải thích vì sao một tệp lành vẫn có thể được nhắc kiểm tra thêm."),
    "Thử cảnh báo của bộ quét": ("eicar.com.txt", "Mẫu EICAR lành dùng để kiểm tra bộ quét có cảnh báo đúng."),
    "Cảnh báo Trojan mô phỏng": (TROJAN_DEMO_FILE, "Tệp lành được gắn nhãn Trojan để minh họa kết quả."),
}
MORE_SAMPLES = {
    **{label: sample for label, sample in QUICK_SAMPLES.items() if sample[0] != "eicar.com.txt"},
    "Đọc kích thước màn hình": ("entry_import_demo.exe", "Xem web nhận ra chức năng này."),
    "Xem hành vi trong môi trường mô phỏng": (DEMO_FILE, "Xem mẫu lành ghi một thông điệp."),
    "Xem lượt chạy Windows đã lưu": (WINDOWS_DEMO_FILE, "Xem tệp và thông điệp mà mẫu lành đã tạo."),
    **{
        f"Thử nhãn {family}": (filename, "Tệp lành chỉ in một dòng chữ.")
        for family, (filename, _) in FAMILY_DEMOS.items()
    },
}
LOCAL_TIME = timezone(timedelta(hours=7))
FILENAME_ESCAPES = str.maketrans({character: f"\\{character}" for character in string.punctuation})
UPLOAD = st.components.v2.component(
    "large_upload",
    html=f"""<div data-large-upload role="group" aria-label="Tải tệp để quét">
        <input type="file" hidden>
        <div class="buttons">
            <button type="button" data-select>Chọn tệp</button>
            <button type="button" data-retry hidden>Tải tiếp</button>
            <button type="button" data-cancel hidden>Hủy tải</button>
            <button type="button" data-clear hidden>Bỏ tệp</button>
        </div>
        <p class="limit">Kéo thả một tệp vào đây · Tối đa {MAX_UPLOAD_MB} MB</p>
        <progress aria-label="Tiến độ tải tệp" hidden></progress>
        <p role="status"></p>
    </div>""",
    css="""[data-large-upload] {
            --upload-accent: var(--st-primary-color, #126b5b);
            min-width: 0; padding: 1rem; border: 1px dashed #86b5a3;
            border-radius: .85rem; background: #edf7f2; color: #1a3029; font: inherit;
        }
        [data-dragging] { border-color: var(--upload-accent); background: #dff1e9; }
        .buttons { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
        button {
            min-height: 2.75rem; padding: .5rem .95rem; border: 1px solid var(--upload-accent);
            border-radius: .65rem; background: #fff; color: #174a3e;
            font: inherit; font-weight: 650; cursor: pointer;
        }
        [data-select] { background: var(--upload-accent); color: white; }
        [data-select]:hover:not(:disabled) { background: #0d5649; }
        button:focus-visible { outline: 2px solid var(--upload-accent); outline-offset: 2px; }
        button:disabled { opacity: .65; cursor: default; }
        progress { width: 100%; margin-top: .6rem; accent-color: var(--upload-accent); }
        p { margin: .55rem 0 0; font-size: .875rem; overflow-wrap: anywhere; }
        .limit { color: #4a6259; }
        p:empty { display: none; }
        [hidden] { display: none !important; }""",
    js=(ASSETS_DIR / "large_upload.js").read_text(encoding="utf-8"),
)


def configured_key(name):
    key = os.environ.get(name, "").strip()
    if key:
        return key
    try:
        return str(st.secrets.get(name, "") or "").strip()
    except FileNotFoundError:
        return ""


def clear_result():
    st.session_state.pop("scan_result", None)
    st.session_state.pop("scan_id", None)
    st.session_state.pop("sample_review", None)
    st.session_state.pop("sample_review_notice", None)


def receive_large_part():
    packet = st.session_state["large_uploader"].get("part")
    if not isinstance(packet, dict):
        return
    receipt = st.session_state.get("large_receipt", {})
    staged = st.session_state.get("large_staging")
    upload_id = packet.get("id")
    if receipt.get("id") == upload_id and receipt.get("phase") in {"canceled", "scanning", "done", "error"}:
        return
    try:
        upload_id, size, offset = read_part(packet)
        if staged is None or staged.id != upload_id:
            if offset != 0:
                raise ValueError("Phiên tải đã hết. Hãy chọn lại tệp để tải từ đầu.")
            if staged is not None:
                staged.close()
            staged = UploadParts(upload_id, size, packet.get("name"))
            st.session_state["large_staging"] = staged
            clear_result()
        staged.append(packet, size, offset)
    except (OSError, ValueError) as error:
        message = str(error) if isinstance(error, ValueError) else "Web chưa lưu được phần tải. Hãy thử lại."
        if staged is not None and staged.id == upload_id:
            st.session_state.pop("large_staging", None)
            staged.close()
        if isinstance(upload_id, str):
            st.session_state["large_receipt"] = {"id": upload_id[:32], "phase": "error", "message": message}
        return
    phase = "scanning" if staged.received == staged.size else "receiving"
    st.session_state["large_receipt"] = {"id": staged.id, "received": staged.received, "phase": phase}


def cancel_large_upload():
    upload_id = st.session_state["large_uploader"].get("cancel")
    if not isinstance(upload_id, str) or not re.fullmatch(r"[a-f0-9]{32}", upload_id):
        return
    receipt = st.session_state.get("large_receipt", {})
    staged = st.session_state.get("large_staging")
    if receipt.get("id") == upload_id and receipt.get("phase") == "scanning":
        return
    if receipt.get("id") == upload_id and receipt.get("phase") == "done":
        if (saved := st.session_state.get("scan_result")) and saved[1].get("sha256") == receipt.get("sha256"):
            clear_result()
    if staged is not None:
        if staged.id != upload_id:
            return
        st.session_state.pop("large_staging").close()
    st.session_state["large_receipt"] = {"id": upload_id, "phase": "canceled"}


def scan_options():
    return {"api_key": configured_key("GROQ_API_KEY"), "ollama_url": os.environ.get("PE_OLLAMA_URL", "")}


def run_scan(data, filename, visitor):
    clear_result()
    with st.spinner("Đang quét tệp…", show_time=True):
        options = scan_options()
        if isinstance(data, UploadParts):
            result = scan_staged_file(
                data.path, data.size, data.digest.hexdigest(), data.looks_like_pe,
                filename=filename, cape_config=CapeConfig.from_settings(configured_key), **options,
            )
        else:
            result = check_upload(data, filename=filename, **options)
    remember_scan(filename, result, visitor)


def remember_scan(filename, result, visitor):
    st.session_state["scan_result"] = (filename, result)
    try:
        st.session_state["scan_id"] = save_scan(visitor, filename, result)
    except (sqlite3.Error, OSError):
        st.warning("Chưa lưu được vào lịch sử. Bạn vẫn có thể tải kết quả.")


@st.fragment(run_every="1s")
def poll_sample_review(visitor):
    review = st.session_state["sample_review"]
    if review.future.done():
        st.session_state.pop("sample_review")
        try:
            result = review.future.result()
        except Exception:
            logger.exception("Demo sample review failed")
            st.session_state["sample_review_notice"] = "Chưa kiểm tra được tệp mẫu. Hãy thử lại."
        else:
            remember_scan(SAMPLE_NAME, result, visitor)
        st.rerun()
    elif monotonic() >= st.session_state["sample_view_deadline"]:
        logger.warning("Demo sample still running after %.1fs: %s", review.elapsed(), review.step)
        st.session_state["sample_review_notice"] = f"Tệp mẫu xử lý lâu hơn dự kiến. Bước gần nhất: {review.step}"
        st.rerun()
    else:
        st.info(f"{review.step} · {int(review.elapsed())} giây")


def plain_text(text):
    # Simplify wording from the model and older saved reports without changing the evidence.
    replacements = {
        "Đã xem thấy vùng trong tệp": "Web thấy một phần của tệp",
        "Có vùng trong tệp": "Một phần của tệp",
        "cho phép ghi": "cho phép sửa nội dung",
        "cho phép thực thi": "cho phép chạy nội dung như lệnh",
        "Chưa quan sát vùng có quyền sửa và chạy có thực sự bị sửa rồi được dùng để chạy lệnh hay không.": (
            "Chưa biết khi tệp chạy, phần này có thực sự bị sửa rồi chạy như lệnh hay không."
        ),
        "Chưa có dấu hiệu nào bật cảnh báo trong phần cấu trúc đã đọc.": "Web chưa thấy dấu hiệu đáng ngờ trong phần đã kiểm tra.",
        "Tệp này không phải tệp thực thi Windows (PE) hợp lệ.": "Web không đọc được tệp này như một chương trình Windows. Hãy chọn tệp .exe khác.",
        "Không truy vấn được kho chữ ký SQLite.": "Chưa mở được danh sách tệp đã biết. Hãy thử lại sau.",
    }
    for original, simple in replacements.items():
        text = text.replace(original, simple)
    return text


def render_catalog_types(categories):
    labels = " · ".join(MALWARE_TYPE_LABELS[category] for category in categories if category in MALWARE_TYPE_LABELS)
    if labels:
        st.text(f"Loại theo SHA-256 — {labels}")


def render_explanation(result, *, scan_level=None):
    report = result.get("report") or {}
    zip_index = report.get("zip_member_index")
    apk = result.get("apk") or {}
    if not report:
        st.caption(result.get("report_notice") or "Chưa có nhận định từ AI cho lần kiểm tra này.")
    elif report.get("verdict") in VERDICT_LABELS:
        verdict = report["verdict"]
        label = VERDICT_LABELS[verdict]
        if verdict == "inconclusive" and scan_level == "success":
            label = "Chưa có dấu hiệu bổ sung ngoài kết quả bộ quét."
        st.text(f"AI nhận định — {label}")
        if report.get("supporting_evidence") == "CAPE":
            st.caption("AI dựa vào báo cáo của máy ảo Windows cho đúng tệp này.")
        if verdict == "no_signs" and (apk.get("installation") or {}).get("source") and (explanation := report.get("explanation")):
            st.text(plain_text(explanation))
    if zip_index:
        member = result["zip_members"][zip_index - 1]
        st.text(f"Tệp AI đề nghị kiểm tra — {member['name']} ({zip_member_location(result, zip_index)})")
    catalog_types = signature_categories(result.get("signature") or {}) or report.get("malware_types")
    category = report.get("malware_type")
    if catalog_types:
        render_catalog_types(catalog_types)
    elif category and category != "unknown" and category in MALWARE_TYPE_LABELS:
        st.text(f"Loại được nhận diện — {MALWARE_TYPE_LABELS[category]}")
    capability = report.get("capability") or apk.get("capability") or (result.get("python") or {}).get("capability") or occt_purpose(result)
    if capability:
        st.markdown("**Tệp có thể làm gì?**")
        st.text(plain_text(capability))
    if trace := (result.get("python") or {}).get("password_trace"):
        st.markdown("**Mật khẩu có thể được gửi đi đâu?**")
        if flows := trace["flows"]:
            for flow in flows:
                st.text(password_flow_note(flow))
        else:
            st.text("Đã thấy chỗ nhập mật khẩu. Chưa lần ra lời gọi gửi mật khẩu trong phần mã nhận diện được.")
        if trace["limited"]:
            st.caption("Một số nhánh hoặc lời gọi chưa lần được.")
    st.markdown("**Web đã ghi nhận gì?**")
    rows = review_evidence(result) or [("Lượt kiểm tra", "Chưa có bằng chứng đủ rõ để tóm tắt.")]
    for source, detail in rows:
        detail = format_zip_member_detail(result, zip_index, detail)
        st.text(f"{source} — {plain_text(detail)}")
    yara = result.get("yara") or {}
    if scan_level == "success" and yara.get("status") == (yara.get("forge") or {}).get("status") == "undetected":
        st.text("YARA và Forge Core — Đã quét và chưa khớp quy tắc nào.")
    if installer_context := report.get("installer_context"):
        st.markdown("**Vì sao có cảnh báo?**")
        st.text(plain_text(installer_context))
    if run := result.get("android_run"):
        st.text(f"Lúc mới mở — {run['startup']}")
        st.text(f"Lúc bấm INJECTOR — {run['injector']}")
    st.markdown("**Giới hạn của lượt quét**" if scan_level == "success" else "**Còn thiếu gì?**")
    st.text(review_gap(result))


def render_details(filename, result):
    render_check_table(result)
    if calls := (result.get("python") or {}).get("observations"):
        st.markdown("**Lời gọi tìm thấy trong mã Python**")
        for call in calls:
            st.text(f"Dòng {call['line']} · {call['api']} · Có thể {call['description']}.")
    if flows := ((result.get("python") or {}).get("password_trace") or {}).get("flows"):
        st.markdown("**Đường truyền dữ liệu mật khẩu trong mã**")
        for flow in flows:
            st.text(password_flow_note(flow))
            if flow["request_line"] != flow["send_line"]:
                st.caption(f"Tạo yêu cầu ở dòng {flow['request_line']}.")
    if timings := result.get("timing_seconds"):
        parallel_apk = result.get("apk_startup_parallel")
        parallel_exe = result.get("exe_demo_parallel")
        labels = {
            "clamav": "ClamAV", "yara_sha256": "YARA và Forge Core", "android": "Đọc APK",
            "zip_android": "Đọc APK trong ZIP",
            "installer": "Tệp trong bộ cài", "ghidra": "Ghidra qua MCP", "python": "Đọc mã Python", "pdf": "Đọc hành động PDF",
            "cape": "Chờ CAPE", "llm": "AI", "total": "Tổng",
        }
        if "zip_members" in result:
            labels["yara_sha256"] += " và đối chiếu tệp trong ZIP"
        antivirus = result.get("antivirus") or {}
        if antivirus.get("cached"):
            labels["clamav"] = "Tra kết quả ClamAV"
        elif antivirus.get("runner"):
            labels["clamav"] = "Quét mới bằng ClamAV"
            if parallel_apk:
                st.caption("Chữ ký ClamAV, phần đọc APK và lời giải thích được chuẩn bị song song. ClamAV quét mới tệp.")
            elif preload_wait := timings.get("clamav_preload_wait"):
                st.caption(f"ClamAV bắt đầu nạp chữ ký khi mở web. Lượt này chờ nạp thêm {preload_wait:.1f} giây.")
            elif antivirus.get("runner") == "clamd":
                state = "Bộ chữ ký đã nạp sẵn" if antivirus.get("engine_reused") else "Đã nạp bộ chữ ký cho lượt này"
                st.caption(f"{state}. ClamAV đã đọc lại tệp và không dùng bộ nhớ kết quả.")
        st.caption(
            "Thời gian xử lý trên máy chủ. Một số bước chạy song song."
            if parallel_apk or parallel_exe else "Thời gian xử lý trên máy chủ"
        )
        if parallel_exe:
            st.caption("ClamAV và Ghidra qua MCP xử lý song song tệp mẫu.")
        st.text(" · ".join(f"{labels[key]} {timings[key]:.1f} giây" for key in labels if key in timings))
    if run := result.get("android_run"):
        observed_at = datetime.fromisoformat(run["observed_at"]).astimezone(LOCAL_TIME)
        st.caption(f"Nhật ký thử đúng SHA-256 · {run['environment']} · {observed_at:%H:%M %d/%m/%Y} (giờ Việt Nam)")
        st.text(run["implementation"])
    if (apk := result.get("apk")) and (apk.get("package") or apk.get("exec_calls") or apk.get("native_files")):
        st.markdown("**Quyền và mã Android**")
        if package := apk.get("package"):
            st.text(f"Tên gói — {package}")
        if installation := apk.get("installation"):
            st.text(installation["detail"])
            if source := installation.get("source"):
                st.markdown(f"[Trang phát hành dùng để đối chiếu]({source})")
        if groups := apk.get("permission_groups"):
            st.text(f"Nhóm quyền — {', '.join(groups)}")
        if permissions := apk.get("permissions"):
            st.text("Quyền khai báo\n" + "\n".join(permissions))
        if references := apk.get("references"):
            st.text("Tham chiếu hàm tìm thấy trong DEX\n" + "\n".join(references))
        st.caption("Quyền khai báo và tham chiếu hàm chỉ mô tả chức năng có thể có khi chạy.")
        if native_files := apk.get("native_files"):
            st.markdown("**Thư viện mã gốc Android**")
            for library in native_files:
                st.text(f"{library['index']}. {library['name']}")
                if imports := library["imports"]:
                    st.text("Hàm cần chú ý — " + ", ".join(imports))
                for detail in library["findings"]:
                    st.text(detail)
        if sensitive_calls := apk.get("sensitive_calls"):
            st.markdown("**Lời gọi nhạy cảm đã xác định trong mã DEX**")
            for api, sites in sorted(sensitive_calls.items()):
                for site in sites:
                    st.text(f"{api} — {site['dex']} · {site['class']}.{site['method']}() · {site['offset']}")
            st.caption("Các vị trí này có lệnh gọi trong mã. Việc lệnh thực sự chạy cần bằng chứng từ lần chạy.")
        if exec_summary := apk.get("exec_summary"):
            st.markdown("**Vị trí gọi Runtime.exec**")
            st.text(exec_summary)
            for site in apk.get("exec_calls", []):
                st.text(f"{site['dex']} · {site['class']}.{site['method']}() · vị trí {site['offset']} trong hàm")
                if command := site.get("command"):
                    st.text(f"Lệnh trong mã — {command}")
                elif site["kind"] == "unclassified":
                    st.text("Đọc được đối số cố định. Chưa xác định được tác dụng của lệnh.")
                else:
                    st.text("Chưa khôi phục được lệnh từ mã.")
                if example := site.get("example"):
                    st.text(f"Theo tên gói khai báo — {example}")
                if site.get("obfuscated"):
                    st.caption("Đoạn đầu của lệnh được khôi phục từ chuỗi che giấu trong APK.")
                if activation := site.get("activation"):
                    button = activation.get("button")
                    st.text(f"Kích hoạt — Bấm nút {button}" if button else "Kích hoạt — Mã nối với một sự kiện bấm nút.")
                    if activation.get("reset_message"):
                        st.text("Hộp thoại báo trước rằng thao tác này sẽ xóa dữ liệu ứng dụng.")
                    if (delay := activation.get("delay_ms")) is not None:
                        st.text(f"Thời gian hẹn chạy — {delay / 1000:g} giây sau khi bấm.")
                    event_names = {"click": "Đăng ký nút", "timer": "Hẹn giờ", "ui_thread": "Chuyển sang luồng giao diện",
                                   "handler": "Đưa vào hàng đợi", "direct": "Gọi trực tiếp"}
                    for step in activation["chain"]:
                        st.text(f"{event_names[step['event']]} — {step['class']}.{step['method']}()")
    release = result.get("winget") or {}
    if release.get("status") == "matched":
        st.link_button("Xem nguồn đối chiếu WinGet", release["source"])
    if occt_purpose(result):
        st.link_button("Xem chức năng OCCT từ OCBASE", OCCT_DOCS)
    if result["bits"]:
        st.caption(f"Tệp Windows · {result['bits']}-bit · {result['size']:,} byte")
    else:
        st.caption(f"Kích thước tệp · {result['size']:,} byte")
    st.caption("Dấu vân tay của tệp (SHA-256)")
    st.code(result["sha256"], language=None, wrap_lines=True)
    if result["bits"]:
        st.write(f"Chương trình bắt đầu tại `{result['entry']}` (RVA).")
        if result.get("pe_state") == "headers":
            st.caption(f"{result['section_count']} vùng trong tệp · Chưa đọc bảng hàm Windows")
        else:
            st.caption(f"{result['section_count']} vùng trong tệp · {result['import_count']} chức năng được khai báo")
    if antivirus := result.get("antivirus"):
        if antivirus.get("pua_enabled"):
            st.caption("ClamAV kiểm tra thêm dấu hiệu ứng dụng có thể không mong muốn (PUA).")
        if antivirus["signature"]:
            st.text(f"Tên nhận diện ClamAV — {antivirus['signature']}")
        if scanned := antivirus.get("data_scanned"):
            st.caption(f"Dung lượng ClamAV báo đã quét · {scanned}")
        if limit_seconds := antivirus.get("time_limit_seconds"):
            st.caption(f"Giới hạn thời gian quét của ClamAV · {limit_seconds // 60} phút")
        if limit_items := antivirus.get("file_count_limit"):
            st.caption(f"Giới hạn số mục ClamAV kiểm tra · {limit_items:,}".replace(",", "."))
        if antivirus["database_checked_at"]:
            checked = datetime.fromisoformat(antivirus["database_checked_at"]).astimezone(LOCAL_TIME)
            st.caption(f"Dữ liệu ClamAV được kiểm tra lần cuối lúc {checked:%H:%M %d/%m/%Y} (giờ Việt Nam).")
        if antivirus.get("cached") and (scanned_at := antivirus.get("scanned_at")):
            scanned = datetime.fromisoformat(scanned_at).astimezone(LOCAL_TIME)
            st.caption(f"Kết quả ClamAV lấy từ lượt quét lúc {scanned:%H:%M:%S %d/%m/%Y} (giờ Việt Nam).")
    if signature := result["signature"]:
        st.text(f"Mã trong danh sách — {signature['label']}")
    if members := (result.get("installer") or {}).get("members"):
        st.caption("Tệp bên trong bộ cài")
        entries = []
        for member in members:
            signature = member.get("signature")
            entries.append({
                "Tệp": member["name"], "Byte": member["size"],
                "YARA": ", ".join(member["yara"]) or "Chưa khớp" if "yara" in member else "Chưa quét",
                "Forge Core": ", ".join(member["forge"]) or "Chưa khớp" if "forge" in member else "Chưa quét",
                "SHA-256": signature["label"] if signature else "Chưa khớp" if "signature" in member else "Chưa đối chiếu",
                "Ghi nhận": member.get("note", ""),
            })
        st.dataframe(entries, hide_index=True)
    if members := result.get("zip_members"):
        st.caption("Dấu vân tay của từng tệp đọc được trong ZIP")
        batch = {entry["member_index"]: entry for entry in result.get("zip_ghidra", [])}
        apk_batch = result.get("zip_apk") or {}
        apk_files = {entry["member_index"]: entry["apk"] for entry in apk_batch.get("files", [])}
        entries = []
        for index, member in enumerate(members, 1):
            if signature := member.get("signature"):
                match = f"Mẫu lành kiểm thử · {signature['label']}" if signature["simulated"] else signature["family"]
            else:
                checked = member.get("hash_checked", not result.get("zip_hash_failed", False))
                match = "Chưa khớp" if checked else "Chưa đối chiếu được"
            row = {"Tệp": member["name"], "SHA-256": member["sha256"], "Đối chiếu": match}
            if batch:
                analysis = batch.get(index)
                if analysis and analysis.get("reused_from_member_index"):
                    row["Ghidra"] = "Dùng kết quả của tệp trùng nội dung"
                elif analysis:
                    row["Ghidra"] = "Có dấu hiệu" if analysis.get("indicators") else CHECK_LABELS[analysis["status"]]
                else:
                    row["Ghidra"] = "Chưa tới lượt" if member.get("windows_pe") else "Không áp dụng"
            if apk_batch:
                if analysis := apk_files.get(index):
                    row["Đọc APK"] = CHECK_LABELS[analysis["status"]]
                else:
                    row["Đọc APK"] = "Chưa tới lượt" if member.get("android_apk") else "Không áp dụng"
            entries.append(row)
        st.dataframe(entries, hide_index=True)
        if batch:
            st.caption("Ghidra được gọi qua MCP bằng `analyze_uploaded_zip_pe`.")
            for index, entry in batch.items():
                member = members[index - 1]
                if source := entry.get("reused_from_member_index"):
                    state = f"Dùng kết quả của {members[source - 1]['name']} vì trùng SHA-256"
                else:
                    state = "Có dấu hiệu đáng ngờ" if entry.get("indicators") else CHECK_LABELS[entry["status"]]
                st.text(f"Tệp thứ {index} · {member['name']} — {state}")
        for index, analysis in apk_files.items():
            st.text(f"{zip_member_location(result, index)} · {members[index - 1]['name']} — {analysis['detail']}")
            if installation := analysis.get("installation"):
                st.text(installation["detail"])
    if member := result.get("ghidra_member"):
        st.text(f"Tệp Windows chuyển cho Ghidra qua MCP — {member['name']}")
    if ghidra := result["ghidra"]:
        st.caption("Ghidra được gọi qua MCP bằng `analyze_uploaded_pe`.")
        if ghidra.get("function"):
            st.text(f"Phần mã được xem — {ghidra['function']} ({ghidra['address']})")
        if ghidra.get("calls"):
            st.text("Các hàm được gọi trực tiếp — " + ", ".join(ghidra["calls"]))
        if "external_calls" in ghidra:
            count = len(ghidra["external_calls"])
            st.caption(f"Đã dò các hàm liên quan, ghi nhận {count} hàm thư viện được gọi trong phần mã đã đọc.")
        if sites := list(import_call_sites(ghidra)):
            st.caption("Vị trí gọi hàm Windows tìm được khi đọc mã")
            st.dataframe([
                {"Hàm Windows": CANONICAL_NAMES.get(api, api), "Vị trí gọi": address, "Hàm chứa lời gọi": caller}
                for api, caller, address in sites
            ], hide_index=True)
        if ghidra.get("import_call_search_limited"):
            st.caption("Tìm vị trí gọi hàm Windows mới được một phần.")
    elif result["ghidra_notice"]:
        st.caption(result["ghidra_notice"])
    if report := result["report"]:
        st.caption(f"Mô hình AI · {report['model']}")
        if index := report.get("zip_member_index"):
            st.text(f"Tệp gắn với bằng chứng AI — {result['zip_members'][index - 1]['name']}")
        cited = set(report["evidence_ids"])
        for item in result["evidence"]:
            if item["id"] in cited and (index := item.get("installer_member_index")):
                st.text(f"Tệp trong bộ cài gắn với bằng chứng AI — {result['installer']['members'][index - 1]['name']}")
        if simulated := report.get("simulated_type"):
            st.text(f"Loại mô phỏng — {MALWARE_TYPE_LABELS[simulated]}")
        elif (
            not report.get("malware_types") and report.get("malware_type") in MALWARE_TYPE_LABELS
            and report["malware_type"] != "unknown"
        ):
            st.text(f"Loại nghi ngờ — {MALWARE_TYPE_LABELS[report['malware_type']]}")
        st.text("Mã bằng chứng — " + ", ".join(report["evidence_ids"]))
        if capability_source := report.get("capability_evidence"):
            st.text(f"Căn cứ về chức năng — {capability_source}")
        primary_source = report.get("supporting_evidence") or ""
        explanation = report.get("explanation")
        if primary_source.startswith("FLAG") or (result.get("antivirus") or {}).get("status") == "pua":
            explanation = report.get("assessment")
        if explanation := explanation or report.get("assessment"):
            st.text(plain_text(format_zip_member_detail(result, report.get("zip_member_index"), explanation)))
        if static_assessment := report.get("static_assessment"):
            st.text(plain_text(static_assessment))
        if limit := report.get("missing_information"):
            st.caption("Giới hạn của lượt kiểm tra")
            st.text(plain_text(limit))
    elif result["report_notice"]:
        st.caption("AI chưa trả được phần giải thích.")
    for item in result["evidence"]:
        detail = format_zip_member_detail(result, item.get("zip_member_index"), item["detail"])
        st.text(f"{item['label']} — {detail}")
    if result["imports"]:
        st.dataframe(result["imports"], hide_index=True, column_config={"Hàm được khai báo": "Chức năng được khai báo"})
    st.download_button(
        "Tải bản sao kết quả (.json)", json.dumps({"file": filename, **result}, ensure_ascii=False, indent=2),
        file_name="ket-qua-kiem-tra.json", mime="application/json", icon=":material/download:",
    )


def render_check_table(result):
    rows = scan_rows(result)
    if result.get("antivirus", {}).get("status") == "skipped":
        rows.sort(key=lambda row: row["source"] != "Chữ ký SHA-256")
    flagged = sum(row["status"] in {"detected", "suspicious"} for row in rows)
    limited = len(coverage_notes(result, rows=rows))
    body = "".join(
        f'<tr><th scope="row">{escape(row["source"])}</th>'
        f'<td><span class="scan-tag scan-{row["status"]}">{escape(CHECK_LABELS[row["status"]])}</span></td>'
        f'<td>{escape(row["detail"])}</td></tr>'
        for row in rows
    )
    st.caption("Các bước kiểm tra của web")
    st.html(f'<div class="scan-overview"><strong>Bước có cảnh báo <span>{flagged}</span></strong>'
            f'<strong>Bước còn thiếu dữ liệu <span>{limited}</span></strong></div>'
            '<div class="scan-table-wrap"><table class="scan-results-table" aria-label="Kết quả từng bước kiểm tra">'
            '<thead><tr><th scope="col">Nguồn</th><th scope="col">Trạng thái</th><th scope="col">Ghi nhận</th>'
            f'</tr></thead><tbody>{body}</tbody></table></div>')


def render_sandbox(result):
    sandbox = result.get("sandbox")
    if not sandbox:
        return
    st.markdown("**Hành vi khi chạy mẫu**")
    st.write(sandbox["detail"])
    if sandbox.get("kind") == "demo":
        st.caption("Nguồn · Bộ giả lập x64 của web.")
    elif run_url := sandbox.get("run_url"):
        st.link_button("Xem lần chạy trên máy ảo Windows", run_url)


@st.fragment(run_every=f"{POLL_SECONDS}s")
def poll_cape(filename, result, scan_id):
    pending = result["cape"]
    st.caption(pending["detail"])
    if time() - pending["submitted"] < POLL_SECONDS:
        return
    with st.spinner("Đang kiểm tra báo cáo máy ảo và cập nhật nhận định…"):
        updated = finish_cape_scan(result, CapeConfig.from_settings(configured_key), **scan_options())
    if updated is result:
        return
    visitor = st.session_state["visitor"]
    try:
        if scan_id is not None and not save_cape_result(visitor, scan_id, updated):
            if saved := load_scan(visitor, scan_id):
                updated = saved[1]
    except (sqlite3.Error, OSError):
        st.session_state["recent_scan_notice"] = "Chưa lưu được kết quả hành vi. Bạn có thể tải bản sao bên dưới."
        st.session_state["scan_id"] = scan_id
        st.session_state["scan_result"] = (filename, updated)
        st.session_state["return_to_scan"] = True
        st.rerun()
    if st.session_state.get("scan_id") == scan_id:
        st.session_state["scan_result"] = (filename, updated)
    st.rerun()


def render_result(filename, result, scan_id=None):
    result = local_scan_record(result)
    level, title, reason = detection_answer(result)
    with st.container(border=True, key="result_card", gap="small"):
        st.text(filename)
        with st.container(key="result_summary", gap="small"):
            alerts = {"success": st.success, "info": st.info, "warning": st.warning, "error": st.error}
            if result["status"] != "unavailable":
                st.caption("Phát hiện mã độc trong lượt quét này?" if title == "Không" else "Kết quả kiểm tra")
            alerts[level](title)
            if reason:
                st.text(plain_text(reason))
        if cape := result.get("cape"):
            if cape["status"] == "pending":
                poll_cape(filename, result, scan_id)
            elif cape["status"] not in {"completed", "suspicious"}:
                st.caption(cape["detail"])
        if result["status"] != "unavailable":
            with st.expander("Xem AI và bằng chứng"), st.container(key="explanation_card", gap="small"):
                render_explanation(result, scan_level=level)
            with st.expander("Chi tiết kỹ thuật"):
                if (signature := result["signature"]) and not signature["simulated"] and signature["source"]:
                    st.link_button("Đọc cảnh báo gốc", signature["source"])
                render_sandbox(result)
                render_details(filename, result)


def choose_sample(samples, key, *, extras=False):
    selected_label = st.selectbox("Chọn tệp mẫu", list(samples), key=f"{key}_choice")
    filename, hint = samples[selected_label]
    st.caption(hint)
    selected = st.button("Quét mẫu", key=f"{key}_scan", type="secondary" if extras else "primary", width="stretch")
    if extras:
        st.download_button(
            "Tải tệp mẫu", (SAMPLES_DIR / filename).read_bytes(),
            file_name=filename, mime="application/octet-stream",
            on_click="ignore", key=f"{key}_download", width="stretch",
        )
    return filename if selected else None


@st.cache_resource
def windows_actions_client(token):
    return WindowsDemoActions(token)


@st.fragment(run_every="5s")
def poll_windows_demo(client):
    demo = st.session_state["windows_demo"]
    if monotonic() >= demo["deadline"]:
        demo["error"] = "Chưa nhận được báo cáo trong vòng 6 phút. Có thể kiểm tra lượt chạy trên GitHub Actions."
    else:
        try:
            demo["sandbox"] = client.report(demo["id"])
        except WindowsDemoError as error:
            demo["error"] = str(error)
        except OSError:
            st.caption("Kết nối GitHub chậm. Web sẽ tiếp tục kiểm tra.")
    if demo.get("sandbox") or demo.get("error"):
        st.rerun()
    st.info(f"Đang chờ máy ảo Windows trả kết quả · Lượt {demo['id']}")


def render_windows_demo():
    token = configured_key("GITHUB_WINDOWS_DEMO_TOKEN")
    demo = st.session_state.get("windows_demo")
    active = bool(demo and not demo.get("sandbox") and not demo.get("error"))
    started = st.button("Chạy mẫu trên Windows", key="windows_demo_start", disabled=not token or active)
    st.caption("Chạy một mẫu lành có sẵn trên GitHub Actions và xem AI giải thích hành vi.")
    if not token:
        st.caption("Web chưa kết nối quyền chạy GitHub Actions.")
        return
    client = windows_actions_client(token)
    if started:
        try:
            run_id = client.dispatch()
        except WindowsDemoError as error:
            st.warning(str(error))
        except OSError:
            st.warning("Kết nối GitHub bị gián đoạn. Web chưa xác nhận được yêu cầu chạy mẫu.")
        else:
            st.session_state["windows_demo"] = {"id": run_id, "deadline": monotonic() + 360}
            st.rerun()
    if not demo:
        return
    if active:
        poll_windows_demo(client)
        return
    if demo.get("error"):
        st.warning(demo["error"])
        return
    sandbox = demo["sandbox"]
    observed_at = datetime.fromisoformat(sandbox["observed_at"]).astimezone(LOCAL_TIME)
    st.success(f"Đã chạy trên Windows · Lượt {demo['id']} · {observed_at:%H:%M:%S %d/%m/%Y} (giờ Việt Nam)")
    st.write(sandbox["detail"])
    st.link_button("Xem nhật ký GitHub Actions", sandbox["run_url"])
    if "review" not in demo:
        with st.spinner("AI đang giải thích hành vi vừa ghi nhận…"):
            demo["review"], demo["review_notice"] = generate_report(
                {"sandbox": sandbox, "antivirus": {"status": "not_run"}, "signature": None, "evidence": []},
                configured_key("GROQ_API_KEY"), os.environ.get("PE_OLLAMA_URL", ""),
            )
    if review := demo["review"]:
        st.markdown("**AI giải thích kết quả**")
        st.text(plain_text(review["assessment"]))
        st.caption(f"{review['model']} · Bằng chứng từ lượt chạy {demo['id']}")
    else:
        st.caption(demo["review_notice"])


def render_published_lookup():
    public_family = st.selectbox("Chọn tên mã độc", list(MALWARE_FAMILIES))
    if not st.button("Xem thông tin mẫu đã biết"):
        return
    try:
        info = MALWARE_FAMILIES[public_family]
        entry = published_zip_bomb(info.hashes[0])
        if entry is None:
            prepare_store()
            entry = lookup_signature(info.hashes[0])
        if entry:
            st.success(f"Có trong danh sách đã công bố · {entry['family']}")
            if entry["type"] == ZIP_BOMB_TYPE:
                st.caption("Ca thử này dùng dấu vân tay đã công bố.")
                result = known_zip_bomb_result(entry)
                render_check_table(result)
                with st.spinner("AI đang giải thích kết quả đối chiếu…"):
                    result["report"], result["report_notice"] = generate_report(
                        result, configured_key("GROQ_API_KEY"), os.environ.get("PE_OLLAMA_URL", ""),
                    )
                render_explanation(result)
            else:
                render_catalog_types(signature_categories(entry))
                st.write(info.description)
                st.caption("Đã đối chiếu SHA-256 công khai của mẫu.")
            if source := entry["source"]:
                st.link_button("Đọc cảnh báo gốc", source)
        else:
            st.info("Chưa có trong danh sách")
    except (OSError, sqlite3.Error):
        st.error("Chưa mở được danh sách. Hãy thử lại sau.")


def render_scan(visitor):
    with st.container(border=True, key="upload_card", gap="small"):
        st.write("Chọn tệp để quét tự động.")
        if CapeConfig.from_settings(configured_key):
            st.caption("Khi máy ảo sẵn sàng, web gửi nguyên tệp EXE lạ đến CAPE của nhóm để quan sát hành vi.")
        UPLOAD(
            key="large_uploader",
            data={"maxSize": MAX_UPLOAD_BYTES, "partSize": UPLOAD_PART_BYTES, "receipt": st.session_state.get("large_receipt")},
            on_part_change=receive_large_part, on_cancel_change=cancel_large_upload,
        )

    results = st.container()
    with st.expander("Thử bằng tệp có sẵn", icon=":material/science:"):
        quick_scan = choose_sample(QUICK_SAMPLES, "quick")
        with st.popover("Thêm tùy chọn"):
            samples, windows, lookup = st.tabs(["Tải tệp mẫu", "Chạy trên Windows", "Tra mẫu đã biết"])
            with samples:
                more_scan = choose_sample(MORE_SAMPLES, "more", extras=True)
            with windows:
                render_windows_demo()
            with lookup:
                render_published_lookup()
    with results:
        staged = st.session_state.get("large_staging")
        if staged and staged.received == staged.size:
            st.session_state.pop("large_staging")
            try:
                run_scan(staged, staged.name, visitor)
            finally:
                staged.close()
                st.session_state["large_receipt"] = {
                    "id": staged.id, "received": staged.size, "phase": "done", "sha256": staged.digest.hexdigest(),
                }
            st.rerun()
        elif filename := quick_scan or more_scan:
            if filename == SAMPLE_NAME:
                clear_result()
                st.session_state["sample_review"] = start_sample_review(scan_options())
                st.session_state["sample_view_deadline"] = monotonic() + WAIT_SECONDS
            elif filename == "eicar.com.txt":
                clear_result()
                try:
                    run_scan(fetch_eicar(), filename, visitor)
                except (OSError, ValueError):
                    st.error("Chưa tải được mẫu kiểm thử. Hãy thử lại sau.")
            else:
                run_scan((SAMPLES_DIR / filename).read_bytes(), filename, visitor)
        if notice := st.session_state.pop("recent_scan_notice", None):
            st.warning(notice)
        if notice := st.session_state.get("sample_review_notice"):
            st.warning(notice)
            if "sample_review" in st.session_state and st.button("Xem lại trạng thái"):
                st.session_state.pop("sample_review_notice")
                st.session_state["sample_view_deadline"] = monotonic() + WAIT_SECONDS
                st.rerun()
        elif "sample_review" in st.session_state:
            poll_sample_review(visitor)
        if saved := st.session_state.get("scan_result"):
            render_result(*saved, scan_id=st.session_state.get("scan_id"))


def scan_time_label(row):
    scanned_at = datetime.fromisoformat(row["scanned_at"]).astimezone(LOCAL_TIME)
    return scanned_at.strftime("%H:%M · %d/%m/%Y")


def render_scan_guide():
    st.subheader("Web quét thế nào?", icon=":material/policy:", anchor=False)
    st.markdown(
        "**Quét tệp.** ClamAV và YARA tìm dấu hiệu mã độc trong nội dung.\n\n"
        "**Đọc thêm.** Ghidra xem mã Windows. Web cũng đọc quyền của APK và kiểm tra tệp bên trong ZIP.\n\n"
        "**Giải thích.** AI tóm tắt những gì tìm thấy và cho biết còn thiếu căn cứ gì."
    )
    if CapeConfig.from_settings(configured_key):
        st.caption("Khi CAPE ngoại tuyến, web vẫn quét tĩnh và AI giải thích kết quả.")
    else:
        st.caption("Web chỉ đọc tệp khi quét.")


def open_recent_scan(scan_id):
    try:
        if saved := load_scan(st.session_state["visitor"], scan_id):
            clear_result()
            st.session_state["scan_result"] = saved
            st.session_state["scan_id"] = scan_id
            return
    except (sqlite3.Error, OSError):
        pass
    st.session_state["recent_scan_notice"] = "Chưa mở lại được kết quả đã lưu."


def render_recent_scans(visitor):
    st.subheader("Tệp quét gần đây", icon=":material/history:", anchor=False)
    try:
        prepare_store()
        rows = list_scans(visitor)[:3]
    except (sqlite3.Error, OSError):
        st.caption("Chưa tải được danh sách. Hãy thử lại sau.")
        return
    if not rows:
        st.caption("Các tệp sẽ hiện ở đây sau lần quét đầu tiên.")
        return

    for row in rows:
        filename = " ".join(row["filename"].split()).translate(FILENAME_ESCAPES) or "Tệp chưa đặt tên"
        with st.container(gap=None):
            st.button(
                filename, key=f"recent_scan_{row['id']}", icon=":material/description:",
                width="stretch", on_click=open_recent_scan, args=(row["id"],),
            )
            st.caption(scan_time_label(row))


def render_history(visitor):
    st.subheader("Lần kiểm tra trước", icon=":material/history:", anchor=False)
    try:
        prepare_store()
        rows = list_scans(visitor)
    except (sqlite3.Error, OSError):
        st.error("Chưa mở được lịch sử. Hãy thử lại sau.")
        return
    if rows:
        options = {row["id"]: row for row in rows}
        selected = st.selectbox(
            "Chọn kết quả muốn xem lại", list(options),
            format_func=lambda key: f"{options[key]['filename']} · {scan_time_label(options[key])}",
        )
        try:
            if saved := load_scan(visitor, selected):
                render_result(*saved, scan_id=selected)
        except (sqlite3.Error, OSError):
            st.warning("Chưa mở được kết quả này.")
    else:
        st.info("Chưa có kết quả nào. Khi kiểm tra xong một tệp, kết quả sẽ hiện ở đây.")

    with st.expander("Mở lịch sử trên thiết bị khác"):
        st.caption("Sao chép mã riêng bên dưới để mở lại lịch sử. Có thể tải bản sao từng kết quả để lưu lâu hơn.")
        st.code(visitor, language=None, wrap_lines=True)
        with st.form("restore_history"):
            code = st.text_input("Dán mã lịch sử đã lưu", type="password")
            if st.form_submit_button("Mở lịch sử"):
                if not re.fullmatch(r"[0-9a-f]{48}", code.strip()):
                    st.error("Mã chưa đúng. Hãy sao chép toàn bộ mã đã lưu và thử lại.")
                else:
                    try:
                        if list_scans(code.strip()):
                            clear_result()
                            st.session_state["visitor"] = code.strip()
                            st.rerun()
                        st.warning("Không tìm thấy kết quả nào với mã này.")
                    except (sqlite3.Error, OSError):
                        st.error("Chưa mở được lịch sử.")


st.set_page_config(page_title=APP_TITLE, page_icon="🛡️", layout="wide")
if "visitor" not in st.session_state:
    st.session_state["visitor"] = secrets.token_hex(24)
    options = scan_options()
    prepare_demo_runtime(use_cpu_model=not (options["api_key"] or options["ollama_url"]))
st.html(ASSETS_DIR / "upload_ui.html", unsafe_allow_javascript=True)
visitor = st.session_state["visitor"]
with st.container(key="page_intro"):
    with st.container(key="app_brand", gap="small"):
        st.title(APP_TITLE, icon=":material/verified_user:", anchor=False)
    if st.session_state.pop("return_to_scan", False):
        st.session_state["page_view"] = "Kiểm tra tệp"
    view = st.segmented_control(
        "Chọn trang", ["Kiểm tra tệp", "Lịch sử"],
        default="Kiểm tra tệp", required=True, label_visibility="collapsed", width="stretch", key="page_view",
    )
if view == "Kiểm tra tệp":
    with st.container(key="scan_layout"):
        with st.container(key="scan_core"):
            render_scan(visitor)
        with st.container(border=True, key="scan_guide", gap="small"):
            render_scan_guide()
        with st.container(border=True, key="scan_recent", gap="small"):
            render_recent_scans(visitor)
else:
    with st.container(key="history_page"):
        render_history(visitor)
