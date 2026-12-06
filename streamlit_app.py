from datetime import datetime, timedelta, timezone
from html import escape
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import string
from time import monotonic

import streamlit as st

from antivirus import fetch_eicar
from behaviors import PLAIN_INDICATORS, warning_reasons
from llm_review import MALWARE_TYPE_LABELS, VERDICT_LABELS, is_trojan_demo
from release_provenance import WINGET_PACKAGES
from sandbox_demo import DEMO_FILE
from sandbox_report import ACTIONS, lookup_sandbox_report
from scan_limits import MAX_DIRECT_UPLOAD_MB, MAX_PE_ANALYSIS_MB, MAX_UPLOAD_BYTES, MAX_UPLOAD_MB, UPLOAD_PART_BYTES
from scan_outcomes import CHECK_LABELS, LIMITED_CHECKS, coverage_notes, scan_rows
from scan_service import check_upload, generate_report, known_zip_bomb_result, recommended_action, scan_staged_file
from signatures import FAMILY_DEMOS, MALWARE_FAMILIES, TROJAN_DEMO_FILE, TROJAN_DEMO_LABEL, ZIP_BOMB_TYPE
from storage import list_scans, load_scan, lookup_signature, prepare_store, published_zip_bomb, save_scan, update_scan_report
from upload_parts import UploadParts, read_part
from vendor_report import MAX_REPORT_BYTES, VENDOR_CATEGORIES, lookup_vendor_report, parse_vendor_report, vendor_findings
from windows_demo_actions import WindowsDemoActions, WindowsDemoError
from windows_vm_report import WINDOWS_DEMO_FILE

HERE = Path(__file__).resolve().parent
APP_TITLE = "Kiểm tra tệp virus"
QUICK_SAMPLES = {
    "Chưa thấy dấu hiệu": ("hello.exe", "Tệp chỉ in một dòng chữ."),
    "Cần kiểm tra thêm": ("demo_can_kiem_tra.exe", "Tệp lành có một dấu hiệu để thử phần cảnh báo và giải thích của AI."),
    "Chạy mẫu lành trong sandbox": (DEMO_FILE, "Xem tệp Windows lành ghi thông điệp vào bộ nhớ ảo và kết thúc."),
    "Xem báo cáo Windows đã lưu": (WINDOWS_DEMO_FILE, "Xem thông điệp và tệp mà mẫu đã tạo trong một lần chạy trước."),
}
MORE_SAMPLES = {
    "Chỉ đọc kích thước màn hình": ("entry_import_demo.exe", "Thử xem web đọc được chức năng này từ tệp."),
    "Trojan mô phỏng": (TROJAN_DEMO_FILE, "Tệp lành chỉ in một dòng chữ và có nhãn Trojan trong kho thử."),
    **{
        f"Thử nhãn {family}": (filename, "Tệp lành chỉ in một dòng chữ.")
        for family, (filename, _) in FAMILY_DEMOS.items()
    },
}
STATUS_LABELS = {"match": "Có trong danh sách", "no_match": "Chưa có trong danh sách", "unavailable": "Chưa kiểm tra được"}
LOCAL_TIME = timezone(timedelta(hours=7))
FILENAME_ESCAPES = str.maketrans({character: f"\\{character}" for character in string.punctuation})
LARGE_UPLOAD = st.components.v2.component(
    "large_upload",
    html="""<div data-large-upload>
        <input type="file" hidden>
        <div class="buttons">
            <button type="button" data-select>Chọn tệp lớn</button>
            <button type="button" data-retry hidden>Thử lại phần đang tải</button>
            <button type="button" data-cancel hidden>Hủy tải</button>
        </div>
        <progress aria-label="Tiến độ tải tệp" hidden></progress>
        <p role="status"></p>
    </div>""",
    css="""[data-large-upload] { font: inherit; }
        .buttons { display: flex; flex-wrap: wrap; gap: .5rem; }
        button { padding: .5rem .75rem; border: 1px solid var(--st-primary-color, #07865f);
            border-radius: .5rem; font: inherit; cursor: pointer; }
        [data-select] { background: var(--st-primary-color, #07865f); color: white; }
        button:disabled { opacity: .65; cursor: default; }
        progress { width: 100%; margin-top: .5rem; accent-color: var(--st-primary-color, #07865f); }
        p { margin: .25rem 0 0; font-size: .85rem; overflow-wrap: anywhere; }
        p:empty { display: none; }
        [hidden] { display: none !important; }""",
    js=(HERE / "large_upload.js").read_text(encoding="utf-8"),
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
    st.session_state.pop("recent_scan_notice", None)


def upload_changed():
    clear_result()
    st.session_state.pop("scanned_upload_id", None)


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
    if receipt.get("id") == upload_id and receipt.get("phase") in {"scanning", "done"}:
        return
    if staged is not None:
        if staged.id != upload_id:
            return
        st.session_state.pop("large_staging").close()
    st.session_state["large_receipt"] = {"id": upload_id, "phase": "canceled"}


def run_scan(data, filename, visitor):
    with st.status("Đang kiểm tra tệp…", expanded=True) as status:
        options = {
            "api_key": configured_key("GROQ_API_KEY"), "ollama_url": os.environ.get("PE_OLLAMA_URL", ""),
            "vt_api_key": configured_key("VIRUSTOTAL_API_KEY"), "progress": st.write,
        }
        if isinstance(data, UploadParts):
            result = scan_staged_file(data.path, data.size, data.digest.hexdigest(), data.looks_like_pe, **options)
        else:
            result = check_upload(data, **options)
        if result["status"] == "unavailable":
            status.update(label="Chưa kiểm tra được", state="error", expanded=False)
        elif result["antivirus"]["status"] == "skipped":
            status.update(label="Đã nhận diện ZIP bomb theo SHA-256", state="complete", expanded=False)
        elif result["antivirus"]["status"] in {"partial", "unavailable"}:
            status.update(label="Đã có kết quả một phần", state="error", expanded=False)
        else:
            status.update(label="Đã kiểm tra tệp", state="complete", expanded=False)
    st.session_state["scan_result"] = (filename, result)
    st.session_state["active_scan_id"] = None
    try:
        st.session_state["active_scan_id"] = save_scan(visitor, filename, result)
    except (sqlite3.Error, OSError):
        st.warning("Chưa lưu được lần kiểm tra này. Có thể tải bản sao trong mục Chi tiết kỹ thuật.")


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


def render_explanation(result, reasons, family):
    signature = result["signature"]
    report = result["report"]
    ai_review = report and "missing_information" in report
    verdict = report.get("verdict") if report else None
    if reasons and not verdict:
        st.markdown("**Vì sao cần xem thêm?**")
        st.markdown("\n".join(f"- {reason}" for reason in reasons))
    elif not signature and not result.get("antivirus"):
        st.write("Web đã so dấu vân tay của tệp với danh sách đã biết và chưa tìm được tệp trùng.")
    elif family and not signature["simulated"]:
        st.write(f"Theo {family.publisher}, {family.description}")

    if verdict:
        trojan_demo = is_trojan_demo(result)
        points = report.get("assessment_points")
        verdict_label = "Có cảnh báo, cần kiểm tra thêm" if points else VERDICT_LABELS[verdict]
        st.markdown("**Nhận định của AI**")
        if verdict in {"suspicious", "malware_likely", "inconclusive", "known_zip_bomb"}:
            st.warning(verdict_label)
        else:
            st.info(verdict_label)
        if trojan_demo:
            st.markdown("**Loại AI chọn trong ca mô phỏng**")
            st.text(MALWARE_TYPE_LABELS[report.get("simulated_type", "unknown")])
        elif verdict == "known_zip_bomb":
            st.markdown("**Loại tệp nguy hiểm**")
            st.text(MALWARE_TYPE_LABELS[report["malware_type"]])
        elif verdict in {"suspicious", "malware_likely", "inconclusive"}:
            st.markdown("**Loại mã độc nghi ngờ**")
            st.text(MALWARE_TYPE_LABELS[report["malware_type"]])
        st.markdown("**Vì sao AI nhận định như vậy?**")
        if points:
            for label, detail in points:
                st.markdown(f"**{label}**")
                st.text(plain_text(detail))
        else:
            st.text(plain_text(report["assessment"]))
        vendor_source = (result.get("vendor_report") or {}).get("source")
        sources = {
            "AV": "ClamAV", "SHA": "Chữ ký tệp đã biết", "GHIDRA": "Ghidra qua MCP", "PE": "Cấu trúc tệp Windows",
            "CERT": "Chữ ký số của nhà phát hành", "WINGET": "SHA-256 đối chiếu với WinGet",
            "SANDBOX": "Báo cáo hành vi sandbox",
            "VT": "Báo cáo VirusTotal" if vendor_source == "VirusTotal API" else "Báo cáo JSON đã nhập",
        }
        if trojan_demo:
            sources["SHA"] = f"Chữ ký mô phỏng {TROJAN_DEMO_LABEL} (SHA-256)"
        cited = [sources.get(code, "Dấu hiệu cấu trúc tệp" if code.startswith("FLAG") else code) for code in report["evidence_ids"]]
        st.caption("Bằng chứng AI đối chiếu — " + " · ".join(dict.fromkeys(cited)))
        st.markdown("**Giới hạn của lần kiểm tra**")
        st.text(plain_text(report["missing_information"]))
    elif ai_review:
        st.markdown("**AI giải thích**")
        st.text(plain_text(report["assessment"]))
        if static_assessment := report.get("static_assessment"):
            st.text(plain_text(static_assessment))
        st.markdown("**Cần biết thêm gì?**")
        st.text(plain_text(report["missing_information"]))
    elif report:
        abilities = [
            item["detail"] for item in result["evidence"]
            if item["id"] in report["evidence_ids"] and item["detail"].startswith("Có thể ")
        ]
        if abilities:
            st.markdown("**Tệp có thể làm gì?**")
            st.markdown("\n".join(f"- {ability}" for ability in abilities))
            st.caption("AI chọn các chi tiết này từ phần tệp đã đọc.")
    else:
        st.caption("Chưa có nhận định từ AI cho lần kiểm tra này.")

    notes = report.get("coverage", []) if report else []
    if not notes and "pe_state" in result:
        notes = coverage_notes(result)
    if notes:
        st.markdown("**Những mục còn thiếu dữ liệu**")
        for note in notes:
            st.text(note)
        st.caption("Các mục chưa hoàn tất vẫn để ngỏ kết quả kiểm tra.")
    if result.get("antivirus") or not signature or not signature["simulated"]:
        st.markdown("**Nên làm gì tiếp?**")
        st.write(report.get("next_step", recommended_action(result, report)) if report else recommended_action(result))


def render_details(filename, result):
    with st.expander("Chi tiết kỹ thuật"):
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
        if signature := result["signature"]:
            st.text(f"Mã trong danh sách — {signature['label']}")
        if ghidra := result["ghidra"]:
            st.caption("Ghidra được gọi qua MCP bằng `analyze_uploaded_pe`.")
            if ghidra.get("function"):
                st.text(f"Phần mã được xem — {ghidra['function']} ({ghidra['address']})")
            if ghidra.get("calls"):
                st.text("Các hàm được gọi trực tiếp — " + ", ".join(ghidra["calls"]))
        elif result["ghidra_notice"]:
            st.caption(result["ghidra_notice"])
        if report := result["report"]:
            st.caption(f"Mô hình AI · {report['model']}")
            st.text("Mã bằng chứng — " + ", ".join(report["evidence_ids"]))
        elif result["report_notice"]:
            st.caption("AI chưa trả được phần giải thích.")
        for item in result["evidence"]:
            st.text(f"{item['label']} — {item['detail']}")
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
    limited = sum(row["status"] in LIMITED_CHECKS for row in rows)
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


def render_vendor_comparison(filename, result, visitor):
    report = result.get("vendor_report")
    digest = result["sha256"]
    partial = (result.get("antivirus") or {}).get("status") in {"partial", "unavailable"}
    with st.expander("Đối chiếu nhiều bộ quét với VirusTotal", expanded=bool(report) or partial):
        if report:
            flagged, missing = vendor_findings(report)
            completed = len(report["engines"]) - missing
            st.markdown(f"**{len(flagged)}/{completed} bộ quét có kết quả đã gắn cờ** · {missing} mục thiếu kết quả")
            st.caption(f"Nguồn · {report['source']}")
            if report.get("date"):
                date = datetime.fromtimestamp(report["date"], LOCAL_TIME)
                st.caption(f"Lần phân tích ghi trong báo cáo · {date:%d/%m/%Y %H:%M} (giờ Việt Nam)")
            st.dataframe([
                {"Bộ quét": row["engine"], "Trạng thái": VENDOR_CATEGORIES[row["category"]], "Tên cảnh báo": row["label"] or "—"}
                for row in report["engines"]
            ], hide_index=True, width="stretch", height=260)
        st.link_button("Xem dấu vân tay này trên VirusTotal", f"https://www.virustotal.com/gui/file/{digest}/detection")
        if visitor is None:
            return
        st.caption("Web tự tra báo cáo khi ClamAV hết thời gian hoặc khi quét kỹ bộ cài đã xác minh. Lượt tra cứu chỉ gửi mã SHA-256 của tệp.")
        vt_key = configured_key("VIRUSTOTAL_API_KEY")
        fetch = bool(vt_key) and st.button("Tra VirusTotal và sandbox bằng SHA-256")
        with st.form(f"vendor_report_{digest}"):
            json_file = st.file_uploader("Hoặc nhập báo cáo JSON của VirusTotal API v3", type=["json"], max_upload_size=1)
            imported = st.form_submit_button("Đối chiếu JSON và cập nhật nhận định AI")
        if not fetch and not imported:
            return
        try:
            if fetch:
                imported_report = lookup_vendor_report(digest, vt_key)
            elif json_file is not None:
                imported_report = parse_vendor_report(json_file.read(MAX_REPORT_BYTES + 1), digest, source="JSON do người dùng nhập")
            else:
                st.warning("Hãy chọn báo cáo JSON để đối chiếu.")
                return
        except ValueError as error:
            st.warning(str(error))
            return
        updated = {**result, "vendor_report": imported_report}
        with st.spinner("AI đang đối chiếu cảnh báo và phạm vi kiểm tra…"):
            if fetch:
                updated["sandbox"] = lookup_sandbox_report(digest, vt_key, imported_report)
            updated["report"], updated["report_notice"] = generate_report(
                updated, configured_key("GROQ_API_KEY"), os.environ.get("PE_OLLAMA_URL", ""),
            )
        st.session_state["scan_result"] = (filename, updated)
        try:
            scan_id = st.session_state.get("active_scan_id")
            if not scan_id or not update_scan_report(visitor, scan_id, updated):
                st.session_state["active_scan_id"] = save_scan(visitor, filename, updated)
        except (sqlite3.Error, OSError):
            st.session_state["recent_scan_notice"] = "Chưa lưu được báo cáo đối chiếu vào lịch sử."
        st.rerun()


def render_sandbox(result):
    sandbox = result.get("sandbox")
    if not sandbox:
        if (result.get("vendor_lookup") or {}).get("status") == "no_report":
            st.caption("VirusTotal chưa có báo cáo cho SHA-256 này. Lượt kiểm tra chưa có dữ liệu hành vi.")
        elif result.get("bits"):
            st.caption("Chưa có dữ liệu hành vi. Có thể tra báo cáo sandbox bằng SHA-256 ở mục VirusTotal.")
        return
    with st.expander("Hành vi quan sát trong sandbox", expanded=True):
        st.write(sandbox["detail"])
        if sandbox.get("kind") == "demo":
            st.caption("Nguồn · Bộ giả lập x64 của web. Chỉ chạy mẫu lành đã đối chiếu SHA-256.")
            return
        if sandbox.get("kind") == "windows_vm_demo":
            if run_url := sandbox.get("run_url"):
                st.caption("Nguồn · Máy ảo Windows tạm thời của GitHub Actions. Web đối chiếu báo cáo đã lưu bằng SHA-256.")
                st.link_button("Xem lần chạy trên máy ảo Windows", run_url)
            return
        for run in sandbox.get("runs", []):
            st.text(run["name"])
            if run["counts"]:
                st.text(" · ".join(f"{count} {ACTIONS[key]}" for key, count in run["counts"].items()))
            if run["verdict"]:
                st.caption(VENDOR_CATEGORIES[run["verdict"]])
        if sandbox.get("runs"):
            st.caption("Báo cáo ghi lại hành vi trong từng lần chạy, có thể bao gồm hoạt động của tiến trình con.")
        digest = result["sha256"]
        st.link_button("Xem trang hành vi trên VirusTotal", f"https://www.virustotal.com/gui/file/{digest}/behavior")


def render_result(filename, result, visitor=None):
    with st.container(border=True, key="result_card"):
        st.subheader("Kết quả kiểm tra", icon=":material/fact_check:", anchor=False)
        st.text(filename)
        if result["status"] == "unavailable":
            st.error(STATUS_LABELS["unavailable"])
            st.write(plain_text(result["error"]))
            return
        st.caption(f"{result['type']} · {result['size']:,} byte")
        render_check_table(result)
        release = result.get("winget") or {}
        if release.get("status") == "matched":
            st.link_button("Xem manifest WinGet", release["source"])

        signature = result["signature"]
        family = MALWARE_FAMILIES.get(signature["family"]) if signature else None
        reasons = warning_reasons(result)
        antivirus = result.get("antivirus", {})
        av_status = antivirus.get("status")
        if av_status == "test":
            st.success("ClamAV đã nhận ra mẫu kiểm thử EICAR")
            st.write("Đây là tệp lành chuẩn để kiểm tra bộ quét virus có hoạt động.")

        if is_trojan_demo(result):
            st.info("Mô phỏng Trojan · tệp lành")
            st.write("Tệp mẫu chỉ in một dòng chữ. Nhãn Trojan được lấy từ kho mô phỏng của web.")
        elif signature and signature["simulated"]:
            st.info("Đã nhận ra tệp mẫu")
            st.write("Đây là tệp lành dùng để thử kiểm tra.")
            if family:
                st.write(f"Loại minh họa **{family.plain_type} ({signature['family']})**")
            elif signature["type"] == "Trojan":
                st.write("Loại minh họa **Mã độc ngụy trang (Trojan)**")
            elif signature["type"]:
                st.write(f"Loại minh họa **{signature['type']}**")
        elif signature:
            title = "Trùng tệp nén nguy hiểm đã biết" if signature["type"] == ZIP_BOMB_TYPE else "Trùng tệp mã độc đã biết"
            st.error(f"{title} · {signature['family']}")
            if family:
                st.write(f"Loại **{family.plain_type}**")
            st.link_button("Đọc cảnh báo gốc", signature["source"])
        elif reasons and av_status not in {"test", "detected"}:
            st.warning("Cần kiểm tra thêm")
            st.write(reasons[0])
        elif av_status in {"partial", "unavailable"}:
            st.warning("Chưa quét đủ để kết luận về tệp")
            st.write("Bảng trên ghi lý do ClamAV dừng và kết quả đối chiếu VirusTotal nếu có.")
        elif not av_status:
            st.info("Chưa thấy dấu hiệu đáng ngờ")
            st.write("Kết quả này áp dụng cho phần web đã đọc.")

        show_explanation = av_status or not signature or not signature["simulated"] or result["report"]
        if show_explanation:
            with st.expander("Xem lý do và bước tiếp theo", expanded=bool(av_status) or not signature), st.container(key="explanation_card"):
                render_explanation(result, reasons, family)
        render_vendor_comparison(filename, result, visitor)
        render_sandbox(result)
        render_details(filename, result)


def choose_sample(samples, key, label):
    selected_label = st.selectbox(label, list(samples), key=f"{key}_choice")
    filename, hint = samples[selected_label]
    st.caption(hint)
    sample_data = (HERE / "samples" / filename).read_bytes()
    scan, download = st.columns(2)
    with scan:
        selected = st.button("Kiểm tra mẫu này", key=f"{key}_scan", width="stretch")
    with download:
        st.download_button(
            "Tải tệp mẫu", sample_data, file_name=filename, mime="application/octet-stream",
            on_click="ignore", key=f"{key}_download", width="stretch",
        )
    return (sample_data, filename) if selected else None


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
                render_explanation(result, [], info)
            else:
                st.write(info.description)
                st.caption("Đây là kết quả tìm một dấu vân tay đã biết trong danh sách.")
            st.link_button("Đọc cảnh báo gốc", entry["source"])
        else:
            st.info(STATUS_LABELS["no_match"])
    except (OSError, sqlite3.Error):
        st.error("Chưa mở được danh sách. Hãy thử lại sau.")


def render_scan(visitor):
    upload_limit = min(MAX_DIRECT_UPLOAD_MB, st.get_option("server.maxUploadSize"))
    with st.container(border=True, key="upload_card"):
        st.subheader("Chọn tệp để quét", anchor=False)
        st.caption("Web tự quét ngay khi tệp được tải lên.")
        upload = st.file_uploader(
            "Chọn tệp để kiểm tra", max_upload_size=upload_limit,
            on_change=upload_changed, label_visibility="collapsed",
        )
        with st.expander(f"Tải tệp lớn đến {MAX_UPLOAD_MB} MB", icon=":material/upload_file:"):
            st.caption("Web gửi từng phần và tự quét khi nhận đủ. Giữ tab này mở trong lúc tải.")
            LARGE_UPLOAD(
                key="large_uploader",
                data={"maxSize": MAX_UPLOAD_BYTES, "partSize": UPLOAD_PART_BYTES, "receipt": st.session_state.get("large_receipt")},
                on_part_change=receive_large_part, on_cancel_change=cancel_large_upload,
            )
        st.caption(f"Web đọc phần đầu tệp Windows lớn. Ghidra phân tích sâu tệp tối đa {MAX_PE_ANALYSIS_MB} MB.")

    results = st.container()
    with st.expander("Thử bằng tệp có sẵn", icon=":material/science:"):
        eicar, trojan = st.columns(2)
        with eicar:
            eicar_scan = st.button("Thử bộ quét bằng EICAR", key="eicar_scan", width="stretch")
            st.caption("Thử xem ClamAV có nhận ra mẫu kiểm thử chuẩn.")
        with trojan:
            trojan_scan = st.button("Thử mô phỏng Trojan", key="trojan_scan", width="stretch")
            st.caption("Xem AI phân loại theo nhãn mô phỏng của một tệp lành.")
        st.divider()
        render_windows_demo()
        st.divider()
        quick_scan = choose_sample(QUICK_SAMPLES, "quick", "Chọn kết quả muốn thử")
    with st.expander("Thêm mẫu để thử", icon=":material/folder_open:"):
        more_scan = choose_sample(MORE_SAMPLES, "more", "Chọn tệp mẫu")
        st.divider()
        st.markdown("**Tìm trong danh sách mã độc đã biết**")
        render_published_lookup()

    with results:
        staged = st.session_state.get("large_staging")
        if staged and staged.received == staged.size:
            st.session_state.pop("large_staging")
            try:
                run_scan(staged, staged.name, visitor)
            finally:
                staged.close()
                st.session_state["large_receipt"] = {"id": staged.id, "received": staged.size, "phase": "done"}
            st.rerun()
        elif upload is not None and st.session_state.get("scanned_upload_id") != upload.file_id:
            run_scan(upload, upload.name, visitor)
            st.session_state["scanned_upload_id"] = upload.file_id
        elif eicar_scan:
            clear_result()
            try:
                run_scan(fetch_eicar(), "eicar.com.txt", visitor)
            except (OSError, ValueError):
                st.error("Chưa lấy được mẫu EICAR. Có thể thử lại sau.")
        elif trojan_scan:
            run_scan((HERE / "samples" / TROJAN_DEMO_FILE).read_bytes(), TROJAN_DEMO_FILE, visitor)
        elif sample := quick_scan or more_scan:
            data, filename = sample
            run_scan(data, filename, visitor)
        if notice := st.session_state.pop("recent_scan_notice", None):
            st.warning(notice)
        if saved := st.session_state.get("scan_result"):
            render_result(*saved, visitor=visitor)


def scan_time_label(row):
    scanned_at = datetime.fromisoformat(row["scanned_at"]).astimezone(LOCAL_TIME)
    return scanned_at.strftime("%H:%M · %d/%m/%Y")


def open_recent_scan(scan_id):
    try:
        if saved := load_scan(st.session_state["visitor"], scan_id):
            st.session_state["scan_result"] = saved
            st.session_state["active_scan_id"] = scan_id
            return
    except (sqlite3.Error, OSError):
        pass
    st.session_state["recent_scan_notice"] = "Chưa mở lại được kết quả đã lưu."


def render_scan_guide():
    st.subheader("Web quét thế nào?", icon=":material/policy:", anchor=False)
    st.markdown("**Quét virus**  \nClamAV tìm dấu hiệu mã độc trong tệp.")
    st.markdown("**Đọc cấu trúc tệp Windows**  \nGhidra tìm thêm điểm cần chú ý trong chương trình.")
    packages = ", ".join(package.display_name for package in WINGET_PACKAGES)
    st.markdown(f"**Kiểm tra nguồn bộ cài**  \nWinGet giúp đối chiếu các phiên bản được hỗ trợ của {packages}.")
    st.markdown("**Nhận định của AI**  \nAI dựa vào kết quả quét và dữ liệu đã đọc để nêu dấu hiệu và loại nghi ngờ nếu có căn cứ.")
    st.caption("Web chỉ đọc tệp trên máy chủ.")


def render_recent_scans(visitor):
    st.subheader("Tệp quét gần đây", icon=":material/history:", anchor=False)
    try:
        prepare_store()
        rows = list_scans(visitor)[:3]
    except (sqlite3.Error, OSError):
        st.caption("Chưa tải được danh sách tệp gần đây.")
        return
    if not rows:
        st.caption("Danh sách sẽ hiện sau lần quét đầu tiên.")
        return

    st.caption("Chọn tên tệp để xem lại kết quả.")
    for row in rows:
        with st.container(gap=None):
            filename = " ".join(row["filename"].splitlines()).translate(FILENAME_ESCAPES)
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
                render_result(*saved)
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
st.html(HERE / "upload_ui.html", unsafe_allow_javascript=True)
if "visitor" not in st.session_state:
    st.session_state["visitor"] = secrets.token_hex(24)
visitor = st.session_state["visitor"]
with st.container(key="page_intro"):
    with st.container(key="app_brand", gap="small"):
        st.title(APP_TITLE, icon=":material/verified_user:", anchor=False)
        st.caption("Quét virus bằng ClamAV và đọc kết quả bằng tiếng Việt.")
    view = st.segmented_control(
        "Chọn trang", ["Kiểm tra tệp", "Lịch sử"],
        default="Kiểm tra tệp", required=True, label_visibility="collapsed", width="stretch",
    )
if view == "Kiểm tra tệp":
    with st.container(key="scan_layout"):
        with st.container(key="scan_core"):
            render_scan(visitor)
        with st.container(border=True, key="scan_guide"):
            render_scan_guide()
        with st.container(border=True, key="scan_recent"):
            render_recent_scans(visitor)
else:
    with st.container(key="history_page"):
        render_history(visitor)
