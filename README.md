# Kiểm tra tệp Windows

Tải một tệp `.exe` tối đa 10 MB để đối chiếu chữ ký và tạo nhận định từ phân tích tĩnh. Tệp chỉ được đọc, không được chạy.

## Luồng phân tích

1. Streamlit đọc thông tin PE, tính SHA-256, ghi nhận loại và kích thước. SQLite đối chiếu chữ ký và trả trạng thái khớp, không khớp hoặc không thể quét.
2. Streamlit gọi tool `analyze_uploaded_pe` qua MCP stdio. Tiến trình MCP chạy Ghidra Headless với script Java để lấy điểm vào, bảng import và lời gọi trực tiếp trong hàm được chọn. Mỗi lượt dùng một thư mục tạm và giới hạn thời gian phân tích.
3. LLM nhận bản tóm tắt về kết quả quét. Với tệp chưa khớp chữ ký, LLM viết nhận định và nêu dữ kiện còn thiếu. Web hiển thị các bằng chứng gốc đã cung cấp cho LLM để đối chiếu. Với tệp khớp, LLM chọn chi tiết bổ sung bằng mã tham chiếu do web kiểm tra. Bản tóm tắt không chứa tệp, tên tệp, mã SHA-256, chuỗi tự do hay mã dịch ngược từ tệp. Màn hình giữ kết quả quét khi LLM không phản hồi.
4. SQLite lưu kết quả, thời gian và báo cáo để mở lại bằng mã lịch sử riêng. Lịch sử mặc định giữ 30 lượt gần nhất cho mỗi mã. Streamlit Community Cloud có thể đặt lại ổ lưu trữ. Nút tải JSON giữ một bản sao của kết quả. [Lưu trữ trên Streamlit Community Cloud](https://docs.streamlit.io/develop/concepts/connections/connecting-to-data)

Đây là MCP server sử dụng SDK MCP và Ghidra Headless. MCP chạy bằng stdio trên cùng máy chủ với Streamlit. Tool chỉ đọc tệp được chỉ định cho lượt quét và không mở cổng riêng ra Internet. [Tài liệu MCP](https://modelcontextprotocol.io/docs/develop/build-server) · [Tài liệu Ghidra Headless](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md)

## Demo và giới hạn

- Mở **Tệp mẫu và chữ ký minh họa**, chọn **Đọc kích thước màn hình · DEMO-01** rồi bấm **Kiểm tra tệp mẫu** để chạy toàn bộ luồng bằng một tệp lành có chữ ký mô phỏng. Chọn **In một dòng chữ** để thử tệp lành chưa có chữ ký.
- Để thử nhận diện một loại mô phỏng, tải `samples/demo_trojan.exe` lên và bấm **Kiểm tra ngay**. SHA-256 của chương trình in một dòng chữ này khớp **DEMO-02**, với nhãn mô phỏng **Trojan**.
- Để thử cảnh báo khi chưa có chữ ký khớp, tải `samples/demo_can_kiem_tra.exe` hoặc chọn **Tệp lành có dấu hiệu cần xem thêm**. Chương trình chỉ đọc và in chiều rộng màn hình. Vùng `.lab` chỉ chứa chữ minh họa, được đặt quyền ghi và thực thi trong tệp mẫu để kích hoạt cảnh báo. Hash của tệp được để ngoài kho chữ ký.
- Chọn **Akira mô phỏng**, **LummaC2 mô phỏng** hoặc **AsyncRAT mô phỏng** trong **Tệp mẫu và chữ ký minh họa**. **Kiểm tra tệp mẫu** chạy luồng phân tích, còn **Tải tệp mẫu** cho phép thử lại bằng ô tải tệp. Ba tệp được tạo từ `samples/demo_family.c`, mỗi tệp chỉ in một dòng nhãn và có SHA‑256 riêng trong kho mô phỏng.
- **Tra chữ ký** tra một SHA‑256 đã công bố của họ được chọn. Kho hiện có 21 chữ ký công khai cho 3 họ mã độc. [Akira, 10 mã Windows từ CISA](https://www.cisa.gov/sites/default/files/2024-04/aa24-109a-stopransomware-akira-ransomware_2.pdf#page=7) · [LummaC2, 4 mã từ bảng 6 của FBI và CISA](https://www.fbi.gov/file-repository/cyber-alerts/threat-actors-deploy-lummac2-malware-to-exfiltrate-sensitive-data-from-organizations-052125.pdf#page=9) · [AsyncRAT, 7 mã từ mục AsyncRAT của Unit 42](https://unit42.paloaltonetworks.com/dll-hijacking-techniques/)
- Có thể suy luận một số khả năng từ import và đường gọi đã đọc. Phân tích tĩnh trong luồng này không chứng minh một hành vi đã xảy ra và không phủ được mọi hàm hoặc biến thể.
- Với tệp chưa khớp chữ ký, **Xem giải thích** hiển thị nhận định LLM viết, dữ kiện đối chiếu và thông tin còn thiếu để kết luận. Cảnh báo dựa trên quy tắc kiểm tra của web và vẫn có lý do khi LLM chưa trả kết quả.

Hai tham chiếu cho giao diện gồm [giải thích chỉ dấu và trạng thái phân tích của VirusTotal](https://docs.virustotal.com/reference/analyses-object) và [quy trình Microsoft Defender gửi metadata khi cần thêm ngữ cảnh](https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-microsoft-antivirus-sample-submission). Giao diện tách trạng thái đối chiếu khỏi nhận định LLM và nêu giới hạn của kết quả chưa khớp.

## Triển khai trên Streamlit

Entrypoint là `streamlit_app.py`, repo `TylerLucas002/kiem-tra-tep-windows`, nhánh `main`. Linux x86-64 tải Ghidra 12.2 và Temurin 25 từ bản phát hành ghim checksum trong lần phân tích đầu. Lần sau dùng lại cache trên máy chủ.

Khi có khóa Groq, web dùng model `openai/gpt-oss-20b`. Có thể tạo [API key Groq](https://console.groq.com/keys) rồi dán vào **Manage app → Settings → Secrets**. Khi chưa có khóa, Linux x86-64 dùng Qwen2.5-1.5B-Instruct để viết nhận định và Qwen2.5-0.5B-Instruct để chọn thông tin bổ sung cho kết quả có chữ ký khớp. Lần đầu tải model và trình chạy đã ghim checksum. [Streamlit Secrets](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management) · [Hạn mức Groq](https://console.groq.com/docs/rate-limits) · [Model Qwen 1.5B](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF)

```toml
GROQ_API_KEY = "DAN_KHOA_CUA_EM_VAO_DAY"
```

## Chạy trên Windows

Ghidra 12.2 và JDK 25 cần có sẵn. Dùng `PE_GHIDRA_HOME` nếu Ghidra nằm ngoài `Downloads/ghidra_12.2_PUBLIC`. Có thể dùng Ollama local để thử luồng báo cáo.

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PE_OLLAMA_URL = 'http://127.0.0.1:11434'
& .\.venv\Scripts\python.exe -m streamlit run streamlit_app.py
```
