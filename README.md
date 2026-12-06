# Kiểm tra tệp virus

Chọn một tệp tối đa 500 MB. Dùng ô tải trực tiếp cho tệp tối đa 200 MB. Với tệp lớn hơn hoặc khi đường truyền chậm, mở **Tải tệp lớn đến 500 MB** để gửi theo từng phần 2 MB. Web tự quét bằng ClamAV ngay khi nhận đủ dữ liệu. LLM đọc bằng chứng để nhận định dấu hiệu và giải thích kết quả.

## Luồng phân tích

1. Web ghi từng phần vào một tệp tạm và tính SHA-256 trong cùng lượt đọc. Ở chế độ tải từng phần, trình duyệt gửi tiếp sau khi máy chủ xác nhận phần trước. Lượt gửi lại của cùng một phần được xử lý một lần. Streamlit chạy `clamscan` sau khi nhận đủ số byte. ClamAV nhận tệp tối đa 500 MB và giới hạn tổng dữ liệu đọc trong mỗi tệp chứa ở 750 MB. Tệp khóa hoặc vượt giới hạn có thể cho kết quả một phần. [Tài liệu ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html)
2. SQLite đối chiếu SHA-256 với danh sách tệp đã biết. Phân tích cấu trúc PE và Ghidra dành cho chương trình Windows đủ điều kiện, tối đa 10 MB. Web gọi `analyze_uploaded_pe` qua MCP stdio. Ghidra Headless lấy điểm vào, chức năng được khai báo và lời gọi trực tiếp trong hàm được chọn. Mỗi lượt dùng thư mục tạm và có giới hạn thời gian.
3. LLM nhận kết quả ClamAV, đối chiếu SHA-256 và các bằng chứng cấu trúc hoặc lời gọi từ Ghidra nếu có. LLM chọn mức nhận định, nêu loại nghi ngờ, dẫn mã bằng chứng và giải thích giới hạn. Loại cụ thể cần căn cứ từ chữ ký công khai hoặc nhãn rõ ràng của bộ quét. Một quyền trong cấu trúc hay một lời gọi đơn lẻ chỉ hỗ trợ đánh giá dấu hiệu. Web gửi thông tin có cấu trúc cho LLM và giữ tệp, tên tệp, dấu vân tay, chuỗi tùy ý và mã dịch ngược trong phạm vi xử lý nội bộ. Kết quả bộ quét vẫn hiển thị khi chưa có nhận định AI.
4. SQLite lưu kết quả, thời gian và báo cáo để mở lại bằng mã lịch sử riêng. Lịch sử mặc định giữ 30 lượt gần nhất cho mỗi mã. Streamlit Community Cloud có thể đặt lại ổ lưu trữ. Nút tải JSON giữ một bản sao của kết quả. [Lưu trữ trên Streamlit Community Cloud](https://docs.streamlit.io/develop/concepts/connections/connecting-to-data)

Đây là MCP server sử dụng SDK MCP và Ghidra Headless. MCP chạy bằng stdio trên cùng máy chủ với Streamlit. Tool chỉ đọc tệp được chỉ định cho lượt quét và không mở cổng riêng ra Internet. [Tài liệu MCP](https://modelcontextprotocol.io/docs/develop/build-server) · [Tài liệu Ghidra Headless](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md)

## Demo và giới hạn

Mở [web công khai](https://kiem-tra-tep-windows.streamlit.app/) rồi mở **Thử bằng tệp có sẵn**. Ba ca dưới đây dùng tệp lành.

| Ca thử | Bấm trên web | Điểm cần chỉ khi trình bày |
| --- | --- | --- |
| EICAR | **Thử bộ quét bằng EICAR** | ClamAV nhận ra mẫu thử chuẩn. **Chi tiết kỹ thuật** hiện `Eicar-Test-Signature`. AI nhận định **Mẫu kiểm thử lành**. |
| Tệp có dấu hiệu đáng ngờ | Chọn **Cần kiểm tra thêm** rồi bấm **Kiểm tra mẫu này** | ClamAV chưa phát hiện mã độc. Bộ đọc PE thấy vùng `.lab` có cả quyền ghi và chạy. AI nhận định **Có dấu hiệu đáng ngờ** và để loại là **Chưa xác định**. Trong chi tiết, Ghidra qua MCP ghi nhận lời gọi `GetSystemMetrics` trong chương trình đọc chiều rộng màn hình. |
| Trojan mô phỏng | **Thử mô phỏng Trojan** | ClamAV chưa phát hiện mã độc. AI chọn **Trojan** trong ca mô phỏng vì dấu vân tay của tệp lành khớp **DEMO-02**, mục thử có nhãn Trojan. |

Trong **Chi tiết kỹ thuật** của hai tệp Windows, chỉ dòng `analyze_uploaded_pe`, các hàm được gọi trực tiếp và tên mô hình Qwen. EICAR dùng làm mẫu thử nhận diện antivirus. [Tệp kiểm thử EICAR](https://www.eicar.org/download-anti-malware-testfile/)

- Trong **Thêm mẫu để thử**, có thể tải tệp Trojan mô phỏng rồi thử lại bằng ô tải lên. **Chưa thấy dấu hiệu** trong danh sách thử dùng tệp `hello.exe` để so sánh.
- Mở **Thêm mẫu để thử** để thử mẫu đọc kích thước màn hình hoặc chọn mẫu minh họa cho Akira, LummaC2 hoặc AsyncRAT. Ba tệp mô phỏng theo họ được tạo từ `samples/demo_family.c`, mỗi tệp chỉ in một dòng nhãn và có SHA-256 riêng trong kho mô phỏng.
- **Xem thông tin mẫu đã biết** tra một SHA-256 đã công bố của họ được chọn. Kho hiện có 21 chữ ký công khai cho 3 họ mã độc. [Akira, 10 mã Windows từ CISA](https://www.cisa.gov/sites/default/files/2024-04/aa24-109a-stopransomware-akira-ransomware_2.pdf#page=7) · [LummaC2, 4 mã từ bảng 6 của FBI và CISA](https://www.fbi.gov/file-repository/cyber-alerts/threat-actors-deploy-lummac2-malware-to-exfiltrate-sensitive-data-from-organizations-052125.pdf#page=9) · [AsyncRAT, 7 mã từ mục AsyncRAT của Unit 42](https://unit42.paloaltonetworks.com/dll-hijacking-techniques/)
- Có thể suy luận một số khả năng từ import và đường gọi đã đọc. Phân tích tĩnh trong luồng này không chứng minh một hành vi đã xảy ra và không phủ được mọi hàm hoặc biến thể.
- **Xem lý do và bước tiếp theo** hiển thị nhận định AI, lý do, nguồn được dẫn và thông tin còn thiếu. Tệp có dấu hiệu bất thường có thể nhận cảnh báo mà loại mã độc vẫn là **Chưa xác định**. Dữ liệu Ghidra qua MCP và nút tải bản sao nằm trong **Chi tiết kỹ thuật**.

### Đọc bảng kết quả và đối chiếu VirusTotal

- Bảng phân biệt ClamAV, kho SHA-256, bộ đọc PE và Ghidra qua MCP. **Chưa phát hiện** là kết quả trong lượt quét. **Lỗi kiểm tra**, **Quá thời gian** và **Quét một phần** biểu thị dữ liệu còn thiếu. **Không áp dụng** xuất hiện ở bước dành cho định dạng khác.
- Khi ClamAV hết thời gian, web tự tra báo cáo VirusTotal nếu `VIRUSTOTAL_API_KEY` được cấu hình trong Secrets của Streamlit hoặc biến môi trường. Lệnh tra cứu chỉ gửi SHA-256 của tệp để lấy báo cáo đã có. Web xác nhận báo cáo đúng SHA-256 trước khi gửi bằng chứng tóm tắt cho AI. Mục **Đối chiếu nhiều bộ quét với VirusTotal** cũng hỗ trợ tra cứu thủ công và nhập báo cáo JSON API v3 có `last_analysis_results`. [Get a file report](https://docs.virustotal.com/reference/file-info)
- Khi tra cứu được báo cáo VirusTotal, web dùng cùng SHA-256 để đọc báo cáo hành vi có sẵn từ sandbox của VirusTotal. Web hiển thị các hoạt động được ghi nhận và chuyển bản tóm tắt cho AI. Nếu API thiếu báo cáo hoặc chưa cấp quyền đọc, kết quả ghi rõ trạng thái này. [Báo cáo hành vi VirusTotal](https://docs.virustotal.com/reference/get-all-behavior-reports-for-a-file)
- Chọn **Thử bằng tệp có sẵn → Chạy mẫu lành trong sandbox** để chạy `sandbox_demo.exe`. Web chỉ đưa đúng SHA-256 của mẫu lành này vào bộ giả lập x64, với giới hạn số lệnh và thời gian. AI nhận kết quả đọc từ bộ nhớ ảo sau khi mẫu chạy. Tệp Windows bất kỳ vẫn được quét tĩnh và có thể đối chiếu báo cáo hành vi theo SHA-256.
- Chọn **Thử bằng tệp có sẵn → Chạy mẫu trên Windows** để chạy mới `windows_vm_demo.exe` qua GitHub Actions. Workflow xác minh SHA-256 của mẫu có sẵn, chạy trên máy Windows tạm thời và gửi báo cáo của đúng lượt chạy về để AI giải thích. Mục **Xem báo cáo Windows đã lưu** mở một lượt chạy trước. [Nhật ký lượt chạy đã lưu](https://github.com/TylerLucas002/kiem-tra-tep-windows/actions/runs/47670073926)
- Mỗi lượt tải tính và đối chiếu SHA-256 trước khi quét. Nếu trùng mẫu ZIP bomb `42.zip` (ZOD), web ghi nhận mẫu dựa trên chữ ký và dừng trước ClamAV và bộ đọc ZIP. AI giải thích dựa trên mã khớp. Có thể thử phần giải thích bằng **Thêm mẫu để thử → Zip bomb → Xem thông tin mẫu đã biết**.
- Với ZIP nhỏ chưa khớp chữ ký, web đọc bảng thông tin bên ngoài để ghi nhận nội dung có khóa, nhiều ZIP có khóa bên trong hoặc dung lượng bung ra khai báo bất thường. Cảnh báo dựa trên cấu trúc của ZIP lạ cần được kiểm tra thêm.
- Lượt ClamAV thường có tối đa 3 phút, 10.000 mục và 750 MB dữ liệu. Tệp Windows từ 128 MiB trở lên có chữ ký hợp lệ và trùng SHA-256 trong WinGet được quét tới 10 phút, 150.000 mục và 1.536 MB dữ liệu. Khi chạm giới hạn, bảng ghi rõ phần kiểm tra còn thiếu. Web giữ kết quả VirusTotal cho lượt quét kỹ để AI có thể đối chiếu cả khi ClamAV hoàn tất.
- Với tệp Windows trên 10 MB, ClamAV vẫn nhận toàn bộ tệp. Web đọc riêng phần đầu để ghi nhận điểm vào và quyền vùng PE. Bảng hàm Windows và phân tích qua Ghidra vẫn có giới hạn 10 MB. Kết quả ghi rõ cảnh báo hoặc giới hạn riêng của ClamAV.
- Web xác minh chữ ký Authenticode nhúng của tệp Windows và so SHA-256 với manifest WinGet. Danh mục hiện gồm các phiên bản ổn định gần đây của OCCT Personal, Notepad++, VLC và Python 3.14, cùng các bản tham chiếu cố định. Bảng kết quả nêu phạm vi đã tra khi SHA-256 không khớp. Máy chủ chỉ tải metadata công khai từ kho WinGet để đối chiếu. [Manifest WinGet](https://learn.microsoft.com/windows/package-manager/package/manifest)
- AI có thể nêu khả năng báo nhầm khi cả chữ ký nhà phát hành và SHA-256 của bản WinGet đều xác minh được, kể cả khi ClamAV hết thời gian. Trạng thái quét thiếu vẫn hiển thị riêng. Với tệp chưa có nguồn phát hành xác minh, nhận định báo nhầm cần ít cảnh báo chung và không có bằng chứng đối nghịch. [VirusTotal analysis categories](https://docs.virustotal.com/reference/analyses-object)

Hai tham chiếu cho giao diện gồm [giải thích chỉ dấu và trạng thái phân tích của VirusTotal](https://docs.virustotal.com/reference/analyses-object) và [quy trình Microsoft Defender gửi metadata khi cần thêm ngữ cảnh](https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-microsoft-antivirus-sample-submission). Giao diện tách trạng thái đối chiếu khỏi nhận định LLM và nêu giới hạn của kết quả chưa khớp.

## Triển khai trên Streamlit

Entrypoint là `streamlit_app.py`, repo `TylerLucas002/kiem-tra-tep-windows`, nhánh `main`. Streamlit cài ClamAV và FreshClam từ `packages.txt`. Lượt quét đầu tải dữ liệu nhận diện của ClamAV và lưu vào bộ nhớ đệm. App kiểm tra cập nhật sau mỗi ngày có lượt quét. Linux x86-64 tải Ghidra 12.2 và Temurin 25 từ bản phát hành ghim checksum trong lần phân tích Windows đầu tiên.

Khi có khóa Groq, web dùng model `openai/gpt-oss-20b`. Có thể tạo khóa rồi dán vào **Manage app → Settings → Secrets**. Khi chưa có khóa, Linux x86-64 dùng Qwen2.5-1.5B-Instruct. Lần đầu tải model và trình chạy đã ghim checksum. [API key Groq](https://console.groq.com/keys) · [Streamlit Secrets](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management) · [Model Qwen 1.5B](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF)

```toml
GROQ_API_KEY = "DAN_KHOA_CUA_EM_VAO_DAY"
```

Để bật nút **Chạy mẫu trên Windows**, thêm `GITHUB_WINDOWS_DEMO_TOKEN` vào **Manage app → Settings → Secrets**. Dùng fine-grained token chỉ cấp quyền **Actions: Read and write** cho repo này. Web gửi yêu cầu chạy workflow trên nhánh `main`, nhận báo cáo theo mã lượt chạy và có khoảng nghỉ giữa hai lần bấm. [Quyền của API chạy workflow](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event)

## Chạy trên Windows

Ghidra 12.2 và JDK 25 cần có sẵn. Dùng `PE_GHIDRA_HOME` nếu Ghidra nằm ngoài `Downloads/ghidra_12.2_PUBLIC`. Đưa `clamscan` vào `PATH` và đặt `PE_CLAM_DB` trỏ tới thư mục dữ liệu chính thức do FreshClam cập nhật. Có thể dùng Ollama local để thử luồng báo cáo.

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PE_OLLAMA_URL = 'http://127.0.0.1:11434'
& .\.venv\Scripts\python.exe -m streamlit run streamlit_app.py
```
