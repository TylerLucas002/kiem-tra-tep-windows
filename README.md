# Kiểm tra tệp virus

Chọn hoặc kéo thả một tệp tối đa 500 MB vào ô **Chọn tệp**. Web tự quét khi tải xong. Mở **Xem AI và bằng chứng** để đọc nhận định ngắn và **Chi tiết kỹ thuật** để xem kết quả từng bước.

## Đọc code từ đâu?

Nếu muốn biết vì sao web cảnh báo một tệp, bắt đầu với [detection_answer](core/scan_outcomes.py). Hàm này tổng hợp kết quả của bộ quét, mức độ kiểm tra và nhận định của AI để chọn thông báo trên màn hình. Khi AI không trả lời, web vẫn hiển thị kết quả từ các bộ quét.

| Muốn tìm hiểu | Mở file |
| --- | --- |
| Chọn tệp, xem kết quả và lịch sử | [streamlit_app.py](streamlit_app.py) |
| Điều phối từng bước quét và gọi mô hình | [core/scan_service.py](core/scan_service.py) · `scan_staged_file`, `generate_report` |
| Quét bằng ClamAV, YARA và Forge Core | [scanners/antivirus.py](scanners/antivirus.py), [scanners/yara_scan.py](scanners/yara_scan.py), [scanners/yara_forge.py](scanners/yara_forge.py) |
| Đọc sâu theo loại tệp | [Windows](scanners/windows/), [Android](scanners/android/), [ZIP](scanners/archives/), [PDF và mã nguồn](scanners/documents/) |
| Kết nối Ghidra qua MCP và lấy bằng chứng | [plugins/ghidra_mcp.py](plugins/ghidra_mcp.py), [script Java](plugins/ghidra_scripts/) |
| Dữ liệu đưa vào LLM và cách kiểm tra câu trả lời | [ai/llm_review.py](ai/llm_review.py) · `evidence_context`, `make_review_request`, `validate_review` |
| Đối chiếu SHA-256 và lưu lịch sử | [database/signatures.py](database/signatures.py), [database/storage.py](database/storage.py) |

[assets/](assets/) chứa giao diện tải tệp, [samples/](samples/) chứa mẫu minh họa và [tests/](tests/) chứa các bài kiểm thử. Sau khi cài các thư viện, chạy `python -m unittest discover -s tests` từ thư mục gốc.

## Luồng phân tích

1. Web ghi từng phần vào một tệp tạm và tính SHA-256 trong cùng lượt đọc. Ở chế độ tải từng phần, trình duyệt gửi tiếp sau khi máy chủ xác nhận phần trước. Lượt gửi lại của cùng một phần được xử lý một lần. Streamlit chạy `clamscan` sau khi nhận đủ số byte. ClamAV nhận tệp tối đa 500 MB và giới hạn tổng dữ liệu đọc trong mỗi tệp chứa ở 750 MB. Tệp khóa hoặc vượt giới hạn có thể cho kết quả một phần. [Tài liệu ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html)
2. SQLite đối chiếu SHA-256 với danh sách tệp đã biết. Web đọc cấu trúc PE và gọi `analyze_uploaded_pe` qua MCP stdio cho chương trình Windows tải trực tiếp tối đa 500 MB. Ghidra Headless lấy điểm vào, chức năng được khai báo và các lời gọi xác định được trong phần mã đã đọc. Mỗi lượt dùng thư mục tạm và có giới hạn thời gian.
3. YARA và Forge Core quét tệp tải lên tới 500 MB từ tệp tạm trên máy chủ. Với tệp trên 25 MB, web xử lý một lượt YARA và Forge Core lớn cùng lúc và đặt ngân sách tương ứng 4 và 12 giây để quét tệp tải lên. Quy tắc EXE kiểm tra tổ hợp import liên quan tới bộ nhớ tiến trình khác hoặc theo dõi phím kèm gửi HTTP. Với ZIP, web đọc mục trong bộ nhớ qua tối đa hai lớp lồng và đối chiếu SHA-256 theo lô 64 mục. Các lớp dùng chung giới hạn 2.048 mục, 8 MB mỗi mục, 25 MB dữ liệu nén đọc vào, 64 MB dữ liệu giải nén và khoảng 12 giây cho phần đọc ZIP. Bằng chứng cho biết đường dẫn qua các lớp ZIP. Trình đọc ZIP dừng ở thành viên trùng dấu vân tay ZIP bomb đã công bố. Ghidra qua MCP đọc tối đa 8 tệp Windows có nội dung khác nhau trong một ZIP. Mỗi tệp có tối đa 10 giây phân tích. Cả lô có giới hạn từ 50 đến 90 giây tùy số tệp. [Tài liệu YARA](https://yara.readthedocs.io/en/stable/yarapython.html)
4. LLM nhận kết quả ClamAV, các quy tắc YARA đã khớp, đối chiếu SHA-256 và các bằng chứng cấu trúc hoặc lời gọi từ Ghidra nếu có. LLM chọn mức nhận định, nêu loại nghi ngờ, dẫn mã bằng chứng và giải thích giới hạn. Loại cụ thể cần căn cứ từ chữ ký công khai hoặc nhãn rõ ràng của bộ quét. Một quyền trong cấu trúc hay một lời gọi đơn lẻ chỉ hỗ trợ đánh giá dấu hiệu. Web gửi thông tin có cấu trúc cho LLM và giữ tệp, tên tệp, dấu vân tay, chuỗi tùy ý và mã dịch ngược trong phạm vi xử lý nội bộ. Kết quả bộ quét vẫn hiển thị khi chưa có nhận định AI.
5. SQLite lưu kết quả, thời gian và báo cáo để mở lại bằng mã lịch sử riêng. Lịch sử mặc định giữ 30 lượt gần nhất cho mỗi mã. Streamlit Community Cloud có thể đặt lại ổ lưu trữ. Nút tải JSON giữ một bản sao của kết quả. [Lưu trữ trên Streamlit Community Cloud](https://docs.streamlit.io/develop/concepts/connections/connecting-to-data)

Với APK Android, web đọc `AndroidManifest.xml` và mã của tối đa 8 tệp `classes*.dex` ở thư mục gốc, 16 MB mỗi tệp và 32 MB cộng dồn. Quy tắc SMS cần thấy cả quyền khai báo và lệnh gọi trong DEX. Chi tiết cho biết hàm chứa lời gọi và vị trí. Bước APK còn đọc bảng hàm và quyền vùng ELF của tối đa 8 thư viện `.so`, 4 MB mỗi thư viện và 16 MB cộng dồn. Quy tắc ELF tìm tổ hợp hàm có thể ghi bộ nhớ tiến trình khác và vùng nhớ đồng thời có quyền ghi, thực thi. Cả tiến trình APK có giới hạn 10 giây. Chi tiết cho biết số thư viện đã đọc. AI giải thích dựa trên dấu hiệu tĩnh và nêu phần hành vi chưa quan sát khi chạy. [Android APK Analyzer](https://developer.android.com/studio/debug/apk-analyzer) · [Định dạng mã lệnh Dalvik](https://source.android.com/docs/core/runtime/dalvik-bytecode)

Gói Android chỉ cập nhật tài nguyên được nhận diện từ khai báo overlay có ứng dụng đặt `hasCode=false` và bố cục tệp tài nguyên phù hợp. Quét chữ ký và quy tắc vẫn kiểm tra gói này. Gói thiếu DEX với khai báo khác hoặc có nội dung ngoài phạm vi tài nguyên tiếp tục được đánh dấu quét chưa đầy đủ. [Gói tài nguyên Android](https://source.android.com/docs/core/runtime/rros)

Khi DEX tham chiếu `Runtime.exec`, web tra lời gọi trực tiếp và thử khôi phục đối số trong cùng khối lệnh. Bước này nhận diện chuỗi cố định và một số cách ghép chuỗi, bao gồm biến thể StringFog XOR có thân hàm đã xác minh. Kết quả liệt kê tệp DEX, hàm gọi và độ lệch tính bằng byte trong hàm. Đối số lấy khi chạy hoặc chưa phân loại được có trạng thái riêng. Bước này chỉ đọc dữ liệu. AI nhận mô tả hành vi và phạm vi phân tích. [Định dạng mã lệnh Dalvik](https://source.android.com/docs/core/runtime/dalvik-bytecode)

APK có quyền cài ứng dụng và lời gọi xác nhận phiên cài được ghi nhận là có chức năng cài đặt. Danh mục bản phát hành nhận diện đúng F-Droid 2.0.3 theo SHA-256 và tên gói. AI giải thích chức năng cài ứng dụng theo vai trò của kho và nêu giới hạn từng bộ quét. Các cảnh báo độc lập vẫn xuất hiện nếu có căn cứ. [Bản phát hành F-Droid](https://f-droid.org/en/packages/org.fdroid.fdroid/)

Trong APK được tải trực tiếp, YARA và bước tính SHA-256 đọc từng tệp `classes*.dex` ở thư mục gốc tới 10 MiB. Các mục này dùng chung ngân sách dữ liệu, số mục và thời gian của lượt quét ZIP.

Khi web khởi động, YARA nạp thêm [YARA Forge Core 20261206](https://github.com/YARAHQ/yara-forge/releases/tag/20261206) gồm 5.074 quy tắc bên thứ ba. Web kiểm tra SHA-256 của gói quy tắc chính thức khi tải về và dùng lại dữ liệu đã đọc của từng mục APK hoặc ZIP. Gói này có ngân sách thời gian riêng. Bảng kỹ thuật ghi số mục đã quét, thời gian và nguồn của mỗi cảnh báo. Một quy tắc khớp là căn cứ để xem thêm, và AI có thể dẫn lại mã quy tắc cùng tệp tương ứng.

Với mã Python tải trực tiếp tới 512 KiB, web phân tích cú pháp trong tiến trình riêng, đọc các lời gọi nhận diện được và báo vị trí dòng. Web kiểm tra dấu hiệu mã động lấy dữ liệu từ nguồn ngoài mà không chạy tệp. Trong cùng lượt tải, YARA quét các mẫu script PowerShell, JavaScript và shell đã định nghĩa. Bảng kết quả ghi những bước đã chạy, bước quét chưa hoàn tất và định dạng chưa có bộ đọc sâu riêng.

Với Python, bộ đọc lần từ lời gọi nhập mật khẩu qua các biến và hàm trong cùng tệp tới các thư viện HTTP phổ biến. Kết quả ghi dòng nhập, dòng gửi và tên miền khi xác định được trong mã. Địa chỉ tính khi chạy hoặc lời gọi ngoài phạm vi được ghi là chưa xác định. Web không chạy tệp, gửi mật khẩu hay gọi VirusTotal.

Với APK phát hành công khai đã có trong danh mục, web có thể dùng lại kết quả ClamAV trong 10 phút khi SHA-256, dữ liệu nhận diện, trình quét và cấu hình trùng khớp. Web chỉ lưu lượt quét hoàn tất, chưa phát hiện mã độc và ghi rõ thời điểm quét gốc khi dùng lại. YARA, SHA-256 bên trong APK, phân tích Android và AI vẫn chạy cho từng lượt tải lên.

Với lời gọi Android đã nhận diện, web lần ngược các bước hẹn giờ, chuyển luồng và đăng ký nút trong cùng DEX. Khi đọc được nút và xác định hộp thoại báo trước việc đặt lại dữ liệu, web giải thích ngữ cảnh đó cho AI. Kết quả chính trả lời **Có / Không** cho việc phát hiện mã độc trong lượt quét. Dấu hiệu cần xác minh, phần quét còn thiếu và mẫu thử vẫn có lời giải thích kèm theo.

Khi kho có nhật ký chạy Android đã xác minh, web gắn nhật ký theo SHA-256 của tệp. AI đọc riêng ghi nhận lúc mở ứng dụng và lúc thử nút INJECTOR. Nhật ký ghi rõ tình trạng mạng và các bước chưa quan sát được. Kết quả áp dụng cho lần thử đã ghi nhận.

MCP server sử dụng SDK MCP và Ghidra Headless. MCP chạy bằng stdio trên cùng máy chủ với Streamlit. Tool `analyze_uploaded_pe` đọc tệp Windows tải trực tiếp, còn `analyze_uploaded_zip_pe` đọc một lô tệp Windows tạm có tên do máy chủ đặt. Khi AI viện dẫn dấu hiệu từ một tệp trong ZIP, web nối mã bằng chứng với đúng tên tệp trong kết quả. [Tài liệu MCP](https://modelcontextprotocol.io/docs/develop/build-server) · [Tài liệu Ghidra Headless](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md)

## Demo và giới hạn

Mở [web công khai](https://kiem-tra-tep-windows.streamlit.app/) rồi mở **Thử bằng tệp có sẵn**. Chọn một trong ba ca dưới đây và bấm **Quét mẫu**. Các ca dùng tệp lành.

| Ca thử | Bấm trên web | Điểm cần chỉ khi trình bày |
| --- | --- | --- |
| EICAR | **Thử cảnh báo của bộ quét** | ClamAV nhận ra mẫu thử chuẩn. **Xem AI và bằng chứng** hiện nhận định **Mẫu kiểm thử lành**. Tên dấu hiệu ClamAV nằm trong **Chi tiết kỹ thuật**. |
| Tệp có dấu hiệu đáng ngờ | **Tệp có dấu hiệu cần xem thêm** | ClamAV chưa phát hiện mã độc. Bộ đọc PE thấy vùng `.lab` có cả quyền ghi và chạy. AI nhận định **Có dấu hiệu đáng ngờ** và để loại là **Chưa xác định**. Trong chi tiết, Ghidra qua MCP ghi nhận lời gọi `GetSystemMetrics` trong chương trình đọc chiều rộng màn hình. |
| Trojan mô phỏng | **Cảnh báo Trojan mô phỏng** | ClamAV chưa phát hiện mã độc. AI chọn **Trojan** trong ca mô phỏng vì dấu vân tay của tệp lành khớp **DEMO-02**, mục thử có nhãn Trojan. |

Trong **Chi tiết kỹ thuật** của hai tệp Windows, có dòng `analyze_uploaded_pe`, các hàm được gọi trực tiếp và tên mô hình Qwen. EICAR dùng làm mẫu thử nhận diện antivirus. [Tệp kiểm thử EICAR](https://www.eicar.org/download-anti-malware-testfile/)

- Mở **Thêm tùy chọn → Tải tệp mẫu** để tải tệp Trojan mô phỏng rồi thử lại bằng ô tải lên. **Tệp lành** dùng `hello.exe` để so sánh.
- Trong **Tải tệp mẫu**, có thể thử mẫu đọc kích thước màn hình hoặc chọn mẫu minh họa cho Akira, LummaC2 hoặc AsyncRAT. Ba tệp mô phỏng theo họ được tạo từ `samples/demo_family.c`, mỗi tệp chỉ in một dòng nhãn và có SHA-256 riêng trong kho mô phỏng.
- **Thêm tùy chọn → Tra mẫu đã biết** đối chiếu SHA-256 đã công bố. Kho có 29 dấu vân tay cho 11 họ hoặc bộ mẫu có tên, ngoài dấu vân tay riêng của ZIP bomb. Kho có ví dụ cho virus lây nhiễm tệp, worm, Trojan, ransomware, spyware, keylogger, adware, rootkit, backdoor và mã độc đưa thiết bị vào botnet. Một mẫu có thể thuộc nhiều nhóm, như Agent Tesla có chức năng gián điệp và ghi phím. Mỗi mục lưu nguồn công bố trong [`database/signatures.py`](database/signatures.py).
- Khi dấu vân tay trùng một mẫu đã công bố, web lấy các nhóm từ hồ sơ SHA-256. AI giải thích dựa trên hồ sơ đó và kết quả các bước quét. Tệp lạ có thể được cảnh báo dựa trên ClamAV, YARA hoặc phân tích tĩnh dù chưa xác định được nhóm. Một cảnh báo phần mềm quảng cáo thuộc nhóm PUA vẫn cần xác minh. [Tên chữ ký ClamAV](https://docs.clamav.net/manual/Signatures/SignatureNames.html) · [Cảnh báo PUA](https://docs.clamav.net/faq/faq-pua.html)
- Có thể suy luận một số khả năng từ import và đường gọi đã đọc. Phân tích tĩnh trong luồng này không chứng minh một hành vi đã xảy ra và không phủ được mọi hàm hoặc biến thể.
- **Xem AI và bằng chứng** tóm tắt chức năng có thể có, kết quả đã ghi nhận và dữ liệu còn thiếu. Với tệp khớp bản OCCT Personal có chữ ký hợp lệ của OCBASE, hệ thống đưa thông tin tạo tải theo tài liệu của nhà phát hành vào phần chức năng. **Chi tiết kỹ thuật** có bảng kết quả và nút tải bản sao. [Chức năng OCCT](https://ocbase.com/occt)

### Đọc bảng kết quả

- Bảng phân biệt ClamAV, kho SHA-256, bộ đọc PE và Ghidra qua MCP. **Chưa phát hiện** là kết quả trong lượt quét. **Lỗi kiểm tra**, **Quá thời gian** và **Quét một phần** biểu thị dữ liệu còn thiếu. **Không áp dụng** xuất hiện ở bước dành cho định dạng khác.
- LLM đưa ra nhận định dựa trên kết quả ClamAV, dữ liệu cấu trúc tệp, Ghidra qua MCP và các kiểm tra sẵn có trên máy chủ.
- Chọn **Thêm tùy chọn → Tải tệp mẫu → Xem hành vi trong môi trường mô phỏng** để chạy `sandbox_demo.exe`. Web chỉ đưa đúng SHA-256 của mẫu lành này vào bộ giả lập x64, với giới hạn số lệnh và thời gian. AI nhận kết quả đọc từ bộ nhớ ảo sau khi mẫu chạy. Tệp Windows bất kỳ vẫn được quét tĩnh và có thể đối chiếu báo cáo hành vi theo SHA-256.
- Chọn **Thêm tùy chọn → Chạy trên Windows → Chạy mẫu trên Windows** để chạy mới `windows_vm_demo.exe` qua GitHub Actions. Workflow xác minh SHA-256 của mẫu có sẵn, chạy trên máy Windows tạm thời và gửi báo cáo của đúng lượt chạy về để AI giải thích. Mục **Xem lượt chạy Windows đã lưu** trong **Tải tệp mẫu** mở một lượt chạy trước. [Nhật ký lượt chạy đã lưu](https://github.com/TylerLucas002/kiem-tra-tep-windows/actions/runs/47670073926)
- Mỗi lượt tải tính và đối chiếu SHA-256 trước khi quét. Nếu trùng mẫu ZIP bomb `42.zip` (ZOD), web ghi nhận mẫu dựa trên chữ ký và dừng trước ClamAV và bộ đọc ZIP. AI giải thích dựa trên mã khớp. Có thể thử trong **Thêm tùy chọn → Tra mẫu đã biết → Zip bomb**.
- Với ZIP chưa khớp chữ ký, web đọc tối đa 512 KiB dữ liệu từ bảng thông tin bên ngoài để ghi nhận nội dung có khóa, nhiều ZIP có khóa bên trong hoặc dung lượng bung ra khai báo bất thường. Cảnh báo dựa trên cấu trúc của ZIP lạ cần được kiểm tra thêm.
- Lượt ClamAV thường có tối đa 3 phút, 10.000 mục và 750 MB dữ liệu. Tệp Windows từ 128 MiB trở lên có chữ ký hợp lệ và trùng SHA-256 trong WinGet được quét tới 10 phút, 150.000 mục và 1.536 MB dữ liệu. Khi chạm giới hạn, bảng kết quả ghi rõ phần kiểm tra còn thiếu.
- Với tệp Windows tải trực tiếp trên 10 MB, web đọc bảng hàm nhập từ tệp gốc. Ghidra nạp tối đa 64 MB vùng PE, đọc mã từ điểm vào và lần theo một số nhánh gọi trực tiếp. Ghidra có tối đa 40 giây cho tiến trình phân tích sau khi đã có môi trường chạy. ClamAV, YARA, Forge Core và bước xác minh chữ ký dùng tệp gốc có cả phần đuôi. Kết quả ghi rõ phạm vi từng bước. Tệp Windows bên trong ZIP dùng giới hạn phân tích theo lô.
- Với bộ cài Windows có dữ liệu TAR/Zstandard gắn ngay sau vùng PE, web đọc tuần tự tệp bên trong, áp dụng YARA và Forge Core và đối chiếu SHA-256 từng tệp. Web cho biết tên tệp khớp quy tắc, số tệp từng bước đã quét và lý do quét một phần. Bước này đọc tối đa 512 MB dữ liệu sau giải nén, 256 MB mỗi tệp và 1.024 mục. Forge Core có tối đa 14 giây cho tệp từ 128 MB, trong ngân sách thời gian của bộ cài. Máy chủ xử lý một bộ cài loại này tại một thời điểm và chỉ ghi một tệp lớn vào vùng tạm. [API giải nén Zstandard](https://python-zstandard.readthedocs.io/en/latest/decompressor.html)
- Web xác minh chữ ký Authenticode nhúng của tệp Windows và so SHA-256 với manifest WinGet. Danh mục hiện gồm các phiên bản ổn định gần đây của OCCT Personal, Notepad++, VLC và Python 3.14, cùng các bản tham chiếu cố định. Bảng kết quả nêu phạm vi đã tra khi SHA-256 không khớp. Máy chủ chỉ tải metadata công khai từ kho WinGet để đối chiếu. [Manifest WinGet](https://learn.microsoft.com/windows/package-manager/package/manifest)
- Khi chữ ký nhà phát hành và SHA-256 của bản WinGet đều xác minh được, AI có thêm bằng chứng về nguồn tải. Kết quả vẫn ghi rõ nếu ClamAV chưa quét đủ.


## Triển khai trên Streamlit

Entrypoint là `streamlit_app.py`, repo `TylerLucas002/kiem-tra-tep-windows`, nhánh `main`. Streamlit cài ClamAV và FreshClam từ `packages.txt`. Lượt quét đầu tải dữ liệu nhận diện của ClamAV và lưu vào bộ nhớ đệm. App kiểm tra cập nhật sau mỗi ngày có lượt quét. Linux x86-64 tải Ghidra 12.2 và Temurin 25 từ bản phát hành ghim checksum trong lần phân tích Windows đầu tiên.

Khi có khóa Groq, web dùng model `openai/gpt-oss-20b`. Có thể tạo khóa rồi dán vào **Manage app → Settings → Secrets**. Khi chưa có khóa, Linux x86-64 dùng Qwen2.5 trên máy chủ. Với ca chỉ có ClamAV và tối đa ba dấu hiệu tĩnh, bản 0.5B chọn nhận định và mã bằng chứng. Với ca có thêm dữ liệu Ghidra, bản 1.5B chọn nhận định, dấu hiệu chính và dẫn lại căn cứ Ghidra. Web dùng bằng chứng gốc và giới hạn do công cụ quét ghi nhận để hiển thị lời giải thích. Ca phức tạp hoặc có phản hồi rút gọn không hợp lệ dùng yêu cầu đầy đủ với bản 1.5B. Lần đầu tải model và trình chạy đã ghim checksum. [API key Groq](https://console.groq.com/keys) · [Streamlit Secrets](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management) · [Model Qwen 0.5B](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF) · [Model Qwen 1.5B](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF)

```toml
GROQ_API_KEY = "DAN_KHOA_CUA_EM_VAO_DAY"
```

Để bật nút **Chạy mẫu trên Windows**, thêm `GITHUB_WINDOWS_DEMO_TOKEN` vào **Manage app → Settings → Secrets**. Dùng fine-grained token chỉ cấp quyền **Actions: Read and write** cho repo này. Web gửi yêu cầu chạy workflow trên nhánh `main`, nhận báo cáo theo mã lượt chạy và có khoảng nghỉ giữa hai lần bấm. [Quyền của API chạy workflow](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event)

### Quan sát EXE bằng CAPE riêng (tùy chọn)

Mặc định web chỉ quét tĩnh tệp lạ. CAPE cần máy chủ có máy ảo Windows cách ly. Muốn quét hành vi khi laptop tắt, máy chủ đó phải chạy độc lập với laptop. [Kiến trúc CAPE](https://capev2.readthedocs.io/en/latest/introduction/what.html)

Trên máy chủ do nhóm quản lý, chặn truy cập Internet và mạng nội bộ từ máy ảo, bật đường mạng `drop`, khôi phục máy ảo sạch sau mỗi lượt. Chặn các dịch vụ tra cứu bên ngoài từ hệ thống phân tích, tắt `[virustotal]` và `[detections] virustotal` trong cấu hình xử lý CAPE. Chỉ xác nhận `CAPE_OFFLINE` sau khi quản trị viên đã kiểm tra cả máy chủ lẫn máy ảo. Web kiểm tra đường mạng trong báo cáo và phụ thuộc vào quản trị viên để xác nhận chính sách mạng của máy chủ. [Cấu hình xử lý của CAPE](https://github.com/kevoreilly/CAPEv2/blob/master/conf/default/processing.conf.default)

Tài khoản API cần quyền xem danh sách máy ảo (`machines/list/`), gửi tệp, xem trạng thái và tải báo cáo của lượt quét. Bật `litereport` với `keys_to_copy = info target signatures debug` và `behavior_keys_to_copy = processtree summary`. Dùng một địa chỉ HTTPS riêng, giới hạn lượt gửi ở máy chủ. Web gửi toàn bộ EXE đủ điều kiện dưới tên `sample.exe`. Máy chủ CAPE quản lý thời gian lưu bản sao. [API CAPE](https://capev2.readthedocs.io/en/latest/usage/api.html)

Đặt các giá trị sau trong Secrets của Streamlit. Địa chỉ gốc không bao gồm `/apiv2`.

```toml
CAPE_URL = "https://cape.example.org"
CAPE_TOKEN = ""
CAPE_OFFLINE = false
```

Web quét tĩnh và gọi AI trước. Với EXE lạ tải trực tiếp, khi đã bật CAPE, web hỏi xem có máy ảo Windows rảnh hay không. Nếu không kết nối được hoặc máy ảo bận, web bỏ qua bước này và không xếp tệp vào hàng đợi. Khi mất kết nối sau khi gửi, web giữ kết quả tĩnh, ghi rõ tình trạng và không tự gửi lại tệp.

Khi CAPE đã nhận tệp, web kiểm tra trạng thái mỗi 20 giây trong lúc mở kết quả và chờ tối đa 4 phút. Web đối chiếu mã lượt chạy, SHA-256 và chế độ mạng trước khi cập nhật nhận định của AI. AI chỉ nhận dữ liệu tổng hợp, gồm số thao tác theo đường dẫn, thay đổi cấu hình, dịch vụ và số cảnh báo CAPE có mức độ từ 3 trở lên. Ngưỡng này dùng để nhắc kiểm tra thêm.

## Chạy trên Windows

Ghidra 12.2 và JDK 25 cần có sẵn. Dùng `PE_GHIDRA_HOME` nếu Ghidra nằm ngoài `Downloads/ghidra_12.2_PUBLIC`. Đưa `clamscan` vào `PATH` và đặt `PE_CLAM_DB` trỏ tới thư mục dữ liệu chính thức do FreshClam cập nhật. Có thể dùng Ollama local để thử luồng báo cáo.

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PE_OLLAMA_URL = 'http://127.0.0.1:11434'
& .\.venv\Scripts\python.exe -m streamlit run streamlit_app.py
```
