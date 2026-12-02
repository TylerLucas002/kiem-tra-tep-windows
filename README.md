# Kiểm tra tệp Windows

Web đọc cấu trúc PE của tệp `.exe` tối đa 10 MB và đối chiếu SHA-256 với một danh sách chữ ký đã xác minh. Tệp được xử lý trong bộ nhớ và không được chạy. Bản Streamlit dùng `pefile` để đọc tệp trực tiếp. Hai tệp mẫu lành có báo cáo đã lưu từ Ghidra và Ollama để người xem thử ngay. Ô tên họ chỉ xuất hiện khi khớp chữ ký trong bộ dữ liệu. [Nguồn chữ ký Akira, bảng 3](https://www.cisa.gov/sites/default/files/2024-04/aa24-109a-stopransomware-akira-ransomware_2.pdf#page=7)

## Triển khai

1. Mở [Streamlit Community Cloud](https://share.streamlit.io/), đăng nhập và kết nối tài khoản GitHub có quyền quản trị repo này. Nếu giữ repo riêng tư, cấp quyền truy cập repo riêng tư cho Streamlit.
2. Chọn **Create app → Yup, I have an app**. Chọn repo `kiem-tra-tep-windows`, branch `main`, và đường dẫn `streamlit_app.py`. Giữ Python 3.12 hoặc phiên bản mặc định tương thích. Có thể đặt subdomain `kiem-tra-tep-windows` nếu còn trống.
3. Bấm **Deploy**. Để thầy mở link trực tiếp từ repo riêng tư, vào **App settings → Sharing** và chọn **This app is public and searchable**. Mở thử link trong cửa sổ riêng tư và thử **Tệp mẫu** lẫn **Thử chữ ký mã độc**. Sau 12 giờ không có lượt truy cập, người xem có thể đánh thức app ngay trên trang. [Triển khai](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy) · [Chia sẻ](https://docs.streamlit.io/deploy/streamlit-community-cloud/share-your-app)

## Bật giải thích AI cho tệp tải lên

Tạo [API key Groq](https://console.groq.com/keys). Trong Streamlit, mở **App settings → Secrets** rồi lưu dòng sau với khóa thật của em. Khóa nằm trong Streamlit Secrets. App gửi các số liệu, dấu hiệu cố định hoặc nhãn họ đã khớp để LLM giải thích. Tên tệp, nội dung tệp và mã SHA-256 không nằm trong yêu cầu gửi LLM. [Groq Free Plan](https://console.groq.com/docs/rate-limits) · [Streamlit Secrets](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management)

```toml
GROQ_API_KEY = "DAN_KHOA_CUA_EM_VAO_DAY"
```

Sau khi kiểm tra, bấm **Giải thích kết quả bằng AI**. Kết luận và tên họ vẫn lấy từ đối chiếu chữ ký và các dấu hiệu cấu trúc. Các lượt kiểm tra vẫn hiện kết quả nếu dịch vụ AI hết hạn mức.

## Chạy trên máy của em

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m streamlit run streamlit_app.py
```
