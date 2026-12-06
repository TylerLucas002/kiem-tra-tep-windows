import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


SHA256 = re.compile(r"[0-9a-f]{64}")


class VendorReportNotFound(ValueError):
    pass


class VendorAccessDenied(ValueError):
    pass


def request_file_data(digest, api_key, *, max_bytes, suffix=""):
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise ValueError("SHA-256 của tệp không hợp lệ.")
    request = Request(f"https://www.virustotal.com/api/v3/files/{digest}{suffix}", headers={"x-apikey": api_key}, method="GET")
    try:
        with urlopen(request, timeout=12) as response:
            return response.read(max_bytes + 1)
    except HTTPError as error:
        if error.code == 404:
            raise VendorReportNotFound("VirusTotal chưa có báo cáo cho SHA-256 của tệp này.") from error
        if error.code == 429:
            raise ValueError("VirusTotal đã chạm giới hạn lượt tra cứu. Hãy thử lại sau.") from error
        if error.code in {401, 403}:
            raise VendorAccessDenied("VirusTotal chưa chấp nhận khóa API của ứng dụng.") from error
        raise ValueError("VirusTotal chưa trả được báo cáo. Hãy thử lại sau.") from error
    except (URLError, TimeoutError, OSError) as error:
        raise ValueError("Chưa kết nối được với VirusTotal. Hãy thử lại sau.") from error
