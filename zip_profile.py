from zipfile import BadZipFile, ZipFile

from scan_limits import MAX_CLAMAV_SCAN_MB, MIB


MAX_ZIP_PROFILE_BYTES = 2 * MIB
ZIP_HEADERS = {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}
ZIP_SIZE_WARNING = "Bảng thông tin ZIP khai báo dung lượng giải nén rất lớn so với tệp tải lên. Giải nén có thể làm máy quá tải."
ZIP_NESTED_WARNING = "Tệp ZIP chứa nhiều tệp nén được khóa bằng mật khẩu. Web chưa đọc được các lớp bên trong để kiểm tra dung lượng giải nén."


def inspect_zip_profile(sample, size):
    with sample.open("rb") as source:
        if source.read(4) not in ZIP_HEADERS:
            return None
        if size > MAX_ZIP_PROFILE_BYTES:
            return {"status": "limited", "detail": "Bước đọc thông tin ZIP chỉ áp dụng cho tệp tối đa 2 MB. Xem thêm kết quả ClamAV."}
        try:
            with ZipFile(source) as archive:
                files = [entry for entry in archive.infolist() if not entry.is_dir()]
                encrypted = sum(bool(entry.flag_bits & 1) for entry in files)
                sealed_archives = sum(
                    bool(entry.flag_bits & 1) and entry.filename.lower().endswith(".zip") for entry in files
                )
                declared_size = sum(entry.file_size for entry in files)
        except (BadZipFile, NotImplementedError, UnicodeError, ValueError):
            return {"status": "failure", "detail": "Chưa đọc được bảng thông tin ZIP."}
    if declared_size > MAX_CLAMAV_SCAN_MB * MIB and declared_size > 500 * size:
        return {"status": "suspicious", "detail": ZIP_SIZE_WARNING}
    if sealed_archives >= 2:
        return {"status": "suspicious", "detail": ZIP_NESTED_WARNING}
    if encrypted:
        return {"status": "partial", "detail": "ZIP có nội dung được khóa. Web chỉ đọc bảng thông tin bên ngoài."}
    return {"status": "completed", "detail": "Đã đọc bảng thông tin ZIP mà không giải nén nội dung."}
