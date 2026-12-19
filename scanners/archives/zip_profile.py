from zipfile import BadZipFile, ZipFile

from core.scan_limits import MAX_CLAMAV_SCAN_MB, MIB


MAX_ZIP_METADATA_BYTES = 512 * 1024
ZIP_HEADERS = {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}
ZIP_SIZE_WARNING = "Bảng thông tin ZIP khai báo dung lượng giải nén rất lớn so với tệp tải lên. Giải nén có thể làm máy quá tải."
ZIP_NESTED_WARNING = "Tệp ZIP chứa nhiều tệp nén được khóa bằng mật khẩu. Web chưa đọc được các lớp bên trong để kiểm tra dung lượng giải nén."


class ZipMetadataLimit(Exception):
    pass


class BoundedZipReader:
    """Limit directory data loaded by ZipFile before reading any members."""

    def __init__(self, source):
        self.source = source
        self.remaining = MAX_ZIP_METADATA_BYTES
        self.seek = source.seek
        self.tell = source.tell
        self.seekable = source.seekable

    def read(self, size=-1):
        if self.remaining is None:
            return self.source.read(size)
        limit = self.remaining + 1
        data = self.source.read(limit if size < 0 else min(size, limit))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ZipMetadataLimit
        return data


def inspect_zip_profile(sample, size):
    with sample.open("rb") as source:
        if source.read(4) not in ZIP_HEADERS:
            return None
        try:
            with ZipFile(BoundedZipReader(source)) as archive:
                files = [entry for entry in archive.infolist() if not entry.is_dir()]
                apk_metadata = {"android_manifest": True} if any(entry.filename == "AndroidManifest.xml" for entry in files) else {}
                encrypted = sum(bool(entry.flag_bits & 1) for entry in files)
                sealed_archives = sum(
                    bool(entry.flag_bits & 1) and entry.filename.lower().endswith(".zip") for entry in files
                )
                declared_size = sum(entry.file_size for entry in files)
        except ZipMetadataLimit:
            return {"status": "limited", "detail": "Bảng thông tin ZIP vượt giới hạn đọc an toàn."}
        except (BadZipFile, NotImplementedError, UnicodeError, ValueError):
            return {"status": "failure", "detail": "Chưa đọc được bảng thông tin ZIP."}
    if declared_size > MAX_CLAMAV_SCAN_MB * MIB and declared_size > 500 * size:
        return {"status": "suspicious", "detail": ZIP_SIZE_WARNING}
    if sealed_archives >= 2:
        return {"status": "suspicious", "detail": ZIP_NESTED_WARNING}
    if encrypted:
        return {"status": "partial", "detail": "Bảng thông tin ZIP ghi nhận có mục bị khóa bằng mật khẩu.", **apk_metadata}
    return {"status": "completed", "detail": "Đã đọc bảng thông tin ZIP mà không giải nén nội dung.", **apk_metadata}
