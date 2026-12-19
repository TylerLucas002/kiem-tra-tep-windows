import base64
import hashlib
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import zlib

from core.scan_limits import MAX_UPLOAD_BYTES, UPLOAD_PART_BYTES


def read_part(packet):
    upload_id = packet.get("id")
    size = packet.get("size")
    offset = packet.get("offset")
    if not isinstance(upload_id, str) or not re.fullmatch(r"[a-f0-9]{32}", upload_id):
        raise ValueError("Mã lượt tải không hợp lệ.")
    if type(size) is not int or not 0 < size <= MAX_UPLOAD_BYTES:
        raise ValueError("Dung lượng tệp không hợp lệ.")
    if type(offset) is not int or not 0 <= offset < size or offset % UPLOAD_PART_BYTES:
        raise ValueError("Vị trí phần tải không hợp lệ.")
    return upload_id, size, offset


def decode_part(packet, length):
    data = packet.get("data")
    if not isinstance(data, str) or len(data) > 4 * ((length + 2) // 3):
        raise ValueError("Phần tải vượt kích thước cho phép.")
    try:
        raw = base64.b64decode(data, validate=True)
        if packet.get("encoding") == "deflate":
            inflater = zlib.decompressobj()
            raw = inflater.decompress(raw, length + 1)
            if not inflater.eof or inflater.unused_data:
                raise ValueError("Phần tải nén không hợp lệ.")
        elif packet.get("encoding") != "raw":
            raise ValueError("Định dạng phần tải không hợp lệ.")
    except (ValueError, zlib.error) as error:
        raise ValueError("Web chưa đọc được dữ liệu của phần tải.") from error
    if len(raw) != length:
        raise ValueError("Phần tải chưa đủ dữ liệu.")
    return raw


class UploadParts:
    def __init__(self, upload_id, size, name):
        if not isinstance(name, str) or not name.strip() or len(name) > 255:
            raise ValueError("Tên tệp không hợp lệ.")
        self.id = upload_id
        self.size = size
        self.name = " ".join(name.splitlines())
        self.received = 0
        self.digest = hashlib.sha256()
        self.directory = TemporaryDirectory(prefix="scan-parts-")
        self.path = Path(self.directory.name) / "sample.bin"
        self.looks_like_pe = False

    def append(self, packet, size, offset):
        if size != self.size or offset > self.received:
            raise ValueError("Thứ tự các phần tải không khớp.")
        if offset < self.received:
            return  # A retry may reach the server after the original acknowledgement was lost.
        raw = decode_part(packet, min(UPLOAD_PART_BYTES, size - offset))
        if offset == 0 and raw.startswith(b"MZ"):
            self.looks_like_pe = True
            self.path = self.path.with_suffix(".exe")
        with self.path.open("ab") as target:
            target.write(raw)
        self.digest.update(raw)
        self.received += len(raw)

    def close(self):
        self.directory.cleanup()
