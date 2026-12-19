import base64
import hashlib
import unittest
from unittest.mock import patch
import zlib

from core.upload_parts import UploadParts, decode_part, read_part


UPLOAD_ID = "a" * 32


def part(offset, data, *, encoding="raw"):
    body = zlib.compress(data) if encoding == "deflate" else data
    return {"id": UPLOAD_ID, "size": 1027, "offset": offset, "encoding": encoding, "data": base64.b64encode(body).decode()}


class UploadPartsTests(unittest.TestCase):
    def test_mixed_parts_and_duplicate_retries_assemble_the_exact_file(self):
        first = b"MZ" + b"a" * 1022
        last = b"xyz"
        upload = UploadParts(UPLOAD_ID, 1027, "example.exe")
        self.addCleanup(upload.close)
        with patch("core.upload_parts.UPLOAD_PART_BYTES", 1024):
            for packet in (part(0, first, encoding="deflate"), part(0, first, encoding="deflate"), part(1024, last)):
                _, size, offset = read_part(packet)
                upload.append(packet, size, offset)
        self.assertEqual(upload.received, 1027)
        self.assertEqual(upload.path.read_bytes(), first + last)
        self.assertEqual(upload.digest.hexdigest(), hashlib.sha256(first + last).hexdigest())
        self.assertTrue(upload.looks_like_pe)
        upload.close()
        self.assertFalse(upload.path.exists())

    def test_rejects_out_of_order_and_wrong_length_parts(self):
        upload = UploadParts(UPLOAD_ID, 1027, "example.bin")
        self.addCleanup(upload.close)
        with patch("core.upload_parts.UPLOAD_PART_BYTES", 1024):
            with self.assertRaises(ValueError):
                upload.append(part(1024, b"xyz"), 1027, 1024)
            with self.assertRaises(ValueError):
                upload.append(part(0, b"short"), 1027, 0)
        self.assertEqual(upload.received, 0)

    def test_rejects_compressed_payload_that_expands_past_part_size(self):
        with self.assertRaises(ValueError):
            decode_part(part(0, b"z" * 4096, encoding="deflate"), 1024)


if __name__ == "__main__":
    unittest.main()
