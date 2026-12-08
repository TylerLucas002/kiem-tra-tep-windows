from base64 import b64encode
from struct import pack
from types import SimpleNamespace
from unittest import TestCase

from dex_exec import FogLiteral, PACKAGE_NAME, call_arguments, describe_exec_site


class DexExecTests(TestCase):
    def trace(self, words):
        dex = SimpleNamespace(
            data=bytes(16) + pack(f"<{len(words)}H", *words),
            string=lambda index: b"id",
            method=lambda index: (b"Ljava/lang/Runtime;", b"exec", (b"Ljava/lang/String;",), b"Ljava/lang/Process;"),
        )
        return list(call_arguments(dex, 0, len(words), [1]))

    def test_argument_comes_from_an_actual_call_in_the_same_block(self):
        invoke = [0x206e, 1, 0x10]
        self.assertEqual(self.trace([0x011a, 0, *invoke, 0x0e]), [(2, "id")])
        self.assertEqual(self.trace([0x18, *invoke, 0, 0x0e]), [])  # The same bytes in a const-wide literal.
        self.assertEqual(self.trace([0x38, 4, 0x011a, 0, *invoke, 0x0e]), [(4, None)])  # A branch can skip the assignment.

    def test_runtime_package_and_verified_stringfog_are_reported_as_a_template(self):
        prefix = b"pm clear "
        encoded = b64encode(bytes(byte ^ b"UTF-8"[i % 5] for i, byte in enumerate(prefix)))
        call = (b"Lsample/Test;", b"run", 194, (FogLiteral(encoded), PACKAGE_NAME))
        site = describe_exec_site("classes2.dex", call, "sample.test", decoder_verified=True)
        self.assertEqual(site["kind"], "app_data_reset")
        self.assertEqual(site["command"], "pm clear <tên gói khi chạy>")
        self.assertEqual(site["example"], "pm clear sample.test")
        self.assertEqual(site["offset"], "0xc2")
        self.assertEqual(describe_exec_site("classes2.dex", call, "sample.test", False)["kind"], "unresolved")
