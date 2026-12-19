from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock

from scanners.windows.pe_scan import inspect_dense_entry


class PEIndicatorTests(TestCase):
    def test_dense_entry_needs_an_executable_region_and_multiple_import_signals(self):
        region = SimpleNamespace(
            Characteristics=0x20000000, SizeOfRawData=32768, PointerToRawData=1024,
            get_entropy=Mock(return_value=7.6),
        )
        pe = SimpleNamespace(
            OPTIONAL_HEADER=SimpleNamespace(AddressOfEntryPoint=0x1000), get_section_by_rva=Mock(return_value=region),
        )
        imports = {"isdebuggerpresent", "createprocessw"}
        self.assertIsNone(inspect_dense_entry(pe, {"isdebuggerpresent"}, 65536))
        self.assertIsNone(inspect_dense_entry(pe, imports, 32768))
        self.assertIn("7.60/8", inspect_dense_entry(pe, imports, 65536))
        region.get_entropy.return_value = 6.9
        self.assertIsNone(inspect_dense_entry(pe, imports, 65536))
