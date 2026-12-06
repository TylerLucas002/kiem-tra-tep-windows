from hashlib import sha256
from struct import pack

import pefile
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RIP, UC_X86_REG_RSP


DEMO_FILE = "sandbox_demo.exe"
DEMO_SHA256 = "e14c65b83dba3dd2f5fa32b40237906caf5b1827be1c6764b262b24771fed7aa"
PAGE_SIZE = 4096
MAX_DEMO_BYTES = 64 * 1024
STACK_BASE = 0x100000
STACK_SIZE = 64 * 1024
RETURN_ADDRESS = 0x200000
MESSAGE_SIZE = 32


def run_sandbox_demo(sample):
    try:
        with sample.open("rb") as source:
            image = source.read(MAX_DEMO_BYTES + 1)
        if len(image) > MAX_DEMO_BYTES or sha256(image).hexdigest() != DEMO_SHA256:
            return {"kind": "demo", "status": "skipped", "detail": "SHA-256 chưa khớp mẫu lành được phép chạy."}
        message, exit_code = _emulate_demo(image)
    except (OSError, ValueError, UcError, pefile.PEFormatError):
        return {"kind": "demo", "status": "failure", "detail": "Lượt giả lập chưa thu được kết quả chạy mẫu lành."}

    return {
        "kind": "demo", "status": "completed", "message": message, "exit_code": exit_code,
        "detail": (
            f"Mẫu lành chạy trong bộ giả lập x64, ghi chuỗi {message} vào bộ nhớ ảo và kết thúc với mã {exit_code}. "
            "Lượt chạy chỉ có bộ nhớ ảo, với số lệnh và thời gian xử lý giới hạn."
        ),
    }


def _emulate_demo(image):
    with pefile.PE(data=image) as program:
        header = program.OPTIONAL_HEADER
        base = header.ImageBase
        vm = Uc(UC_ARCH_X86, UC_MODE_64)
        vm.mem_map(base, header.SizeOfImage, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_write(base, program.get_memory_mapped_image())
        vm.mem_protect(base, header.SizeOfImage, UC_PROT_READ)
        for section in program.sections:
            protection = UC_PROT_READ
            if section.Characteristics & pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_EXECUTE"]:
                protection |= UC_PROT_EXEC
            if section.Characteristics & pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_WRITE"]:
                protection |= UC_PROT_WRITE
            size = (section.Misc_VirtualSize + PAGE_SIZE - 1) // PAGE_SIZE * PAGE_SIZE
            if size:
                vm.mem_protect(base + section.VirtualAddress, size, protection)

        message_address = next(
            base + symbol.address for symbol in program.DIRECTORY_ENTRY_EXPORT.symbols if symbol.name == b"sandbox_message"
        )
        before = bytes(vm.mem_read(message_address, MESSAGE_SIZE))
        vm.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        stack_top = STACK_BASE + STACK_SIZE - 8
        vm.mem_write(stack_top, pack("<Q", RETURN_ADDRESS))
        vm.reg_write(UC_X86_REG_RSP, stack_top)
        vm.emu_start(base + header.AddressOfEntryPoint, RETURN_ADDRESS, timeout=500_000, count=2048)
        written = bytes(vm.mem_read(message_address, MESSAGE_SIZE))
        if vm.reg_read(UC_X86_REG_RIP) != RETURN_ADDRESS or written == before:
            raise ValueError("Emulation did not return with a new observation")
        return written.split(b"\0", 1)[0].decode("ascii"), vm.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
