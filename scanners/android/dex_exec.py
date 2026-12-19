from base64 import b64decode
from binascii import Error as Base64Error
from dataclasses import dataclass
from hashlib import sha256
import re
from struct import Struct, error as StructError, unpack_from
from time import monotonic


METHOD_ID = Struct("<HHI")
FOG_OWNER = b"Lcom/github/megatronking/stringfog/xor/StringFogImpl;"
BUILDER = b"Ljava/lang/StringBuilder;"
PACKAGE_NAME = object()
APPLICATION_CONTEXT = object()
MAX_CALL_SITES = 16
# Fingerprint of the known StringFog helper's three method bodies, with pool references resolved.
FOG_BODY_HASH = "60bff15a0f1e4539bbd7306d15247c69aa502dd81fabc16680d7f616a9970b08"
FOG_PROTOTYPES = {
    (b"decrypt", (b"Ljava/lang/String;",)),
    (b"decrypt", (b"Ljava/lang/String;", b"Ljava/lang/String;")),
    (b"xor", (b"[B", b"Ljava/lang/String;")),
}

# Instruction widths in 16-bit code units, per the Android Dalvik bytecode reference.
WIDTHS = {
    **dict.fromkeys((0x00, 0x01, 0x04, 0x07, *range(0x0a, 0x13), 0x1d, 0x1e, 0x21, 0x27, 0x28,
                    *range(0x7b, 0x90), *range(0xb0, 0xd0)), 1),
    **dict.fromkeys((0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f, 0x20, 0x22, 0x23, 0x29,
                    *range(0x2d, 0x3e), *range(0x44, 0x6e), *range(0x90, 0xb0), *range(0xd0, 0xe3), 0xfe, 0xff), 2),
    **dict.fromkeys((0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, *range(0x24, 0x27), *range(0x2a, 0x2d),
                    *range(0x6e, 0x73), *range(0x74, 0x79), 0xfc, 0xfd), 3),
    0xfa: 4, 0xfb: 4, 0x18: 5,
}
INVOKES = {*range(0x6e, 0x73), *range(0x74, 0x79)}


def leb128(data, offset, *, signed=False):
    if not 0 <= offset < len(data):
        raise ValueError("Invalid DEX data offset")
    value = 0
    for shift, byte in enumerate(data[offset:offset + 5]):
        value |= (byte & 127) << (7 * shift)
        if byte < 128:
            if signed and byte & 64:
                value -= 1 << (7 * (shift + 1))
            return value, offset + shift + 1
    raise ValueError("Invalid DEX variable-length integer")


class DexIndex:
    def __init__(self, data):
        if len(data) < 112 or not re.fullmatch(rb"dex\n(?:035|037|038|039|040)\x00", data[:8]):
            raise ValueError("Unsupported DEX header")
        if unpack_from("<III", data, 32) != (len(data), 112, 0x12345678):
            raise ValueError("Invalid DEX size or byte order")
        self.data = data
        self.data_start = max(112, unpack_from("<I", data, 108)[0])
        self.strings, self.string_start = self.table(56, 4, 250_000)
        self.types, self.type_start = self.table(64, 4, 65_535)
        self.methods, self.method_start = self.table(88, METHOD_ID.size, 65_536)

    def table(self, field, size, limit):
        count, offset = unpack_from("<II", self.data, field)
        if count > limit or (count and (offset < 112 or offset + count * size > len(self.data))):
            raise ValueError("DEX table is outside the inspection scope")
        return count, offset

    def string(self, index):
        if index >= self.strings:
            raise ValueError("Invalid DEX string reference")
        offset = unpack_from("<I", self.data, self.string_start + 4 * index)[0]
        if offset < self.data_start:
            raise ValueError("Invalid DEX string offset")
        _, start = leb128(self.data, offset)
        end = self.data.find(b"\0", start, start + 256)
        return self.data[start:end] if end >= 0 else b""

    def descriptor(self, index):
        if index >= self.types:
            raise ValueError("Invalid DEX type reference")
        return self.string(unpack_from("<I", self.data, self.type_start + 4 * index)[0])

    def method(self, index):
        if index >= self.methods:
            raise ValueError("Invalid DEX method reference")
        owner, proto, name = METHOD_ID.unpack_from(self.data, self.method_start + index * METHOD_ID.size)
        count, start = self.table(72, 12, 65_535)
        if proto >= count:
            raise ValueError("Invalid DEX method prototype")
        _, return_type, parameter_start = unpack_from("<III", self.data, start + proto * 12)
        parameters = []
        if parameter_start:
            count = unpack_from("<I", self.data, parameter_start)[0]
            if count > 255:
                raise ValueError("DEX prototype exceeds the inspection scope")
            for position in range(count):
                index = unpack_from("<H", self.data, parameter_start + 4 + position * 2)[0]
                parameters.append(self.descriptor(index))
        return self.descriptor(owner), self.string(name), tuple(parameters), self.descriptor(return_type)

    def definitions(self, deadline):
        count, start = self.table(96, 32, 65_535)
        remaining = self.methods
        for row in range(start, start + count * 32, 32):
            if monotonic() >= deadline:
                raise TimeoutError
            owner = unpack_from("<I", self.data, row)[0]
            offset = unpack_from("<I", self.data, row + 24)[0]
            if not offset:
                continue
            counts = []
            for _ in range(4):
                size, offset = leb128(self.data, offset)
                counts.append(size)
            if max(counts[:2]) > 65_536 or sum(counts[2:]) > remaining:
                raise ValueError("Invalid DEX class data counts")
            remaining -= sum(counts[2:])
            for _ in range(2 * sum(counts[:2])):
                _, offset = leb128(self.data, offset)
            for size in counts[2:]:
                index = 0
                for _ in range(size):
                    delta, offset = leb128(self.data, offset)
                    access, offset = leb128(self.data, offset)
                    code, offset = leb128(self.data, offset)
                    index += delta
                    if code:
                        yield owner, index, access, code


def instructions(data, start, size):
    if start + size * 2 > len(data):
        raise ValueError("Truncated DEX code")
    position = 0
    while position < size:
        offset = start + position * 2
        first = unpack_from("<H", data, offset)[0]
        op = first & 255
        if not op and first:
            payload, count = first >> 8, unpack_from("<H", data, offset + 2)[0]
            if payload == 1:
                width = 4 + 2 * count
            elif payload == 2:
                width = 2 + 4 * count
            elif payload == 3:
                items = unpack_from("<I", data, offset + 4)[0]
                width = 4 + (count * items + 1) // 2
            else:
                raise ValueError("Unknown DEX payload")
            words = (first,)
        else:
            width = WIDTHS.get(op, 0)
            if not width:
                raise ValueError("Unknown DEX opcode")
            words = unpack_from(f"<{width}H", data, offset)
        if position + width > size:
            raise ValueError("Truncated DEX instruction")
        yield position, op, words, width
        position += width


def jump_targets(data, code, size, decoded):
    start = code + 16
    targets = set()
    for pos, op, words, width in decoded:
        if op in {0x28, 0x29, 0x2a, 0x2b, 0x2c, *range(0x32, 0x3e)}:
            targets.add(pos + width)
            offset = start + pos * 2
            if op in {0x2b, 0x2c}:
                payload = pos + unpack_from("<i", data, offset + 2)[0]
                if not 0 <= payload < size - 1:
                    raise ValueError("Invalid DEX switch offset")
                item_offset = start + payload * 2
                ident, count = unpack_from("<HH", data, item_offset)
                target_start = payload + (4 if op == 0x2b else 2 + count * 2)
                if ident != (0x100 if op == 0x2b else 0x200) or target_start + 2 * count > size:
                    raise ValueError("Invalid DEX switch data")
                targets.update(pos + delta for delta in unpack_from(f"<{count}i", data, start + target_start * 2))
            else:
                fmt, index = ("<b", 1) if op == 0x28 else ("<i", 2) if op == 0x2a else ("<h", 2)
                targets.add(pos + unpack_from(fmt, data, offset + index)[0])
        elif op in {0x0e, 0x0f, 0x10, 0x11, 0x27}:
            targets.add(pos + width)
    tries = unpack_from("<H", data, code + 6)[0]
    if tries:
        table = start + 2 * (size + (size & 1))
        handlers = table + tries * 8
        for i in {unpack_from("<H", data, table + j * 8 + 6)[0] for j in range(tries)}:
            count, offset = leb128(data, handlers + i, signed=True)
            if abs(count) > 1024:
                raise ValueError("Too many DEX catch handlers")
            for _ in range(abs(count)):
                _, offset = leb128(data, offset)
                target, offset = leb128(data, offset)
                targets.add(target)
            if count <= 0:
                target, _ = leb128(data, offset)
                targets.add(target)
    return targets


def registers(op, words):
    first, _, packed = words
    high = first >> 8
    if op >= 0x74:
        return tuple(range(packed, packed + high)) if high <= 5 else ()
    order = (packed & 15, packed >> 4 & 15, packed >> 8 & 15, packed >> 12, high & 15)
    return order[:high >> 4] if high >> 4 <= 5 else ()


@dataclass(frozen=True)
class FogLiteral:
    encoded: bytes


@dataclass
class StringBuilder:
    parts: tuple | None = None


def invoke_value(index, op, words, values):
    owner, name, args, result = index.method(words[1])
    params = [values.get(r) for r in registers(op, words)]
    if (owner, name, args) == (FOG_OWNER, b"decrypt", (b"Ljava/lang/String;",)) and len(params) == 1:
        if isinstance(params[0], str):
            return (FogLiteral(params[0].encode("utf-8")),)
    if owner == BUILDER and params and isinstance(params[0], StringBuilder):
        builder = params[0]
        if name == b"<init>" and not args:
            builder.parts = ()
        elif name in {b"<init>", b"append"} and args == (b"Ljava/lang/String;",) and len(params) == 2:
            previous = () if name == b"<init>" else builder.parts
            extra = (params[1],) if isinstance(params[1], str) else (PACKAGE_NAME,) if params[1] is PACKAGE_NAME else params[1]
            if previous is not None and isinstance(extra, tuple) and len(previous) + len(extra) <= 16:
                builder.parts = previous + extra
            else:
                builder.parts = None
            return builder if name == b"append" else None
        elif name == b"toString" and not args:
            return builder.parts
        else:
            builder.parts = None
    if name == b"getApplicationContext" and not args and result == b"Landroid/content/Context;":
        return APPLICATION_CONTEXT
    if owner == b"Landroid/content/Context;" and name == b"getPackageName" and not args and params == [APPLICATION_CONTEXT]:
        return PACKAGE_NAME
    for item in params:
        if isinstance(item, StringBuilder):
            item.parts = None
    return None


def call_arguments(index, code, size, exec_ids):
    decoded = list(instructions(index.data, code + 16, size))
    blocks = jump_targets(index.data, code, size, decoded)
    values = {}
    pending = None
    for pos, op, words, _ in decoded:
        if pos in blocks:
            values.clear()
            pending = None
        first = words[0]
        reg = first >> 8
        if op in {0x1a, 0x1b}:
            key = words[1] if op == 0x1a else words[1] | words[2] << 16
            values[reg] = index.string(key).decode("utf-8", errors="replace")
        elif op in {0x07, 0x08, 0x09}:
            dest, source = (reg & 15, reg >> 4) if op == 0x07 else (reg, words[1]) if op == 0x08 else (words[1], words[2])
            values[dest] = values.get(source)
        elif op == 0x22:
            values[reg] = StringBuilder() if index.descriptor(words[1]) == BUILDER else None
        elif op == 0x0c:
            values[reg] = pending
        elif op in {0x0a, 0x0b, 0x0d, *range(0x60, 0x67), *range(0x52, 0x59)}:
            dest = reg & 15 if 0x52 <= op <= 0x58 else reg
            values.pop(dest, None)
            if op in {0x0b, 0x53, 0x61}:
                values.pop(dest + 1, None)
        elif op in INVOKES:
            if op in {0x6e, 0x74} and words[1] in exec_ids:
                args = registers(op, words)
                _, _, prototype, result = index.method(words[1])
                if len(args) >= 2 and prototype and result == b"Ljava/lang/Process;" and prototype[0] in {b"Ljava/lang/String;", b"[Ljava/lang/String;"}:
                    yield pos, values.get(args[1])
            pending = invoke_value(index, op, words, values)
            continue
        elif op not in {0x00, 0x1f}:
            values.clear()
        pending = None


def fingerprint_fog(index, definitions):
    normalized = []
    for method, access, code in definitions:
        _, name, params, result = index.method(method)
        if (name, params) not in FOG_PROTOTYPES:
            continue
        size = unpack_from("<I", index.data, code + 12)[0]
        if size > 128:
            return "unsupported"
        body = []
        for _, op, words, _ in instructions(index.data, code + 16, size):
            if op in INVOKES:
                body.append((words[0], index.method(words[1]), *words[2:]))
            elif op in {0x22, 0x1a}:
                pool_value = index.descriptor(words[1]) if op == 0x22 else index.string(words[1])
                body.append((words[0], pool_value))
            else:
                body.append(words)
        normalized.append((name, params, result, access & 0x8, body))
    if len(normalized) == len(FOG_PROTOTYPES):
        return sha256(repr(sorted(normalized)).encode("ascii")).hexdigest()
    return "unsupported"


def scan_exec_sites(index, exec_ids, fog_type, deadline):
    sites = []
    helper = []
    incomplete = False
    candidate = re.compile(rb"[\x6e\x74].(?:" + b"|".join(re.escape(key.to_bytes(2, "little")) for key in exec_ids) + rb")", re.DOTALL) if exec_ids else None
    for owner, method, access, code in index.definitions(deadline):
        if owner == fog_type:
            helper.append((method, access, code))
        if not candidate:
            continue
        size = unpack_from("<I", index.data, code + 12)[0]
        start = code + 16
        if not candidate.search(index.data, start, start + size * 2):
            continue
        if size > 8192 or len(sites) >= MAX_CALL_SITES:
            incomplete = True
            continue
        for pos, argument in call_arguments(index, code, size, exec_ids):
            if len(sites) == MAX_CALL_SITES:
                incomplete = True
                break
            owner_name, name, _, _ = index.method(method)
            sites.append((owner_name, name, pos * 2, argument, method, owner))
    return sites, fingerprint_fog(index, helper) if helper else None, incomplete


def scan_sensitive_calls(index, monitored, deadline):
    calls = {}
    limited = False
    if not monitored:
        return calls, limited
    if len(monitored) > 128:
        return calls, True
    keys = b"|".join(re.escape(key.to_bytes(2, "little")) for key in monitored)
    candidate = re.compile(rb"[\x6e-\x72\x74-\x78].(?:" + keys + rb")", re.DOTALL)
    parameter_words = {}
    try:
        for _, method, _, code in index.definitions(deadline):
            if monotonic() >= deadline:
                limited = True
                break
            register_count = unpack_from("<H", index.data, code)[0]
            size = unpack_from("<I", index.data, code + 12)[0]
            start = code + 16
            if not candidate.search(index.data, start, start + size * 2):
                continue
            if size > 8192:
                limited = True
                continue
            try:
                for offset, op, words, _ in instructions(index.data, start, size):
                    if op not in INVOKES or words[1] not in monitored:
                        continue
                    ref = words[1]
                    if ref not in parameter_words:
                        _, _, parameters, _ = index.method(ref)
                        parameter_words[ref] = sum(2 if item in {b"D", b"J"} else 1 for item in parameters)
                    needed = parameter_words[ref] + (op not in {0x71, 0x77})
                    if op >= 0x74:
                        valid = words[0] >> 8 == needed and (not needed or words[2] + needed <= register_count)
                    else:
                        used = registers(op, words)
                        valid = words[0] >> 12 <= 5 and len(used) == needed and all(reg < register_count for reg in used)
                    if not valid:
                        limited = True
                        continue
                    api = monitored[ref]
                    sites = calls.setdefault(api, [])
                    if len(sites) < 2:
                        owner, name, _, _ = index.method(method)
                        sites.append({
                            "class": owner.decode("ascii", errors="replace").removeprefix("L").removesuffix(";").replace("/", ".")[:140],
                            "method": name.decode("ascii", errors="replace")[:80], "offset": f"0x{offset * 2:x}",
                        })
            except (ValueError, StructError):
                limited = True
    except (TimeoutError, ValueError, StructError):
        limited = True
    return {api: sites for api, sites in calls.items() if sites}, limited


def decoded_command(argument, decoder_verified):
    if isinstance(argument, str):
        return argument
    if not isinstance(argument, tuple):
        return None
    parts = []
    for item in argument:
        if isinstance(item, FogLiteral) and decoder_verified:
            try:
                raw = b64decode(item.encoded, validate=True)
                parts.append(bytes(value ^ b"UTF-8"[i % 5] for i, value in enumerate(raw)).decode("ascii"))
            except (Base64Error, UnicodeError):
                return None
        elif item is PACKAGE_NAME:
            parts.append("<tên gói khi chạy>")
        elif isinstance(item, str):
            parts.append(item)
        else:
            return None
    return "".join(parts)


def describe_exec_site(dex_name, site, package, decoder_verified):
    owner, method, offset, argument = site
    command = decoded_command(argument, decoder_verified)
    detail = {
        "dex": dex_name, "offset": f"0x{offset:x}", "command": None,
        "class": owner.decode("ascii", errors="replace").removeprefix("L").removesuffix(";").replace("/", ".")[:180],
        "method": method.decode("ascii", errors="replace")[:80],
    }
    if command == "pm clear <tên gói khi chạy>" or (package and command == f"pm clear {package}"):
        detail.update(command=command, kind="app_data_reset")
        if command.endswith("<tên gói khi chạy>") and package:
            detail["example"] = f"pm clear {package}"
        if isinstance(argument, tuple) and any(isinstance(part, FogLiteral) for part in argument):
            detail["obfuscated"] = True
    elif command and re.fullmatch(r"(?:id|whoami|getprop(?: [A-Za-z0-9_.-]{1,80})?)", command.strip()):
        detail.update(command=command.strip(), kind="diagnostic")
    else:
        detail["kind"] = "unclassified" if command else "unresolved"
    return detail
