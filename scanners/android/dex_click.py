from dataclasses import dataclass
import re
from struct import error as StructError, unpack_from
from time import monotonic

from scanners.android.dex_exec import (
    FOG_OWNER, INVOKES, FogLiteral, decoded_command, instructions, jump_targets, registers,
)


VIEW = b"Landroid/view/View;"
LISTENER = b"Landroid/view/View$OnClickListener;"
RUNNABLE = b"Ljava/lang/Runnable;"
TIMER_TASK = b"Ljava/util/TimerTask;"
VIEW_OWNERS = {VIEW, *(b"Landroid/widget/" + name + b";" for name in (
    b"LinearLayout", b"FrameLayout", b"RelativeLayout", b"TextView", b"Button", b"ImageView", b"ImageButton",
))}


@dataclass(frozen=True)
class Instance:
    type_index: int
    offset: int


def method_code(index, code):
    size = unpack_from("<I", index.data, code + 12)[0]
    if size > 8192:
        raise ValueError("DEX method exceeds click trace limit")
    return size, list(instructions(index.data, code + 16, size))


def object_move(op, words):
    reg = words[0] >> 8
    if op == 0x07:
        return reg & 15, reg >> 4
    if op == 0x08:
        return reg, words[1]
    return words[1], words[2]


def destination(op, words):
    reg = words[0] >> 8
    if op in {0x00, 0x1d, 0x1e, 0x1f, *range(0x0e, 0x12), *range(0x24, 0x2d),
              *range(0x32, 0x3e), *range(0x4b, 0x52), *range(0x59, 0x60), *range(0x67, 0x6e),
              *INVOKES, *range(0xfa, 0xfe)}:
        return None
    if op in {0x01, 0x04, 0x07, 0x12, 0x20, 0x21, 0x23, *range(0x52, 0x59),
              *range(0x7b, 0x90), *range(0xb0, 0xd8)}:
        return reg & 15
    if op in {0x03, 0x06, 0x09}:
        return words[1]
    return reg


def field_accessor(index, definition):
    if not definition:
        return None
    access, code = definition
    if not access & 0x08 or unpack_from("<I", index.data, code + 12)[0] != 3:
        return None
    count, inputs = unpack_from("<HH", index.data, code)
    reg = count - inputs
    first, field, last = unpack_from("<HHH", index.data, code + 16)
    value, obj = first >> 8 & 15, first >> 12
    if obj == reg and inputs == 1 and first & 255 == 0x54 and last == (value << 8 | 0x11):
        return "get", field
    if obj == reg and inputs == 2 and value == reg + 1 and first & 255 == 0x5b and last == 0x0e:
        return "put", field
    return None


def click_edges(index, code, definitions, target_method, target_type, target_name):
    size, decoded = method_code(index, code)
    boundaries = jump_targets(index.data, code, size, decoded)
    count, params = unpack_from("<HH", index.data, code)
    values = {i: ("parameter", i) for i in range(count - params, count)}
    objects = {}
    pending = None
    views = {}
    labels = {}
    events = []
    prefix = True
    dialog = False
    for pos, op, words, _ in decoded:
        if pos in boundaries:
            values.clear()
            objects.clear()
            pending = None
            prefix = False
        reg = words[0] >> 8
        written = destination(op, words)
        move = object_move(op, words) if op in {0x07, 0x08, 0x09} else None
        moved_view = views.get(move[1]) if move else None
        if written is not None:
            views.pop(written, None)
        if move:
            dest, source = move
            values[dest] = values.get(source)
            if moved_view is not None and (prefix or dest == source):
                views[dest] = moved_view
        elif op in {0x0a, 0x0b, 0x0c}:
            values[reg] = pending
            if prefix and isinstance(pending, tuple) and pending[0] == "view":
                views[reg] = pending[1]
        elif op == 0x22:
            values[reg] = Instance(words[1], pos)
        elif op in {0x1a, 0x1b}:
            key = words[1] if op == 0x1a else words[1] | words[2] << 16
            values[reg] = index.string(key).decode("utf-8", errors="replace")
        elif op in {0x13, 0x16}:
            values[reg] = words[1] if words[1] < 0x8000 else words[1] - 0x10000
        elif op in {0x14, 0x17}:
            values[reg] = words[1] | words[2] << 16
        elif op == 0x54:
            obj = values.get(reg >> 4)
            values[reg & 15] = objects.get((obj, words[1]), ("field", obj, words[1])) if obj is not None else None
        elif op in INVOKES:
            ref = words[1]
            owner, name, prototype, _ = index.method(ref)
            args = registers(op, words)
            operands = [values.get(register) for register in args]
            first = operands[0] if operands else None
            second = operands[1] if len(operands) > 1 else None
            callback = isinstance(second, Instance) and second.type_index == target_type
            pending = None
            if ref == target_method:
                events.append({"event": "direct"})
            elif target_name == b"run" and callback:
                if name == b"runOnUiThread" and prototype == (RUNNABLE,):
                    events.append({"event": "ui_thread"})
                elif owner == b"Ljava/util/Timer;" and name == b"schedule" and prototype == (TIMER_TASK, b"J"):
                    delay = operands[2] if len(operands) > 2 and isinstance(operands[2], int) else None
                    events.append({"event": "timer", "delay_ms": delay})
                elif owner == b"Landroid/os/Handler;" and name in {b"post", b"postDelayed"} and prototype[:1] == (RUNNABLE,):
                    events.append({"event": "handler"})
            elif target_name == b"onClick" and callback and owner in VIEW_OWNERS and name == b"setOnClickListener" and prototype == (LISTENER,):
                events.append({"event": "click", "view_id": views.get(args[0])})
            if name == b"findViewById" and prototype == (b"I",) and isinstance(second, int) and prefix:
                pending = ("view", second)
            elif name == b"setText" and owner in VIEW_OWNERS and second is not None and args[0] in views:
                view_id = views[args[0]]
                labels[view_id] = second if labels.get(view_id, second) == second else None
            elif owner == FOG_OWNER and name == b"decrypt" and prototype == (b"Ljava/lang/String;",) and isinstance(first, str):
                pending = (FogLiteral(first.encode("utf-8")),)
            elif accessor := field_accessor(index, definitions.get(ref)):
                kind, field = accessor
                if first is not None:
                    if kind == "get":
                        pending = objects.get((first, field), ("field", first, field))
                    else:
                        objects[first, field] = second
            elif name != b"<init>":
                objects.clear()
            if owner in {b"Landroid/app/AlertDialog;", b"Landroid/app/Dialog;", b"Landroidx/appcompat/app/AlertDialog;"} and name == b"show":
                dialog = True
            continue
        elif written is not None:
            values.pop(written, None)
        pending = None
    for event in events:
        if event["event"] == "click":
            event["labels"] = labels
            event["dialog"] = dialog
    return events


def reverse_click(index, target_method, target_type, deadline):
    definitions = {method: (access, code) for _, method, access, code in index.definitions(deadline)}
    trail = []
    seen = set()
    for _ in range(5):
        if target_method in seen or monotonic() >= deadline:
            return None
        seen.add(target_method)
        _, name, _, _ = index.method(target_method)
        if name not in {b"onClick", b"run"} and not trail:
            return None
        target = re.escape(target_method.to_bytes(2, "little"))
        owner = re.escape(target_type.to_bytes(2, "little"))
        pattern = re.compile(rb"(?:\x22." + owner + rb"|[\x6e-\x72\x74-\x78]." + target + rb")", re.DOTALL)
        found = []
        for method, (_, code) in definitions.items():
            if monotonic() >= deadline:
                return None
            size = unpack_from("<I", index.data, code + 12)[0]
            if not pattern.search(index.data, code + 16, code + 16 + size * 2):
                continue
            try:
                edges = click_edges(index, code, definitions, target_method, target_type, name)
            except (ValueError, StructError):
                return None
            found.extend((method, edge) for edge in edges)
            if len(found) > 1:
                return None
        if len(found) != 1:
            return None
        target_method, edge = found[0]
        declaring, caller, _, _ = index.method(target_method)
        target_type = unpack_from("<H", index.data, index.method_start + target_method * 8)[0]
        trail.append({"event": edge["event"], "class": declaring.decode("ascii", errors="replace").strip("L;").replace("/", ".")[:180],
                      "method": caller.decode("ascii", errors="replace")[:80], **edge})
        if edge["event"] == "click":
            return trail
    return None


def clicked_label(trail, layout_children, decoder_verified):
    event = trail[-1]
    parent = event.get("view_id")
    candidates = {parent} if parent is not None else set()
    if parent in layout_children:
        candidates.update(layout_children[parent])
    labels = {text for key in candidates if (text := decoded_command(event["labels"].get(key), decoder_verified))}
    if len(labels) == 1:
        label = labels.pop()
        if re.fullmatch(r"[\w .'-]{1,32}", label):
            return label
    return None


def reset_message(trail, button, decoder_verified):
    if not button or not trail[-1].get("dialog"):
        return False
    for value in trail[-1]["labels"].values():
        message = decoded_command(value, decoder_verified)
        for sentence in re.split(r"(?<=[.!?])\s+", message or ""):
            if (re.search(rf"\b{re.escape(button)}\b", sentence, re.IGNORECASE)
                    and re.search(r"\b(?:clear|reset|delete) (?:all )?(?:its|the app's|app(?:lication)?) data\b", sentence, re.IGNORECASE)):
                return True
    return False
