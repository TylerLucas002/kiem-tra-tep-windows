"""Read Python syntax and report a bounded set of static observations."""

import ast
from io import BytesIO
import json
from pathlib import Path, PurePath
import re
import sys
from tokenize import detect_encoding

if __name__ == "__main__" and sys.flags.isolated:
    # Only load the analysis module from the trusted application directory.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scanners.documents.python_password_flow import trace_passwords


PYTHON_SOURCE = "Đọc mã Python"
MAX_SOURCE_BYTES = 512 * 1024
SOURCE_LANGUAGES = {
    ".py": "Python", ".pyw": "Python", ".ps1": "PowerShell", ".psm1": "PowerShell",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".ts": "TypeScript",
    ".sh": "Shell", ".bash": "Shell", ".bat": "Batch", ".cmd": "Batch",
    ".vbs": "VBScript", ".rb": "Ruby", ".php": "PHP", ".pl": "Perl", ".lua": "Lua",
    ".java": "Java", ".cs": "C#", ".go": "Go", ".rs": "Rust", ".c": "C", ".cpp": "C++",
}
PYTHON_SHEBANG = re.compile(rb"(?:^|[/\s])pythonw?(?:\d+(?:\.\d+)?)?(?=\s|$)")
CAPABILITIES = {
    "nhập mật khẩu": {"getpass.getpass"},
    "chuẩn bị yêu cầu mạng": {"urllib.request.Request"},
    "gửi yêu cầu mạng": {
        "urllib.request.urlopen", "urllib.request.urlretrieve",
        "requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post",
        "httpx.request", "socket.create_connection",
    },
    "mở tệp": {"open", "builtins.open", "io.open"},
    "chạy chương trình hoặc lệnh": {"os.system", "subprocess.run", "subprocess.Popen", "subprocess.call",
                                   "subprocess.check_call", "subprocess.check_output"},
    "đánh giá hoặc chạy mã động": {"eval", "exec", "builtins.eval", "builtins.exec"},
}
DYNAMIC_INPUTS = {
    "input", "builtins.input", "urllib.request.urlopen", "requests.get", "requests.post",
    "httpx.get", "httpx.post", "base64.b64decode", "base64.urlsafe_b64decode",
}


def source_language(filename, first_line):
    if first_line.startswith(b"#!"):
        if PYTHON_SHEBANG.search(first_line[2:]):
            return "Python"
        return SOURCE_LANGUAGES.get(PurePath(filename).suffix.lower(), "script")
    return SOURCE_LANGUAGES.get(PurePath(filename).suffix.lower())


def imported_names(nodes):
    imports = {}
    shadowed = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            names = [(alias.asname or alias.name.split(".")[0], alias.name if alias.asname else alias.name.split(".")[0])
                     for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [(alias.asname or alias.name, f"{node.module}.{alias.name}") for alias in node.names]
        else:
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                shadowed.add(node.id)
            elif isinstance(node, ast.arg):
                shadowed.add(node.arg)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                shadowed.add(node.name)
            continue
        for local, original in names:
            if local in imports and imports[local] != original:
                shadowed.add(local)
            imports[local] = original
    return imports, shadowed


def qualified_name(node, imports, shadowed):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name) and node.id not in shadowed:
        return ".".join((imports.get(node.id, node.id), *reversed(parts)))
    return ""


def scan_python(data):
    if len(data) > MAX_SOURCE_BYTES:
        return {"status": "limited", "detail": "Bộ đọc mã Python áp dụng cho tệp tới 512 KiB."}
    try:
        encoding, _ = detect_encoding(BytesIO(data).readline)
        tree = ast.parse(data.decode(encoding))
    except (SyntaxError, UnicodeError, LookupError, ValueError, RecursionError):
        return {"status": "partial", "detail": "Chưa đọc được cú pháp Python. Tệp có thể dùng cú pháp hoặc mã hóa chưa hỗ trợ."}

    nodes = list(ast.walk(tree))
    imports, shadowed = imported_names(nodes)
    calls = [
        (qualified_name(node.func, imports, shadowed), node)
        for node in nodes if isinstance(node, ast.Call)
    ]
    observed = []
    for description, names in CAPABILITIES.items():
        sites = [(node.lineno, name) for name, node in calls if name in names]
        if sites:
            line, api = min(sites)
            observed.append({"description": description, "api": api, "line": line})

    warnings = []
    for name, node in calls:
        if name not in CAPABILITIES["đánh giá hoặc chạy mã động"]:
            continue
        argument = next(iter(node.args), None)
        if argument is not None and any(
            isinstance(child, ast.Call) and qualified_name(child.func, imports, shadowed) in DYNAMIC_INPUTS
            for child in ast.walk(argument)
        ):
            warnings.append(
                f"Dòng {node.lineno} có lời gọi chạy hoặc đánh giá mã động với đối số chứa thao tác đọc hoặc giải mã dữ liệu."
            )
            if len(warnings) == 3:
                break

    password_trace = trace_passwords(tree)
    for flow in password_trace.get("flows", []):
        if flow["scheme"] == "HTTP":
            warning = f"Dòng {flow['send_line']} có đường gửi mật khẩu qua HTTP không mã hóa."
            if warning not in warnings:
                warnings.append(warning)
    detail = "Đã đọc cú pháp và kiểm tra các lời gọi Python nhận diện được."
    if password_trace.get("flows"):
        detail += " Có đường truyền dữ liệu mật khẩu tới lời gọi gửi yêu cầu mạng trong mã."
    if not warnings:
        detail += " Chưa khớp quy tắc cảnh báo Python đang dùng."
    capability = "Có thể " + ", ".join(item["description"] for item in observed) + "." if observed else ""
    return {"status": "suspicious" if warnings else "completed", "detail": detail,
            "observations": observed, "warnings": warnings, "capability": capability, "password_trace": password_trace}


if __name__ == "__main__":
    print(json.dumps(scan_python(sys.stdin.buffer.read(MAX_SOURCE_BYTES + 1))))
