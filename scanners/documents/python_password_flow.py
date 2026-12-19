"""Bounded static tracking of password input into recognized HTTP calls."""

import ast
from dataclasses import dataclass
import re
from urllib.parse import urljoin, urlsplit


MAX_STEPS = 12_000
MAX_CALL_DEPTH = 10
MAX_FLOWS = 6
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
HTTP_OPERATIONS = {method.lower() for method in HTTP_METHODS} | {"request"}
HTTP_CLIENTS = {"requests", "requests.Session", "httpx", "httpx.Client", "httpx.AsyncClient"}
HTTP_FIELDS = {"auth", "content", "cookies", "data", "files", "headers", "json", "params"}
PASSWORD_WORD = re.compile(r"password|passwd|passphrase|mật khẩu", re.IGNORECASE)
DATA_TRANSFORMS = {
    "urllib.parse.urlencode", "urllib.parse.quote", "urllib.parse.quote_plus",
    "json.dumps", "requests.auth.HTTPBasicAuth", "httpx.BasicAuth", "builtins.str", "builtins.bytes",
}


@dataclass(frozen=True)
class Request:
    url: str | None
    method: str | None
    sources: frozenset[int]
    line: int


@dataclass(frozen=True)
class Value:
    sources: frozenset[int] = frozenset()
    text: str | None = None
    reference: str = ""
    instance: tuple[int, str] | None = None
    request: Request | None = None
    entries: dict | None = None


UNKNOWN = Value()


def sources_of(values):
    return frozenset().union(*(value.sources for value in values))


def merge_values(left, right):
    if left == right:
        return left
    return Value(sources=left.sources | right.sources)


def joined_state(left, right):
    return {key: merge_values(left.get(key, UNKNOWN), right.get(key, UNKNOWN)) for key in left.keys() | right.keys()}


def combined_text(values):
    if all(value.text is not None for value in values):
        text = "".join(value.text for value in values)
        if len(text) <= 2048:
            return text
    return None


def endpoint(url):
    if url is None:
        return None, None
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None, None
    if parts.scheme not in {"http", "https"} or not host or not re.fullmatch(r"[a-z0-9.-]{1,253}", host, re.ASCII):
        return None, None
    return parts.scheme.upper(), host


class PasswordFlow:
    def __init__(self, tree):
        self.functions = {
            node.name: node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.classes = {
            node.name: {child.name: child for child in node.body if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))}
            for node in tree.body if isinstance(node, ast.ClassDef)
        }
        self.globals = {}
        self.fields = {}
        self.instance_count = 0
        self.steps = MAX_STEPS
        self.input_lines = set()
        self.flows = {}
        self.unresolved = False
        self.limited = False
        self.called_functions = set()

    def spend_step(self):
        self.steps -= 1
        if self.steps < 0:
            self.limited = True
            return False
        return True

    def bind(self, target, value, scope, depth):
        if isinstance(target, ast.Name):
            scope[target.id] = value
        elif isinstance(target, ast.Attribute):
            receiver = self.value(target.value, scope, depth)
            if receiver.instance:
                self.fields[(*receiver.instance, target.attr)] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for index, item in enumerate(target.elts):
                self.bind(item, (value.entries or {}).get(index, UNKNOWN), scope, depth)
        elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
            receiver = self.value(target.value, scope, depth)
            entries = {**(receiver.entries or {}), target.slice.value: value}
            self.bind(target.value, Value(sources=sources_of(entries.values()), entries=entries), scope, depth)

    def attribute(self, receiver, name):
        if receiver.instance:
            return self.fields.get((*receiver.instance, name), UNKNOWN)
        return Value(reference=f"{receiver.reference}.{name}") if receiver.reference else UNKNOWN

    def value(self, node, scope, depth=0):
        if node is None or not self.spend_step():
            return UNKNOWN
        if isinstance(node, ast.Name):
            return scope.get(node.id, self.globals.get(node.id, UNKNOWN))
        if isinstance(node, ast.Attribute):
            parent = self.value(node.value, scope, depth)
            return self.attribute(parent, node.attr)
        if isinstance(node, ast.Constant):
            return Value(text=node.value) if isinstance(node.value, str) and len(node.value) <= 2048 else UNKNOWN
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            if isinstance(node, ast.Dict):
                entries = {}
                present = []
                for key, expression in zip(node.keys, node.values):
                    value = self.value(expression, scope, depth)
                    present.append(value)
                    if isinstance(key, ast.Constant):
                        entries[key.value] = value
            else:
                present = [self.value(item, scope, depth) for item in node.elts]
                entries = dict(enumerate(present))
            return Value(sources=sources_of(present), entries=entries)
        if isinstance(node, ast.Subscript):
            container = self.value(node.value, scope, depth)
            if isinstance(node.slice, ast.Constant):
                if container.reference == "os.environ":
                    return self.password_input(node.lineno, self.value(node.slice, scope, depth))
                return (container.entries or {}).get(node.slice.value, UNKNOWN)
            if container.sources:
                self.unresolved = True
            return UNKNOWN
        if isinstance(node, ast.JoinedStr):
            parts = [self.value(item, scope, depth) for item in node.values]
            return Value(sources=sources_of(parts), text=combined_text(parts))
        if isinstance(node, ast.FormattedValue):
            value = self.value(node.value, scope, depth)
            return value if not node.format_spec and node.conversion == -1 else Value(sources=value.sources)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.value(node.left, scope, depth)
            right = self.value(node.right, scope, depth)
            return Value(sources=left.sources | right.sources, text=combined_text((left, right)))
        if isinstance(node, ast.IfExp):
            return merge_values(self.value(node.body, scope, depth), self.value(node.orelse, scope, depth))
        if isinstance(node, ast.UnaryOp):
            self.value(node.operand, scope, depth)
            return UNKNOWN
        if isinstance(node, ast.Compare):
            for operand in (node.left, *node.comparators):
                self.value(operand, scope, depth)
            return UNKNOWN
        if isinstance(node, ast.BoolOp):
            for operand in node.values:
                value = self.value(operand, scope, depth)
                if isinstance(operand, ast.Constant) and bool(operand.value) == isinstance(node.op, ast.Or):
                    return value
            return UNKNOWN
        if isinstance(node, ast.NamedExpr):
            value = self.value(node.value, scope, depth)
            self.bind(node.target, value, scope, depth)
            return value
        if isinstance(node, ast.Await):
            return self.value(node.value, scope, depth)
        if isinstance(node, ast.Call):
            return self.call(node, scope, depth)
        return UNKNOWN

    def password_input(self, line, prompt=None):
        if prompt is None or (prompt.text and PASSWORD_WORD.search(prompt.text)):
            self.input_lines.add(line)
            return Value(sources=frozenset({line}))
        return UNKNOWN

    def call(self, node, scope, depth):
        if isinstance(node.func, ast.Attribute):
            receiver = self.value(node.func.value, scope, depth)
            attribute = node.func.attr
            function = self.attribute(receiver, attribute)
        else:
            receiver, attribute = UNKNOWN, ""
            function = self.value(node.func, scope, depth)
        reference = function.reference
        args = [self.value(item, scope, depth) for item in node.args]
        keywords = {item.arg: self.value(item.value, scope, depth) for item in node.keywords}
        taint = sources_of((*args, *keywords.values()))
        first = args[0] if args else UNKNOWN
        second = args[1] if len(args) > 1 else UNKNOWN
        if reference == "getpass.getpass":
            return self.password_input(node.lineno)
        if reference in {"builtins.input", "os.getenv", "os.environ.get"}:
            key = "prompt" if reference == "builtins.input" else "key"
            return self.password_input(node.lineno, keywords.get(key, first))
        if reference in DATA_TRANSFORMS:
            return Value(sources=taint)
        if reference == "builtins.dict":
            entries = {**(first.entries or {}), **{key: value for key, value in keywords.items() if key is not None}}
            return Value(sources=taint, entries=entries)
        if reference == "urllib.parse.urljoin":
            try:
                text = urljoin(first.text, second.text)[:2048] if first.text is not None and second.text is not None else None
            except ValueError:
                text = None
            return Value(sources=taint, text=text)
        if attribute in {"encode", "decode", "strip"} and not (receiver.reference or receiver.instance):
            text = receiver.text.strip() if receiver.text is not None and attribute == "strip" and not args else None
            return Value(sources=receiver.sources, text=text)
        if reference == "urllib.request.build_opener":
            return Value(reference="urllib.request.OpenerDirector")
        if reference in HTTP_CLIENTS - {"requests", "httpx"}:
            return Value(reference=reference)
        if reference == "urllib.request.Request":
            url = keywords.get("url", first)
            data = keywords.get("data", second)
            method = keywords.get("method", UNKNOWN).text
            method = method.upper() if method else "POST" if data.sources or data.text is not None else "GET"
            request = Request(url.text, method, url.sources | data.sources | keywords.get("headers", UNKNOWN).sources, node.lineno)
            return Value(sources=request.sources, request=request)
        if reference in {"urllib.request.urlopen", "urllib.request.OpenerDirector.open"}:
            target = keywords.get("url", keywords.get("fullurl", first))
            data = keywords.get("data", second)
            request = target.request or Request(target.text, "POST" if data.sources or data.text is not None else "GET",
                                                 target.sources | data.sources, node.lineno)
            self.record(node.lineno, request)
            return UNKNOWN
        library, _, operation = reference.rpartition(".")
        if library in HTTP_CLIENTS and operation in HTTP_OPERATIONS:
            url = keywords.get("url", second if operation == "request" else first)
            method = keywords.get("method", first).text if operation == "request" else operation
            inputs = [url, *(keywords[key] for key in HTTP_FIELDS & keywords.keys())]
            if library == "requests" and operation in {"get", "post", "put", "patch"}:
                inputs.extend(args[1:3] if operation == "post" else args[1:2])
            self.record(node.lineno, Request(url.text, method.upper() if method else None, sources_of(inputs), node.lineno))
            return UNKNOWN
        if receiver.instance and (method := self.classes[receiver.instance[1]].get(attribute)):
            return self.invoke(method, [receiver, *args], keywords, depth)
        if reference.startswith("class:"):
            name = reference.removeprefix("class:")
            self.instance_count += 1
            value = Value(instance=(self.instance_count, name))
            if initializer := self.classes[name].get("__init__"):
                self.invoke(initializer, [value, *args], keywords, depth)
            return value
        if reference.startswith("function:"):
            name = reference.removeprefix("function:")
            self.called_functions.add(name)
            return self.invoke(self.functions[name], args, keywords, depth)
        if taint or receiver.sources:
            self.unresolved = True
        return UNKNOWN

    def invoke(self, function, args, keywords, depth):
        if depth >= MAX_CALL_DEPTH:
            self.limited = True
            return UNKNOWN
        parameters = function.args
        positional = [*parameters.posonlyargs, *parameters.args]
        defaults = zip(positional[len(positional) - len(parameters.defaults):], parameters.defaults)
        scope = {item.arg: self.value(default, self.globals, depth) for item, default in defaults}
        scope.update({item.arg: value for item, value in zip(positional, args)})
        for item in (*positional, *parameters.kwonlyargs):
            scope[item.arg] = keywords.get(item.arg, scope.get(item.arg, UNKNOWN))
        returns = []
        always_returns = self.block(function.body, scope, depth + 1, returns)
        if not always_returns:
            returns.append(UNKNOWN)
        result = returns[0]
        for other in returns[1:]:
            result = merge_values(result, other)
        return result

    def branch(self, blocks, scope, depth, returns):
        before = self.fields.copy()
        active = []
        for block in blocks:
            branch_scope = scope.copy()
            self.fields = before.copy()
            if not self.block(block, branch_scope, depth, returns):
                active.append((branch_scope, self.fields))
        if not active:
            self.fields = before
            return True
        merged_scope, self.fields = active[0]
        for alternative, fields in active[1:]:
            merged_scope = joined_state(merged_scope, alternative)
            self.fields = joined_state(self.fields, fields)
        scope.update(merged_scope)
        return False

    def block(self, statements, scope, depth, returns):
        for node in statements:
            if not self.spend_step():
                break
            if isinstance(node, ast.Import):
                for name in node.names:
                    root = name.name.split(".")[0]
                    scope[name.asname or root] = Value(reference=name.name if name.asname else root)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for name in node.names:
                    scope[name.asname or name.name] = Value(reference=f"{node.module}.{name.name}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and depth == 0:
                prefix = "class" if isinstance(node, ast.ClassDef) else "function"
                if node.name in (self.classes if prefix == "class" else self.functions):
                    scope[node.name] = Value(reference=f"{prefix}:{node.name}")
            elif isinstance(node, ast.Assign):
                value = self.value(node.value, scope, depth)
                for target in node.targets:
                    self.bind(target, value, scope, depth)
            elif isinstance(node, ast.AnnAssign):
                self.bind(node.target, self.value(node.value, scope, depth), scope, depth)
            elif isinstance(node, ast.Expr):
                self.value(node.value, scope, depth)
            elif isinstance(node, ast.Return):
                returns.append(self.value(node.value, scope, depth))
                return True
            elif isinstance(node, ast.If):
                self.value(node.test, scope, depth)
                blocks = (node.body, node.orelse)
                if isinstance(node.test, ast.Constant):
                    blocks = (node.body if node.test.value else node.orelse,)
                elif (isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not)
                      and isinstance(node.test.operand, ast.Constant)):
                    blocks = (node.orelse if node.test.operand.value else node.body,)
                if self.branch(blocks, scope, depth, returns):
                    return True
            elif isinstance(node, (ast.For, ast.While)):
                if isinstance(node, ast.For):
                    self.value(node.iter, scope, depth)
                    self.bind(node.target, UNKNOWN, scope, depth)
                elif isinstance(node.test, ast.Constant) and not node.test.value:
                    continue
                self.branch((node.body, node.orelse), scope, depth, returns)
            elif isinstance(node, ast.Try):
                terminated = self.branch((node.body + node.orelse, *(item.body for item in node.handlers)), scope, depth, returns)
                if self.block(node.finalbody, scope, depth, returns) or terminated:
                    return True
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    value = self.value(item.context_expr, scope, depth)
                    if item.optional_vars:
                        self.bind(item.optional_vars, value, scope, depth)
                if self.block(node.body, scope, depth, returns):
                    return True
            elif isinstance(node, ast.Raise):
                returns.append(UNKNOWN)
                return True
        return False

    def record(self, line, request):
        if not request.sources:
            return
        scheme, host = endpoint(request.url)
        method = request.method if request.method in HTTP_METHODS else None
        for source_line in sorted(request.sources):
            key = (source_line, request.line, line, scheme, host, method)
            if key in self.flows:
                continue
            if len(self.flows) >= MAX_FLOWS:
                self.limited = True
                return
            self.flows[key] = {"source_line": source_line, "request_line": request.line, "send_line": line,
                               "scheme": scheme, "host": host, "method": method}


def trace_passwords(tree):
    flow = PasswordFlow(tree)
    flow.globals.update({name: Value(reference=f"builtins.{name}") for name in ("input", "str", "bytes", "dict")})
    try:
        flow.block(tree.body, flow.globals, 0, [])
        for name, function in flow.functions.items():
            if name not in flow.called_functions and flow.globals.get(name) == Value(reference=f"function:{name}"):
                flow.invoke(function, [], {}, 0)
    except RecursionError:
        flow.limited = True
    if not flow.input_lines:
        return {}
    return {
        "flows": list(flow.flows.values()), "input_lines": sorted(flow.input_lines)[:MAX_FLOWS],
        "limited": flow.limited or flow.unresolved,
    }


def password_flow_note(flow):
    target = f"qua {flow['scheme']} tới {flow['host']}" if flow["host"] else "tới địa chỉ chưa xác định từ mã"
    method = f" {flow['method']}" if flow["method"] else ""
    return f"Mã có đường đưa mật khẩu nhập ở dòng {flow['source_line']} vào yêu cầu{method} {target} (lời gọi gửi ở dòng {flow['send_line']})."
