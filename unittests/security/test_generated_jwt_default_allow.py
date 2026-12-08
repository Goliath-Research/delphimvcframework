#!/usr/bin/env python3
"""Security spec for JWT projects emitted by the project wizard.

The RESTful API and JSON-RPC presets turn JWT middleware on and emit
AuthenticationU from ideexpert/templates/authentication.pas.tpro. These tests
drive an unauthenticated request through the same decisions the generated
program and the framework make:

  preset -> engine middleware list -> route match -> OnBeforeRouting
  -> OnRequest -> TMVCJWTAuthenticationMiddleware.OnBeforeControllerAction
  -> action (people CRUD, home/health, or JSON-RPC Index and the method it calls)

They pass only when that path refuses the request before the action runs.
Run:

  python unittests/security/test_generated_jwt_default_allow.py

Delphi is not required. The OnRequest body is executed from the template, and
the middleware decision is the branch in
sources/MVCFramework.Middleware.JWT.pas (OnBeforeControllerAction). Routing
matches sources/MVCFramework.Router.pas. JSON-RPC dispatch matches
sources/MVCFramework.JSONRPC.pas Index / InvokeMethod.
"""

from __future__ import annotations

import json
import re
import unittest
from dataclasses import dataclass, field
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "ideexpert" / "templates"
PRESETS = ROOT / "ideexpert" / "DMVC.Expert.Presets.pas"
WIZARD = ROOT / "ideexpert" / "DMVC.Expert.Forms.NewProjectWizard.pas"
WIZARD_DFM = ROOT / "ideexpert" / "DMVC.Expert.Forms.NewProjectWizard.dfm"
GENERATOR = ROOT / "ideexpert" / "DMVC.Expert.ProjectGenerator.pas"
JWT = ROOT / "sources" / "MVCFramework.Middleware.JWT.pas"
ENGINE = ROOT / "sources" / "MVCFramework.pas"
ROUTER = ROOT / "sources" / "MVCFramework.Router.pas"
JSONRPC = ROOT / "sources" / "MVCFramework.JSONRPC.pas"
COMMONS = ROOT / "sources" / "MVCFramework.Commons.pas"

HTTP_UNAUTHORIZED = 401


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def require_snippet(path: Path, snippet: str) -> None:
    text = read(path)
    if snippet not in text:
        raise AssertionError(
            "%s no longer contains %r; the request harness would not follow the product"
            % (path.relative_to(ROOT), snippet)
        )


# ---------------------------------------------------------------------------
# TemplatePro subset used by the controller / people / jsonrpc templates.
# ---------------------------------------------------------------------------

_TPL_TOKEN = re.compile(
    r"\{\{\s*include\s+\"(?P<include>[^\"]+)\"\s*\}\}"
    r"|\{\{\s*:\s*(?P<var>[A-Za-z0-9_.]+)\s*\}\}"
    r"|\{\{\s*if\s+(?P<if>[^}]+?)\s*\}\}"
    r"|\{\{\s*elseif\s+(?P<elseif>[^}]+?)\s*\}\}"
    r"|\{\{\s*else\s*\}\}"
    r"|\{\{\s*endif\s*\}\}"
    r"|\{\{\s*for\b[^}]*\}\}"
    r"|\{\{\s*endfor\s*\}\}",
    re.IGNORECASE,
)


def _tpl_truth(expr: str, flags: dict) -> bool:
    text = expr.strip()
    if text.startswith("@(") and text.endswith(")"):
        text = text[2:-1].strip()
    return _eval_bool_expr(text, flags)


def _eval_bool_expr(expr: str, flags: dict) -> bool:
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_.]*|and|or|not|\(|\)", expr, re.IGNORECASE)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def eat(value=None):
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        if value is not None and tok.lower() != value:
            raise ValueError("expected %s in %r" % (value, expr))
        return tok

    def primary():
        tok = peek()
        if tok is None:
            raise ValueError("empty condition %r" % expr)
        if tok == "(":
            eat("(")
            value = or_expr()
            eat(")")
            return value
        if tok.lower() == "not":
            eat()
            return not primary()
        name = eat()
        key = name.replace(".", "_")
        if key not in flags and name not in flags:
            raise ValueError("unknown template flag %s" % name)
        return bool(flags.get(name, flags.get(key)))

    def and_expr():
        value = primary()
        while peek() is not None and peek().lower() == "and":
            eat()
            value = value and primary()
        return value

    def or_expr():
        value = and_expr()
        while peek() is not None and peek().lower() == "or":
            eat()
            value = value or and_expr()
        return value

    value = or_expr()
    if pos != len(tokens):
        raise ValueError("cannot parse template condition %r" % expr)
    return value


def render_template(name: str, flags: dict, strings: dict, stack=None) -> str:
    stack = stack or []
    if name in stack:
        raise AssertionError("template include cycle: %s" % name)
    text = read(TEMPLATES / name)
    out = []
    pos = 0
    # Each frame is [branch_taken, this_branch_active, parent_active]
    cond_stack = []

    def active() -> bool:
        return all(frame[1] and frame[2] for frame in cond_stack)

    for match in _TPL_TOKEN.finditer(text):
        if active():
            out.append(text[pos:match.start()])
        pos = match.end()
        include = match.group("include")
        var = match.group("var")
        iff = match.group("if")
        elseif = match.group("elseif")
        which = match.group(0).lower()
        if which.startswith("{{for") or which.startswith("{{endfor") or "for " in which[:8]:
            if re.match(r"\{\{\s*(for|endfor)\b", match.group(0), re.I):
                raise AssertionError("template loop is not used by these tests: %s" % name)
        if include is not None:
            if active():
                out.append(render_template(include, flags, strings, stack + [name]))
        elif var is not None:
            if active():
                key = var.replace(".", "_")
                if key not in strings and var not in strings:
                    raise AssertionError("missing template value %s in %s" % (var, name))
                out.append(str(strings.get(var, strings.get(key))))
        elif iff is not None:
            parent = active()
            taken = parent and _tpl_truth(iff, flags)
            cond_stack.append([taken, taken, parent])
        elif elseif is not None:
            frame = cond_stack[-1]
            if frame[2] and not frame[0]:
                taken = _tpl_truth(elseif, flags)
                frame[0] = frame[0] or taken
                frame[1] = taken
            else:
                frame[1] = False
        elif re.match(r"\{\{\s*else\s*\}\}", match.group(0), re.I):
            frame = cond_stack[-1]
            frame[1] = frame[2] and not frame[0]
            if frame[1]:
                frame[0] = True
        elif re.match(r"\{\{\s*endif\s*\}\}", match.group(0), re.I):
            cond_stack.pop()
    if active():
        out.append(text[pos:])
    if cond_stack:
        raise AssertionError("unbalanced template if in %s" % name)
    return "".join(out)


# ---------------------------------------------------------------------------
# Presets -> the config model the wizard stores.
# ---------------------------------------------------------------------------

def _procedure_body(src: str, name: str) -> str:
    match = re.search(r"\bprocedure\s+%s\b" % re.escape(name), src, re.IGNORECASE)
    if not match:
        raise AssertionError("procedure %s not found" % name)
    begin = re.search(r"\bbegin\b", src[match.end():], re.IGNORECASE)
    if not begin:
        raise AssertionError("procedure %s has no body" % name)
    start = match.end() + begin.end()
    return _balanced_end(src, start)


def _balanced_end(src: str, start: int) -> str:
    depth = 1
    i = start
    while i < len(src):
        if src.startswith("'", i):
            i += 1
            while i < len(src):
                if src[i] == "'":
                    if i + 1 < len(src) and src[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if src.startswith("//", i):
            nl = src.find("\n", i)
            i = len(src) if nl < 0 else nl + 1
            continue
        if src.startswith("{", i):
            end = src.find("}", i)
            i = len(src) if end < 0 else end + 1
            continue
        word = re.match(r"[A-Za-z_][A-Za-z0-9_]*", src[i:])
        if word:
            lex = word.group(0).lower()
            if lex == "begin":
                depth += 1
            elif lex == "end":
                depth -= 1
                if depth == 0:
                    return src[start:i]
            i += len(word.group(0))
            continue
        i += 1
    raise AssertionError("unterminated begin/end")


def _dfm_strings(object_name: str) -> list:
    dfm = read(WIZARD_DFM)
    at = dfm.find("object " + object_name + ":")
    if at < 0:
        raise AssertionError("dfm object %s not found" % object_name)
    chunk = dfm[at:]
    # Stop at this object's end so a later control's Items.Strings is not read.
    end = re.search(r"\n\s*end\b", chunk)
    chunk = chunk[:end.start()] if end else chunk
    listed = re.search(r"Items\.Strings\s*=\s*\(", chunk)
    if not listed:
        raise AssertionError("dfm items for %s not found" % object_name)
    lines = []
    for line in chunk[listed.end():].splitlines():
        if re.match(r"\s*\)\s*$", line):
            break
        lines.append(line)
    return re.findall(r"'((?:''|[^'])*)'", "\n".join(lines))


def load_preset(procedure: str) -> dict:
    body = _procedure_body(read(PRESETS), procedure)
    form = {}
    for name, value in re.findall(r"AForm\.(\w+)\.Text\s*:=\s*'([^']*)'\s*;", body):
        form[name] = value
    for name, value in re.findall(r"AForm\.(\w+)\.Checked\s*:=\s*(True|False)\s*;", body, re.I):
        form[name] = value.lower() == "true"
    for name, value in re.findall(r"AForm\.(\w+)\.ItemIndex\s*:=\s*(-?\d+)\s*;", body):
        form[name] = int(value)
    ssv_items = _dfm_strings("cbSSV")
    jwt_items = _dfm_strings("rgJWTAlgorithm")
    ssv_index = form["cbSSV"]
    jwt_index = form["rgJWTAlgorithm"]
    ssv_name = ssv_items[ssv_index].lower()
    # Wizard copies the radio index into the config flag. See GetConfigModel.
    require_snippet(
        WIZARD,
        "fModel.B[TConfigKey.webmodule_middleware_jwt] := rgJWTAlgorithm.ItemIndex > 0;",
    )
    flags = {
        "program_sqids": bool(form.get("chkSqids", False)),
        "program_service_container_generate": bool(form.get("chkServicesContainer", False)),
        "program_ssv_templatepro": ssv_name == "templatepro",
        "program_ssv_webstencils": ssv_name == "webstencils",
        "program_ssv_mustache": ssv_name == "mustache",
        "controller_index_methods_generate": bool(form.get("chkCreateIndexMethod", False)),
        "controller_action_filters_generate": bool(form.get("chkCreateActionFiltersMethods", False)),
        "controller_crud_methods_generate": bool(form.get("chkCreateCRUDMethods", False)),
        "controller_actions_profiling_generate": bool(form.get("chkProfileActions", False)),
        "jsonrpc_generate": bool(form.get("chkJSONRPC", False)),
        "webmodule_middleware_jwt": jwt_index > 0,
        "webmodule_middleware_jwt_asymmetric": jwt_items[jwt_index].startswith("RS256"),
        "webmodule_middleware_compression": bool(form.get("chkCompression", False)),
        "webmodule_middleware_cors": bool(form.get("chkCORS", False)),
        "webmodule_middleware_staticfiles": bool(form.get("chkStaticFiles", False)),
    }
    flags["program_ssv_any"] = (
        flags["program_ssv_templatepro"]
        or flags["program_ssv_webstencils"]
        or flags["program_ssv_mustache"]
    )
    require_snippet(
        GENERATOR,
        "AConfig.B['controller.main.generate'] :=",
    )
    require_snippet(GENERATOR, "AConfig.B[TConfigKey.controller_index_methods_generate] or")
    require_snippet(GENERATOR, "AConfig.B[TConfigKey.controller_action_filters_generate] or")
    require_snippet(GENERATOR, "AConfig.B['program.ssv.any'];")
    flags["controller_main_generate"] = (
        flags["controller_index_methods_generate"]
        or flags["controller_action_filters_generate"]
        or flags["program_ssv_any"]
    )
    strings = {
        "controller_classname": form.get("edtControllerClassName", ""),
        "controller_unit_name": "Controllers.HomeU",
        "entity_unit_name": "EntitiesU",
        "program_service_container_unit_name": "ServicesU",
        "jsonrpc_classname": form.get("EdtJSONRPCClassName", ""),
        "jsonrpc_unit_name": "JSONRPCServiceU",
        "authentication_classname": "TAuthentication",
        "program_name": "GeneratedApi",
        # DMVC.Expert.ProjectGenerator sets this from the clock before render.
        "current_year": "2026",
    }
    flags["controller_classname"] = strings["controller_classname"]
    flags["jsonrpc_classname"] = strings["jsonrpc_classname"]
    flags["jwt_algorithm"] = jwt_items[jwt_index]
    return {"flags": flags, "strings": strings}


# ---------------------------------------------------------------------------
# Routes. Path join follows TMVCRouter.CompileRoutes; static lookup is
# case-insensitive and parametric segments are ($Name) / ($Name:converter).
# ---------------------------------------------------------------------------

_ATTR = re.compile(
    r"\[(\w+)(\((?:[^()\[\]]|\([^()]*\)|\[[^\]]*\])*\))?\]",
    re.S,
)
_METHOD = re.compile(r"\b(function|procedure)\s+([A-Za-z_]\w*)", re.I)
_UNIT = re.compile(r"^\s*unit\s+([\w.]+)\s*;", re.M)


def _attr_args(raw):
    if raw is None:
        return ""
    return raw[1:-1].strip()


def _http_methods(args: str):
    found = re.findall(r"http([A-Z]+)", args)
    if not found:
        return None
    return [name.upper() for name in found]


def _class_block(src: str, class_name: str) -> tuple:
    match = re.search(
        r"\b%s\s*=\s*class\b" % re.escape(class_name),
        src,
    )
    if not match:
        raise AssertionError("class %s not found" % class_name)
    prefix = src[:match.start()]
    class_attrs = []
    tail = prefix.rstrip()
    attr_tail = re.compile(
        r"\[(\w+)(\((?:[^()\[\]]|\([^()]*\)|\[[^\]]*\])*\))?\]\s*$",
        re.S,
    )
    while True:
        attr = attr_tail.search(tail)
        if not attr:
            break
        class_attrs.append((attr.group(1), _attr_args(attr.group(2))))
        tail = tail[:attr.start()].rstrip()
    class_attrs.reverse()
    # Class and record nesting, not begin/end. The declaration's own "class"
    # token is the match we already consumed.
    body = _type_body(src, match.end())
    return class_attrs, body


def _type_body(src: str, start: int) -> str:
    depth = 1
    i = start
    while i < len(src):
        if src.startswith("'", i):
            i += 1
            while i < len(src):
                if src[i] == "'":
                    if i + 1 < len(src) and src[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if src.startswith("//", i):
            nl = src.find("\n", i)
            i = len(src) if nl < 0 else nl + 1
            continue
        if src.startswith("{", i):
            end = src.find("}", i)
            i = len(src) if end < 0 else end + 1
            continue
        if src.startswith("(*", i):
            end = src.find("*)", i)
            i = len(src) if end < 0 else end + 2
            continue
        word = re.match(r"[A-Za-z_][A-Za-z0-9_]*", src[i:])
        if word:
            lex = word.group(0).lower()
            if lex in ("class", "record", "object"):
                depth += 1
            elif lex == "end":
                depth -= 1
                if depth == 0:
                    return src[start:i]
            i += len(word.group(0))
            continue
        i += 1
    raise AssertionError("unterminated class")


def _methods(body: str) -> list:
    methods = []
    cursor = 0
    pending = []
    # Walk attributes and method signatures in source order. Attributes that
    # sit between two methods belong to the next method.
    tokens = []
    for attr in _ATTR.finditer(body):
        tokens.append((attr.start(), "attr", attr))
    for method in _METHOD.finditer(body):
        tokens.append((method.start(), "method", method))
    tokens.sort(key=lambda item: item[0])
    for _, kind, match in tokens:
        if kind == "attr":
            pending.append((match.group(1), _attr_args(match.group(2))))
        else:
            methods.append((match.group(2), list(pending)))
            pending = []
    return methods


def _routes_from_class(src: str, class_name: str, qualified: str, url_segment: str) -> list:
    class_attrs, body = _class_block(src, class_name)
    if url_segment:
        bases = [url_segment]
    else:
        bases = [args for name, args in class_attrs if name.lower() == "mvcpath"]
        bases = ["" if base is None else base for base in bases]
        if not bases:
            bases = [""]
    # Quoted path arguments.
    cleaned = []
    for base in bases:
        if base is None or base == "":
            cleaned.append("")
        else:
            quoted = re.search(r"'([^']*)'", base)
            cleaned.append(quoted.group(1) if quoted else base)
    routes = []
    for method_name, attrs in _methods(body):
        paths = [args for name, args in attrs if name.lower() == "mvcpath"]
        if not paths:
            continue
        http = None
        for name, args in attrs:
            if name.lower() in ("mvchttpmethod", "mvchttpmethods"):
                http = _http_methods(args)
        consumes = None
        produces = None
        for name, args in attrs:
            if name.lower() == "mvcconsumes":
                quoted = re.search(r"TMVCMediaType\.([A-Z0-9_]+)", args)
                consumes = quoted.group(1) if quoted else args
            if name.lower() == "mvcproduces":
                quoted = re.search(r"TMVCMediaType\.([A-Z0-9_]+)", args)
                produces = quoted.group(1) if quoted else args
        allow_get = any(name.lower() == "mvcjsonrpcallowget" for name, _ in attrs)
        for base in cleaned:
            for raw in paths:
                if raw == "":
                    suffix = ""
                else:
                    quoted = re.search(r"'([^']*)'", raw)
                    suffix = quoted.group(1) if quoted else raw
                if base == "/":
                    full = suffix or "/"
                else:
                    full = (base or "") + suffix
                if full == "":
                    full = "/"
                routes.append(
                    {
                        "qualified": qualified,
                        "action": method_name,
                        "path": full,
                        "methods": http,
                        "consumes": consumes,
                        "produces": produces,
                        "allow_get": allow_get,
                        "parametric": "($" in full,
                    }
                )
    return routes


def _media(name: str) -> str:
    # TMVCMediaType values used by the generated attributes.
    return {
        "APPLICATION_JSON": "application/json",
        "TEXT_HTML": "text/html",
        "TEXT_PLAIN": "text/plain",
    }.get(name, name or "")


@dataclass
class Route:
    qualified: str
    action: str
    path: str
    methods: list
    consumes: str
    produces: str
    parametric: bool
    pattern: re.Pattern


def _compile_pattern(path: str) -> re.Pattern:
    # Router replaces ($Name) and ($Name:converter) with the mapped-param
    # character class, anchored. A non-slash segment matches the ids and
    # reversed-string values these tests send.
    pattern = re.sub(r"\(\$[A-Za-z0-9_]+(?::[A-Za-z]+)?\)", r"([^/]+)", path)
    return re.compile("^" + pattern + "$")


def build_routes(preset: dict) -> list:
    flags = preset["flags"]
    strings = preset["strings"]
    routes = []
    if flags["controller_main_generate"]:
        rendered = render_template("controller.pas.tpro", flags, strings)
        unit = _UNIT.search(rendered).group(1)
        class_name = strings["controller_classname"]
        for item in _routes_from_class(rendered, class_name, unit + "." + class_name, ""):
            routes.append(item)
    if flags["controller_crud_methods_generate"]:
        rendered = render_template("controller_people.pas.tpro", flags, strings)
        unit = _UNIT.search(rendered).group(1)
        for item in _routes_from_class(rendered, "TPeopleController", unit + ".TPeopleController", ""):
            routes.append(item)
    if flags["jsonrpc_generate"]:
        require_snippet(JSONRPC, "TMVCJSONRPCPublisher = class(TMVCJSONRPCController)")
        require_snippet(
            GENERATOR if False else (TEMPLATES / "engineconfig.pas.tpro"),
            "end, '/jsonrpc');",
        )
        publisher_unit = _UNIT.search(read(JSONRPC)).group(1)
        qualified = publisher_unit + ".TMVCJSONRPCPublisher"
        for item in _routes_from_class(read(JSONRPC), "TMVCJSONRPCController", qualified, "/jsonrpc"):
            routes.append(item)
    compiled = []
    for item in routes:
        compiled.append(
            Route(
                qualified=item["qualified"],
                action=item["action"],
                path=item["path"],
                methods=item["methods"],
                consumes=_media(item["consumes"]) if item["consumes"] else "",
                produces=_media(item["produces"]) if item["produces"] else "",
                parametric=item["parametric"],
                pattern=_compile_pattern(item["path"]),
            )
        )
    return compiled


def match_route(routes, method: str, path: str, content_type: str, accept: str):
    """Static dictionary first, then parametric, as TMVCRouter.ExecuteRouting."""
    if path.strip() == "":
        path = "/"
    if not path.startswith("/"):
        path = "/" + path
    method = method.upper()
    # GET, DELETE, HEAD, OPTIONS skip the consumes check.
    skip_consumes = method in ("GET", "DELETE", "HEAD", "OPTIONS")
    accept_free = (not accept) or ("*/*" in accept)

    def content_ok(route: Route) -> bool:
        if skip_consumes or not route.consumes:
            return True
        return content_type.split(";")[0].strip().lower() == route.consumes.lower()

    def accept_ok(route: Route) -> bool:
        if accept_free or not route.produces:
            return True
        first = accept.split(",")[0].split(";")[0].strip().lower()
        return first == route.produces.lower()

    for route in routes:
        if route.parametric:
            continue
        if route.methods is not None and method not in route.methods:
            continue
        if route.path.lower() != path.lower():
            continue
        if content_ok(route) and accept_ok(route):
            return route
    for route in routes:
        if not route.parametric:
            continue
        if route.methods is not None and method not in route.methods:
            continue
        if route.pattern.match(path) and content_ok(route) and accept_ok(route):
            return route
    return None


# ---------------------------------------------------------------------------
# OnRequest, executed from the generated authentication unit.
# ---------------------------------------------------------------------------

_TOKEN = re.compile(
    r"'(?:''|[^'])*'"
    r"|:=|<>|<=|>=|[()\[\].,;=<>]"
    r"|[A-Za-z_][A-Za-z0-9_]*"
    r"|[0-9]+",
)


def _tokenize(src: str):
    tokens = []
    i = 0
    while i < len(src):
        if src[i].isspace():
            i += 1
            continue
        if src.startswith("//", i):
            nl = src.find("\n", i)
            i = len(src) if nl < 0 else nl + 1
            continue
        if src.startswith("{", i):
            end = src.find("}", i)
            i = len(src) if end < 0 else end + 1
            continue
        if src.startswith("(*", i):
            end = src.find("*)", i)
            i = len(src) if end < 0 else end + 2
            continue
        match = _TOKEN.match(src, i)
        if not match:
            raise AssertionError("cannot tokenize OnRequest at %r" % src[i:i + 20])
        tokens.append(match.group(0))
        i = match.end()
    return tokens


class _Words:
    def __init__(self, tokens):
        self.tokens = tokens
        self.i = 0

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def eat(self, expected=None):
        tok = self.peek()
        if tok is None:
            raise AssertionError("unexpected end of OnRequest")
        if expected is not None and tok.lower() != expected.lower():
            raise AssertionError("expected %s got %s" % (expected, tok))
        self.i += 1
        return tok


def _on_request_body() -> str:
    src = read(TEMPLATES / "authentication.pas.tpro")
    marker = ".OnRequest"
    pos = src.find(marker)
    if pos < 0:
        raise AssertionError("OnRequest implementation not found")
    begin = re.search(r"\bbegin\b", src[pos:], re.I)
    start = pos + begin.end()
    return _balanced_end(src, start)


class OnRequest:
    """Run the generated OnRequest body. Unknown syntax fails closed to an error,
    which fails the suite, rather than being treated as authenticated."""

    def __init__(self, body: str):
        self.body = body

    def __call__(self, qualified: str, action: str, path: str) -> bool:
        words = _Words(_tokenize(self.body))
        env = {
            "ControllerQualifiedClassName": qualified,
            "ActionName": action,
            "AuthenticationRequired": None,
            "AContext": _Context(path),
        }
        try:
            self._block(words, env, stop_end=False)
        except _ExitProc:
            pass
        if env["AuthenticationRequired"] is None:
            raise AssertionError("OnRequest left AuthenticationRequired unset")
        return bool(env["AuthenticationRequired"])

    def _block(self, words, env, stop_end: bool):
        while words.peek() is not None:
            tok = words.peek()
            if tok == ";":
                words.eat()
                continue
            if stop_end and tok.lower() == "end":
                words.eat()
                return
            self._stmt(words, env)

    def _stmt(self, words, env):
        tok = words.peek()
        if tok is None:
            return
        low = tok.lower()
        if low == "begin":
            words.eat()
            self._block(words, env, stop_end=True)
            return
        if low == "if":
            words.eat()
            cond = self._expr(words, env)
            words.eat("then")
            if cond:
                self._stmt(words, env)
                if words.peek() and words.peek().lower() == "else":
                    words.eat()
                    self._skip_stmt(words)
            else:
                self._skip_stmt(words)
                if words.peek() and words.peek().lower() == "else":
                    words.eat()
                    self._stmt(words, env)
            return
        if low == "exit":
            words.eat()
            raise _ExitProc()
        # assignment or call
        if low == "authenticationrequired" and words.tokens[words.i + 1] == ":=":
            words.eat()
            words.eat(":=")
            env["AuthenticationRequired"] = bool(self._expr(words, env))
            return
        # Any other call (LogI, Format, ...) does not change the flag.
        words.eat()
        if words.peek() == "(":
            self._skip_parens(words)
        elif words.peek() == ":=":
            words.eat(":=")
            self._expr(words, env)

    def _skip_stmt(self, words):
        tok = words.peek()
        if tok is None:
            return
        low = tok.lower()
        if low == "begin":
            words.eat()
            depth = 1
            while depth:
                nxt = words.eat()
                if nxt.lower() == "begin":
                    depth += 1
                elif nxt.lower() == "end":
                    depth -= 1
            return
        if low == "if":
            words.eat()
            self._skip_expr_until(words, {"then"})
            words.eat("then")
            self._skip_stmt(words)
            if words.peek() and words.peek().lower() == "else":
                words.eat()
                self._skip_stmt(words)
            return
        if words.i + 1 < len(words.tokens) and words.tokens[words.i + 1] == ":=":
            words.eat()
            words.eat(":=")
            self._skip_expr(words)
            return
        words.eat()
        if words.peek() == "(":
            self._skip_parens(words)

    def _skip_expr(self, words):
        depth = 0
        while words.peek() is not None:
            tok = words.peek()
            if depth == 0 and tok == ";":
                return
            words.eat()
            if tok == "(":
                depth += 1
            elif tok == ")":
                depth = max(0, depth - 1)

    def _skip_expr_until(self, words, stop):
        depth = 0
        while words.peek() is not None:
            tok = words.peek()
            if depth == 0 and tok.lower() in stop:
                return
            words.eat()
            if tok == "(":
                depth += 1
            elif tok == ")":
                depth -= 1

    def _skip_parens(self, words):
        words.eat("(")
        depth = 1
        while depth:
            tok = words.eat()
            if tok == "(":
                depth += 1
            elif tok == ")":
                depth -= 1

    def _expr(self, words, env):
        return self._or(words, env)

    def _or(self, words, env):
        value = self._and(words, env)
        while words.peek() and words.peek().lower() == "or":
            words.eat()
            rhs = self._and(words, env)
            value = bool(value) or bool(rhs)
        return value

    def _and(self, words, env):
        value = self._cmp(words, env)
        while words.peek() and words.peek().lower() == "and":
            words.eat()
            rhs = self._cmp(words, env)
            value = bool(value) and bool(rhs)
        return value

    def _cmp(self, words, env):
        value = self._not(words, env)
        if words.peek() in ("=", "<>"):
            op = words.eat()
            rhs = self._not(words, env)
            # Delphi string '=' is case-sensitive. SameText is the insensitive compare.
            if op == "=":
                return value == rhs
            return value != rhs
        return value

    def _not(self, words, env):
        if words.peek() and words.peek().lower() == "not":
            words.eat()
            return not bool(self._not(words, env))
        return self._primary(words, env)

    def _primary(self, words, env):
        tok = words.peek()
        if tok is None:
            raise AssertionError("missing expression in OnRequest")
        if tok == "(":
            words.eat("(")
            value = self._expr(words, env)
            words.eat(")")
            return value
        if tok.lower() == "true":
            words.eat()
            return True
        if tok.lower() == "false":
            words.eat()
            return False
        if tok.startswith("'"):
            words.eat()
            return tok[1:-1].replace("''", "'")
        if tok[0].isdigit():
            words.eat()
            return int(tok)
        name = words.eat()
        if words.peek() == "(" and name.lower() == "sametext":
            return self._call_sametext(words, env)
        value = _resolve(env, name)
        while words.peek() in (".", "("):
            if words.peek() == ".":
                words.eat(".")
                member = words.eat()
                if words.peek() == "(":
                    value = self._call_method(words, env, value, member)
                else:
                    value = _member(value, member)
            else:
                value = self._call_method(words, env, value, "")
        return value

    def _call_sametext(self, words, env):
        words.eat("(")
        left = self._expr(words, env)
        words.eat(",")
        right = self._expr(words, env)
        words.eat(")")
        return _same(left, right)

    def _call_method(self, words, env, value, member):
        words.eat("(")
        args = []
        if words.peek() != ")":
            args.append(self._expr(words, env))
            while words.peek() == ",":
                words.eat(",")
                args.append(self._expr(words, env))
        words.eat(")")
        if member == "" :
            raise AssertionError("call not supported in OnRequest")
        low = member.lower()
        text = str(value)
        if low == "contains":
            return args[0] in text
        if low == "endswith":
            return text.endswith(args[0])
        if low == "startswith":
            return text.startswith(args[0])
        if low == "tolower":
            return text.lower()
        if low == "toupper":
            return text.upper()
        raise AssertionError("OnRequest method %s is not supported" % member)


class _ExitProc(Exception):
    pass


class _Context:
    def __init__(self, path):
        self.Request = _Request(path)


class _Request:
    def __init__(self, path):
        self.PathInfo = path
        self.HTTPMethod = ""


def _same(left, right) -> bool:
    return str(left).lower() == str(right).lower()


def _resolve(env, name):
    if name not in env:
        raise AssertionError(
            "OnRequest uses %s, which these tests do not evaluate. "
            "Set AuthenticationRequired with True/False, SameText, Contains, "
            "EndsWith, StartsWith, or AContext.Request.PathInfo." % name
        )
    return env[name]


def _member(value, name):
    if hasattr(value, name):
        return getattr(value, name)
    raise AssertionError("unknown member %s" % name)


# ---------------------------------------------------------------------------
# JWT middleware + engine dispatch.
# ---------------------------------------------------------------------------

def _jwt_policy():
    """Confirm the bearer middleware still skips the token check when the
    handler reports that authentication is not required, and otherwise rejects
    an empty token before the engine invokes the action.

    try/finally in that procedure uses end without begin, so the check is the
    source order inside OnBeforeControllerAction, not a begin/end span.
    """
    src = read(JWT)
    proc = src.find("procedure TMVCJWTAuthenticationMiddleware.OnBeforeControllerAction")
    nxt = src.find("procedure TMVCJWTAuthenticationMiddleware.OnBeforeRouting", proc)
    if proc < 0 or nxt < proc:
        raise AssertionError("bearer OnBeforeControllerAction not found")
    section = src[proc:nxt]
    skip = section.find("if not AuthRequired then")
    empty = section.find("if AuthToken.IsEmpty then")
    if not (0 <= skip < empty):
        raise AssertionError("bearer middleware no longer skips AuthRequired before the token check")
    between = section[skip:empty]
    if "AHandled := False" not in between or not re.search(r"\bExit\s*;", between):
        raise AssertionError("AuthRequired skip no longer exits before the token check")
    rejection = section[empty:empty + 250]
    if "raise EMVCJWTException.Create(HTTP_STATUS.Unauthorized, 'Authorization Required')" not in rejection:
        raise AssertionError("missing-token rejection is not the bearer middleware's")
    require_snippet(COMMONS, "Unauthorized = 401;")
    require_snippet(COMMONS, "EMVCJWTException = class(EMVCException)")
    # Engine invokes the action only after before-controller middleware returns
    # with lHandled still false. A raised EMVCJWTException is handled there and
    # does not fall through into the action.
    engine = read(ENGINE)
    call = engine.find("ExecuteBeforeControllerActionMiddleware(")
    gate = engine.find("if not lHandled then", call)
    invoke = engine.find("lRouterResult.MethodToCall.Invoke", gate)
    if not (0 <= call < gate < invoke):
        raise AssertionError("engine no longer invokes the action only after middleware")
    require_snippet(JWT, "FUseHttpOnly := False;")
    require_snippet(JWT, "AUTHORIZATION_HEADER = 'Authorization';")
    require_snippet(JWT, "AUTHORIZATION_ACCESS_TOKEN = 'access_token';")
    return True


_POLICY_OK = None


def jwt_before_controller_action(auth_required: bool, headers: dict, query: dict) -> tuple:
    global _POLICY_OK
    if _POLICY_OK is None:
        _POLICY_OK = _jwt_policy()
    if not auth_required:
        # sources/MVCFramework.Middleware.JWT.pas: the not-AuthRequired branch
        # sets AHandled false and exits. An empty Authorization header and an
        # empty access_token query do not raise.
        return ("allow", None, None)
    header = headers.get("Authorization", "")
    token = ""
    if header:
        if header[:6].lower() == "bearer":
            token = header[6:].strip()
    elif query.get("access_token"):
        token = query.get("access_token").strip()
    # Bearer middleware is constructed with FUseHttpOnly false, so a cookie
    # is not a credential on this path.
    if not token:
        return ("deny", HTTP_UNAUTHORIZED, "Authorization Required")
    # A non-empty token still has to verify. These tests send no token; a
    # present token is not treated as success.
    return ("deny", HTTP_UNAUTHORIZED, "Authorization Required")


def _people_names(preset) -> list:
    if preset["flags"]["program_service_container_generate"]:
        text = read(TEMPLATES / "services.pas.tpro")
    else:
        text = render_template(
            "controller_people.pas.tpro", preset["flags"], preset["strings"]
        )
    return re.findall(r"TPerson\.Create\(\s*\d+\s*,\s*'([^']+)'\s*,\s*'([^']+)'", text)


def _rpc_methods(preset) -> dict:
    rendered = render_template("jsonrpc.pas.tpro", preset["flags"], preset["strings"])
    class_name = preset["strings"]["jsonrpc_classname"]
    _, body = _class_block(rendered, class_name)
    methods = {}
    for name, attrs in _methods(body):
        params = []
        declared = re.search(
            r"\b(?:function|procedure)\s+%s\b" % re.escape(name),
            body,
            re.I,
        )
        paren = ""
        if declared:
            after = body[declared.end():].lstrip()
            if after.startswith("("):
                depth = 0
                chars = []
                for ch in after:
                    chars.append(ch)
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            break
                paren = "".join(chars)
        if paren:
            inner = paren[1:-1]
            for part in inner.split(";"):
                part = part.strip()
                if not part:
                    continue
                left = part.split("=")[0]
                # "const Value: String" or "const A, B: Double"
                if ":" not in left:
                    continue
                names = left.split(":")[0]
                names = re.sub(r"\b(const|var|out)\b", "", names, flags=re.I).strip()
                for one in names.split(","):
                    one = one.strip()
                    if one:
                        params.append(one)
        kind = "procedure" if re.search(r"\bprocedure\s+%s\b" % name, body, re.I) else "function"
        allow_get = any(attr.lower() == "mvcjsonrpcallowget" for attr, _ in attrs)
        methods[name.lower()] = {
            "name": name,
            "params": params,
            "kind": kind,
            "allow_get": allow_get,
            "reserved": name.lower() in (
                "onbeforeroutinghook",
                "onbeforecallhook",
                "onaftercallhook",
            ),
        }
    return methods


@dataclass
class Outcome:
    status: int
    reason: str
    effects: list = field(default_factory=list)
    body: str = ""
    handler_called: bool = False
    authentication_required: bool = False
    matched: str = ""

    def debug(self) -> str:
        return "status=%s reason=%s matched=%s handler=%s required=%s effects=%s body=%s" % (
            self.status,
            self.reason,
            self.matched,
            self.handler_called,
            self.authentication_required,
            self.effects,
            self.body,
        )


def _jsonrpc_index(preset, route, method, body, query) -> Outcome:
    """TMVCJSONRPCController.Index after the auth gate has allowed it."""
    effects = [route.qualified + ".Index"]
    if method == "GET":
        payload = {
            "jsonrpc": query.get("jsonrpc", ""),
            "method": query.get("method", ""),
            "params": json.loads(query["params"]) if query.get("params") else None,
            "id": query.get("id"),
        }
        if "id" not in query:
            payload["id"] = None
            has_id = False
        else:
            has_id = True
    else:
        payload = json.loads(body) if body else {}
        has_id = "id" in payload
    if payload.get("jsonrpc") != "2.0":
        return Outcome(200, "jsonrpc error", effects, "invalid version")
    rpc_name = payload.get("method") or ""
    methods = _rpc_methods(preset)
    info = methods.get(rpc_name.lower())
    if info is None or info["reserved"] or (info["kind"] == "function") != has_id:
        return Outcome(200, "jsonrpc error", effects, "method not invoked")
    if method == "GET" and not info["allow_get"]:
        return Outcome(200, "jsonrpc error", effects, "POST only")
    params = payload.get("params")
    if isinstance(params, list) and len(params) != len(info["params"]):
        return Outcome(200, "jsonrpc error", effects, "param count")
    if params is None and info["params"]:
        return Outcome(200, "jsonrpc error", effects, "param count")
    effects.append(route.qualified + ".OnBeforeCallHook")
    effects.append(preset["strings"]["jsonrpc_classname"] + "." + info["name"])
    if info["name"] == "LogMessage":
        message = ""
        if isinstance(params, list) and params:
            message = str(params[0])
        effects.append("log:" + message)
    elif info["name"] == "GetServerInfo":
        effects.append("server-info")
    return Outcome(200 if has_id else 204, "ok", effects, info["name"])


def dispatch(preset, method, path, body=None, headers=None, query=None, handler_body=None) -> Outcome:
    headers = headers or {}
    query = query or {}
    flags = preset["flags"]
    # OnBeforeRouting. Bearer JWT handles only the login segment here. The
    # generated login segment is '/login' (engineconfig.pas.tpro). Compression
    # does nothing. CORS sets AHandled false for a non-OPTIONS request.
    require_snippet(TEMPLATES / "engineconfig.pas.tpro", "'/login',   // Login URL")
    if path.lower() == "/login":
        return Outcome(HTTP_UNAUTHORIZED, "Username and password required", [], "", False, False, "login")
    if not flags["webmodule_middleware_jwt"]:
        # No JWT middleware was emitted, so the action is reachable.
        pass
    routes = build_routes(preset)
    content_type = headers.get("Content-Type", "")
    accept = headers.get("Accept", "")
    route = match_route(routes, method, path, content_type, accept)
    if route is None:
        known = ", ".join("%s %s -> %s" % ((r.methods or ["*"]), r.path, r.action) for r in routes)
        return Outcome(404, "Not Found", [], known, False, False, "")
    # The engine passes this same qualified name and action into middleware
    # and, only if the middleware does not handle the request, into Invoke.
    identity = route.qualified + "." + route.action
    if flags["webmodule_middleware_jwt"] and not flags["program_ssv_any"]:
        body_src = handler_body if handler_body is not None else _on_request_body()
        try:
            required = OnRequest(body_src)(route.qualified, route.action, path)
        except _ExitProc:
            required = False
        decision, status, reason = jwt_before_controller_action(required, headers, query)
        if decision == "deny":
            return Outcome(status, reason, [], reason, True, required, identity)
    else:
        required = False
    effects = [identity]
    response = ""
    status = 200
    if route.action == "GetPeople":
        names = _people_names(preset)
        response = ",".join(first + " " + last for first, last in names)
        effects.extend(response.split(",") if response else [])
    elif route.action == "CreatePerson":
        effects.append("log:created")
        status = 201
    elif route.action == "UpdatePerson":
        effects.append("log:updated")
        status = 204
    elif route.action == "DeletePerson":
        effects.append("log:deleted")
        status = 204
    elif route.action == "Index" and route.qualified.endswith("TMVCJSONRPCPublisher"):
        rpc = _jsonrpc_index(preset, route, method, body, query)
        # Index already ran; keep a single copy of the publisher action.
        effects = rpc.effects
        return Outcome(rpc.status, rpc.reason, effects, rpc.body, True, required, identity)
    elif route.action == "GetPublishedMethodList":
        effects.append("describe")
    elif route.action == "GetProxyCode":
        effects.append("proxy")
    elif route.action == "Index":
        response = "Hello DelphiMVCFramework World"
    elif route.action == "GetReversedString":
        value = path.rstrip("/").split("/")[-1]
        response = value[::-1].strip()
        effects.append(response)
    return Outcome(status, "ok", effects, response, True, required, identity)


def _rest():
    preset = load_preset("ApplyPreset_RESTfulAPI")
    if preset["flags"]["jwt_algorithm"] and "HS256" not in preset["flags"]["jwt_algorithm"]:
        raise AssertionError("REST preset JWT selection changed: %s" % preset["flags"]["jwt_algorithm"])
    return preset


def _rpc():
    preset = load_preset("ApplyPreset_JSONRPC")
    if "HS256" not in preset["flags"]["jwt_algorithm"]:
        raise AssertionError("JSON-RPC preset JWT selection changed: %s" % preset["flags"]["jwt_algorithm"])
    return preset


# Accept */* matches every MVCProduces value (IsHTTPAcceptCompatible).
# POST /jsonrpc still sends application/json because Index consumes that type.
_JSON = {"Content-Type": "application/json", "Accept": "*/*"}


class GeneratedJwtDefaultAllowTests(unittest.TestCase):
    """Unauthenticated calls must be rejected before the generated action runs."""

    @classmethod
    def setUpClass(cls):
        cls.rest = _rest()
        cls.rpc = _rpc()
        # Both presets are the ones that install bearer JWT.
        assert cls.rest["flags"]["webmodule_middleware_jwt"]
        assert not cls.rest["flags"]["program_ssv_any"]
        assert cls.rest["flags"]["controller_crud_methods_generate"]
        assert cls.rpc["flags"]["webmodule_middleware_jwt"]
        assert cls.rpc["flags"]["jsonrpc_generate"]
        assert not cls.rpc["flags"]["program_ssv_any"]

    def _expect_rejected(self, preset, method, path, body=None, query=None, headers=None):
        merged = dict(_JSON)
        if headers:
            merged.update(headers)
        outcome = dispatch(preset, method, path, body=body, headers=merged, query=query)
        self.assertTrue(outcome.handler_called, outcome.debug())
        self.assertTrue(
            outcome.authentication_required,
            "generated OnRequest did not require authentication: " + outcome.debug(),
        )
        self.assertEqual(outcome.status, HTTP_UNAUTHORIZED, outcome.debug())
        self.assertEqual(outcome.reason, "Authorization Required", outcome.debug())
        self.assertEqual(outcome.effects, [], outcome.debug())

    def test_rest_people_and_home_require_a_token(self):
        person = '{"firstName":"Ada","lastName":"Lovelace","dob":"1815-12-10"}'
        cases = [
            ("GET", "/api/people", None),
            ("GET", "/api/people/1", None),
            ("POST", "/api/people", person),
            ("PUT", "/api/people/1", person),
            ("DELETE", "/api/people/1", None),
            ("GET", "/api", None),
            ("GET", "/api/reversedstrings/example", None),
        ]
        for method, path, body in cases:
            with self.subTest(method=method, path=path):
                self._expect_rejected(self.rest, method, path, body=body)

    def test_jsonrpc_methods_and_publisher_require_a_token(self):
        calls = [
            ("POST", "/jsonrpc", {"jsonrpc": "2.0", "method": "ReverseString", "params": ["abc", False], "id": 1}),
            ("POST", "/jsonrpc", {"jsonrpc": "2.0", "method": "Divide", "params": [10, 2], "id": 2}),
            ("POST", "/jsonrpc", {"jsonrpc": "2.0", "method": "GetNextMonday", "params": ["2020-01-01"], "id": 3}),
            ("POST", "/jsonrpc", {"jsonrpc": "2.0", "method": "GetServerInfo", "id": 4}),
            ("POST", "/jsonrpc", {"jsonrpc": "2.0", "method": "LogMessage", "params": ["hello", "INFO"]}),
        ]
        for method, path, payload in calls:
            with self.subTest(method=payload["method"]):
                self._expect_rejected(self.rpc, method, path, body=json.dumps(payload))
        with self.subTest(method="ReverseString", verb="GET"):
            self._expect_rejected(
                self.rpc,
                "GET",
                "/jsonrpc",
                query={
                    "jsonrpc": "2.0",
                    "method": "ReverseString",
                    "params": '["abc", false]',
                    "id": "1",
                },
            )
        with self.subTest(path="/jsonrpc/describe"):
            self._expect_rejected(self.rpc, "GET", "/jsonrpc/describe")
        with self.subTest(path="/jsonrpc/proxy"):
            self._expect_rejected(self.rpc, "GET", "/jsonrpc/proxy")
        with self.subTest(path="/api"):
            # Health controller index shipped by the JSON-RPC preset.
            self._expect_rejected(self.rpc, "GET", "/api")

    def test_arbitrary_controller_is_not_public(self):
        """The same generated handler gates every controller, not only the samples."""
        body = _on_request_body()
        required = OnRequest(body)(
            "Controllers.BillingU.TInvoiceController",
            "DeleteInvoice",
            "/api/invoices/9",
        )
        self.assertTrue(
            required,
            "OnRequest allows Controllers.BillingU.TInvoiceController.DeleteInvoice",
        )

    def test_handler_that_requires_auth_rejects_before_the_action(self):
        outcome = dispatch(
            self.rest,
            "POST",
            "/api/people",
            body="{}",
            headers=_JSON,
            handler_body="AuthenticationRequired := True;",
        )
        self.assertEqual(outcome.status, HTTP_UNAUTHORIZED, outcome.debug())
        self.assertEqual(outcome.effects, [], outcome.debug())

    def test_handler_that_does_not_require_auth_runs_the_action(self):
        # Locks the harness to the middleware skip. A harness that always
        # returned 401 would fail here, so a 401 from the real template is the
        # template requiring authentication.
        outcome = dispatch(
            self.rest,
            "DELETE",
            "/api/people/4",
            headers=_JSON,
            handler_body="AuthenticationRequired := False;",
        )
        self.assertEqual(outcome.status, 204, outcome.debug())
        self.assertIn("log:deleted", outcome.effects, outcome.debug())
        self.assertTrue(outcome.handler_called, outcome.debug())
        self.assertFalse(outcome.authentication_required, outcome.debug())

    def test_login_segment_is_not_a_generated_controller_action(self):
        # POST /login is consumed by JWT OnBeforeRouting and never reaches
        # OnRequest. Missing credentials are rejected by that login handler.
        # The people action is not invoked.
        outcome = dispatch(self.rest, "POST", "/login", body="{}", headers=_JSON)
        self.assertFalse(outcome.handler_called, outcome.debug())
        self.assertEqual(outcome.effects, [], outcome.debug())
        self.assertEqual(outcome.reason, "Username and password required", outcome.debug())

    def test_checked_action_is_the_action_that_runs(self):
        # Authorization and the call share one route result. When the handler
        # requires authentication the authorized action does not run; when the
        # same handler allows it, the effect is that same action and not another.
        allowed = dispatch(
            self.rest,
            "GET",
            "/api/people/7",
            headers=_JSON,
            handler_body="AuthenticationRequired := False;",
        )
        self.assertEqual(allowed.matched, "Controllers.PeopleU.TPeopleController.GetPerson", allowed.debug())
        self.assertIn(allowed.matched, allowed.effects, allowed.debug())
        denied = dispatch(
            self.rest,
            "GET",
            "/api/people/7",
            headers=_JSON,
            handler_body="AuthenticationRequired := True;",
        )
        self.assertEqual(denied.matched, allowed.matched, denied.debug())
        self.assertEqual(denied.effects, [], denied.debug())
        self.assertNotIn("GetPeople", " ".join(denied.effects))


if __name__ == "__main__":
    unittest.main(verbosity=2)
