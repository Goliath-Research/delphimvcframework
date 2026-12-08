# -*- coding: utf-8 -*-
"""Security spec: an HTTPS wizard project must not open a cleartext WebSocket.

These tests fail while the wizard still emits a plain WebSocket listener for an
HTTPS project. They pass when that listener is not started, or when it is
started only after a TLS handler is installed and the startup log does not
advertise ws://.

Run:

    python3 -m unittest unittests.security.test_generated_websocket_cleartext -v

The render step follows TemplatePro's if / else / endif, the eq filter, and
boolean truthiness (sources/TemplatePro.pas). Config keys are the ones
GetConfigModel writes; dots become underscores the way
TDMVCTemplateEngine.PrepareModel does (ideexpert/DMVC.Expert.CodeGen.TemplateEngine.pas).

Not covered, because those templates never activate TMVCWebSocketServer:

- HTTP.sys program and service templates
- WebBroker Windows service (service.pas.tpro)
- ISAPI and Apache program templates
- the FastCGI branch of program.dpr.tpro
- program_service*.dpr.tpro, which only lists the unit; the Indy service
  listener is service_indydirect.pas.tpro and is covered
"""

from __future__ import annotations

import os
import re
import unittest


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TEMPLATES = os.path.join(REPO_ROOT, 'ideexpert', 'templates')
WIZARD_PAS = os.path.join(REPO_ROOT, 'ideexpert', 'DMVC.Expert.Forms.NewProjectWizard.pas')
PRESETS_PAS = os.path.join(REPO_ROOT, 'ideexpert', 'DMVC.Expert.Presets.pas')
COMMONS_PAS = os.path.join(REPO_ROOT, 'ideexpert', 'DMVC.Expert.Commons.pas')
WIZARD_DFM = os.path.join(REPO_ROOT, 'ideexpert', 'DMVC.Expert.Forms.NewProjectWizard.dfm')
SERVER_PAS = os.path.join(REPO_ROOT, 'sources', 'MVCFramework.WebSocket.Server.pas')


def _read(path):
    with open(path, 'r', encoding='utf-8', errors='replace') as handle:
        return handle.read()


# ---------------------------------------------------------------------------
# TemplatePro subset used by the wizard templates.
# IsTruthy: sources/TemplatePro.pas TTProCompiledTemplate.IsTruthy
# eq: ComparandOperator string branch (case-sensitive '=')
# if/else/endif: Render ttIfThen / ttElse / ttEndIf
# missing variable: GetVarAsTValue returns empty, which is not truthy
# ---------------------------------------------------------------------------

def _is_truthy(value):
    if value is None:
        return False
    if isinstance(value, bool):
        text = 'true' if value else 'false'
    else:
        text = str(value)
    return text.lower() not in ('false', '0', '')


def _lookup(data, name):
    if name in data:
        return data[name]
    return None


def _eval_condition(expr, data):
    expr = expr.strip()
    if '|' not in expr:
        return _is_truthy(_lookup(data, expr))
    var_name, filters = expr.split('|', 1)
    value = _lookup(data, var_name.strip())
    for raw_filter in filters.split('|'):
        raw_filter = raw_filter.strip()
        match = re.fullmatch(r'(eq|ne)\s*,\s*"([^"]*)"', raw_filter, flags=re.IGNORECASE)
        if not match:
            raise AssertionError('unsupported template filter: ' + raw_filter)
        op, expected = match.group(1).lower(), match.group(2)
        left = '' if value is None else str(value)
        value = (left == expected) if op == 'eq' else (left != expected)
    return _is_truthy(value)


def _substitute(expr, data):
    name = expr.strip()
    if name.startswith(':'):
        name = name[1:].strip()
    value = _lookup(data, name)
    if value is None:
        return ''
    return str(value)


def render_template(text, data, base_dir, including=None):
    """Render the TemplatePro constructs the wizard templates use."""
    if including is None:
        including = set()
    out = []
    emit_stack = [True]
    taken_stack = []
    i = 0
    length = len(text)
    while i < length:
        start = text.find('{{', i)
        if start < 0:
            if emit_stack[-1]:
                out.append(text[i:])
            break
        if emit_stack[-1]:
            out.append(text[i:start])
        end = text.find('}}', start)
        if end < 0:
            raise AssertionError('unclosed template tag')
        tag = text[start + 2:end].strip()
        i = end + 2
        if tag.startswith('if '):
            parent = emit_stack[-1]
            cond = _eval_condition(tag[3:], data) if parent else False
            emit_stack.append(parent and cond)
            taken_stack.append(bool(cond) or (not parent))
        elif tag.startswith('elseif ') or tag.startswith('elsif '):
            parent = emit_stack[-2]
            taken = taken_stack[-1]
            cond = _eval_condition(tag.split(' ', 1)[1], data) if parent and not taken else False
            emit_stack[-1] = parent and (not taken) and cond
            if emit_stack[-1]:
                taken_stack[-1] = True
        elif tag == 'else':
            parent = emit_stack[-2]
            taken = taken_stack[-1]
            emit_stack[-1] = parent and (not taken)
            taken_stack[-1] = True
        elif tag == 'endif':
            emit_stack.pop()
            taken_stack.pop()
        elif tag.startswith('include '):
            if not emit_stack[-1]:
                continue
            name_match = re.search(r'"([^"]+)"', tag)
            if not name_match:
                raise AssertionError('include without a file name: ' + tag)
            inc_name = name_match.group(1)
            if inc_name in including:
                raise AssertionError('recursive include: ' + inc_name)
            inc_path = os.path.join(base_dir, inc_name.replace('/', os.sep))
            inc_text = _read(inc_path)
            out.append(render_template(inc_text, data, base_dir, including | {inc_name}))
        elif tag.startswith(':'):
            if emit_stack[-1]:
                out.append(_substitute(tag, data))
        elif tag.startswith('for ') or tag == 'endfor':
            raise AssertionError('this security render does not implement loops: ' + tag)
        else:
            raise AssertionError('unsupported template tag: ' + tag)
    if len(emit_stack) != 1:
        raise AssertionError('unbalanced if/endif')
    return ''.join(out)


def prepare_model(config):
    """TDMVCTemplateEngine.PrepareModel: dots in JSON keys become underscores."""
    data = {}
    for key, value in config.items():
        data[key.replace('.', '_')] = value
    data.setdefault('current_year', '2026')
    data.setdefault('new_guid', '{00000000-0000-0000-0000-000000000000}')
    data.setdefault('scrambled_alphabet', 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')
    return data


def render_named_template(template_name, config):
    text = _read(os.path.join(TEMPLATES, template_name))
    return render_template(text, prepare_model(config), TEMPLATES)


# ---------------------------------------------------------------------------
# Pascal subset for the wizard form, presets, and config model.
# ---------------------------------------------------------------------------

class StringList(list):
    def Delete(self, index):
        del self[int(index)]

    @property
    def Count(self):
        return len(self)


class Control(object):
    def __init__(self, type_name):
        self.type_name = type_name
        self.Checked = False
        self.ItemIndex = -1
        self.Text = ''
        self.TextHint = ''
        self.Enabled = True
        self.Visible = True
        self.Caption = ''
        self.Items = StringList()

    def __getitem__(self, index):
        return self.Items[index]


class IndexedStore(object):
    def __init__(self, store, caster):
        self.store = store
        self.caster = caster

    def get(self, key):
        return self.store[key]

    def set(self, key, value):
        self.store[key] = self.caster(value)


class JsonModel(object):
    def __init__(self):
        self.values = {}

    def Clear(self):
        self.values.clear()

    @property
    def S(self):
        return IndexedStore(self.values, lambda value: '' if value is None else str(value))

    @property
    def B(self):
        return IndexedStore(self.values, _as_bool)

    @property
    def I(self):
        return IndexedStore(self.values, lambda value: int(value))

    def as_dict(self):
        return dict(self.values)


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value != 0
    raise AssertionError('expected a boolean config value, got %r' % (value,))


class Token(object):
    def __init__(self, kind, text):
        self.kind = kind
        self.text = text

    def __repr__(self):
        return '%s(%s)' % (self.kind, self.text)


_KEYWORDS = {
    'begin', 'end', 'if', 'then', 'else', 'case', 'of', 'and', 'or', 'not',
    'procedure', 'function', 'var', 'const', 'type', 'div', 'mod', 'xor',
    'true', 'false', 'nil',
}


def tokenize(src):
    tokens = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch.isspace():
            i += 1
            continue
        if src.startswith('//', i):
            i = src.find('\n', i)
            if i < 0:
                break
            continue
        if ch == '{':
            j = src.find('}', i + 1)
            i = n if j < 0 else j + 1
            continue
        if src.startswith('(*', i):
            j = src.find('*)', i + 2)
            i = n if j < 0 else j + 2
            continue
        if ch == "'":
            j = i + 1
            chars = []
            while j < n:
                if src[j] == "'":
                    if j + 1 < n and src[j + 1] == "'":
                        chars.append("'")
                        j += 2
                        continue
                    j += 1
                    break
                chars.append(src[j])
                j += 1
            tokens.append(Token('string', ''.join(chars)))
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (src[j].isdigit() or src[j] == '.'):
                j += 1
            tokens.append(Token('number', src[i:j]))
            i = j
            continue
        if ch.isalpha() or ch == '_':
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == '_'):
                j += 1
            word = src[i:j]
            kind = 'kw' if word.lower() in _KEYWORDS else 'ident'
            tokens.append(Token(kind, word))
            i = j
            continue
        for symbol in (':=', '<>', '<=', '>=', '..'):
            if src.startswith(symbol, i):
                tokens.append(Token('op', symbol))
                i += len(symbol)
                break
        else:
            tokens.append(Token('op', ch))
            i += 1
    return tokens


class Parser(object):
    def __init__(self, tokens, env):
        self.tokens = tokens
        self.i = 0
        self.env = env

    def _peek(self):
        if self.i >= len(self.tokens):
            return None
        return self.tokens[self.i]

    def _at_kw(self, *words):
        tok = self._peek()
        return tok is not None and tok.kind == 'kw' and tok.text.lower() in words

    def _at_op(self, *ops):
        tok = self._peek()
        return tok is not None and tok.kind == 'op' and tok.text in ops

    def _accept_kw(self, word):
        if self._at_kw(word):
            self.i += 1
            return True
        return False

    def _accept_op(self, op):
        if self._at_op(op):
            self.i += 1
            return True
        return False

    def _expect_kw(self, word):
        if not self._accept_kw(word):
            raise AssertionError('expected %s, got %s' % (word, self._peek()))

    def _expect_op(self, op):
        if not self._accept_op(op):
            raise AssertionError('expected %s, got %s' % (op, self._peek()))

    def parse_statements(self):
        while self._peek() is not None and not self._at_kw('end', 'else'):
            if self._at_kw('until', 'finally', 'except'):
                break
            self.parse_statement()

    def parse_statement(self):
        if self._accept_kw('begin'):
            self.parse_statements()
            self._expect_kw('end')
            self._accept_op(';')
            return
        if self._at_kw('if'):
            self._parse_if()
            return
        if self._at_kw('case'):
            self._parse_case()
            return
        if self._at_kw('procedure', 'function'):
            raise AssertionError('nested routine was not stripped: %s' % self._peek())
        target = self._parse_lvalue()
        if self._accept_op(':='):
            value = self.parse_expr()
            self._accept_op(';')
            target(value)
            return
        # procedure call
        self._accept_op(';')

    def _parse_if(self):
        self._expect_kw('if')
        cond = self.parse_expr()
        self._expect_kw('then')
        if cond:
            self.parse_statement()
            if self._accept_kw('else'):
                self._skip_statement()
        else:
            self._skip_statement()
            if self._accept_kw('else'):
                self.parse_statement()

    def _parse_case(self):
        self._expect_kw('case')
        subject = self.parse_expr()
        self._expect_kw('of')
        case_at = self.i
        matched = False
        while self._peek() is not None and not self._at_kw('end', 'else'):
            labels = [self.parse_expr()]
            while self._accept_op(','):
                labels.append(self.parse_expr())
            self._expect_op(':')
            if (not matched) and any(label == subject for label in labels):
                matched = True
                self.parse_statement()
            else:
                self._skip_statement()
        if self._accept_kw('else'):
            if not matched:
                self.parse_statements()
            else:
                self._skip_until_end()
        if not self._at_kw('end'):
            window = self.tokens[max(0, case_at - 5):min(len(self.tokens), case_at + 30)]
            tail = self.tokens[max(0, self.i - 8):self.i + 8]
            raise AssertionError('case subject %r missing end; near start %s; at %s' % (subject, window, tail))
        self._expect_kw('end')
        self._accept_op(';')

    def _skip_statement(self):
        if self._accept_kw('begin'):
            depth = 1
            while self._peek() is not None and depth:
                # case/end uses the same closer as begin/end.
                if self._at_kw('begin', 'case'):
                    depth += 1
                    self.i += 1
                elif self._at_kw('end'):
                    depth -= 1
                    self.i += 1
                else:
                    self.i += 1
            self._accept_op(';')
            return
        if self._at_kw('if'):
            self._expect_kw('if')
            self._skip_expr_until(('then',))
            self._expect_kw('then')
            self._skip_statement()
            if self._accept_kw('else'):
                self._skip_statement()
            return
        if self._at_kw('case'):
            self._expect_kw('case')
            self._skip_expr_until(('of',))
            self._expect_kw('of')
            self._skip_until_end()
            self._expect_kw('end')
            self._accept_op(';')
            return
        while self._peek() is not None and not self._at_op(';') and not self._at_kw('end', 'else'):
            self.i += 1
        self._accept_op(';')

    def _skip_until_end(self):
        depth = 0
        while self._peek() is not None:
            if self._at_kw('begin', 'case'):
                depth += 1
                self.i += 1
            elif self._at_kw('end'):
                if depth == 0:
                    return
                depth -= 1
                self.i += 1
            else:
                self.i += 1

    def _skip_expr_until(self, keywords):
        depth = 0
        while self._peek() is not None:
            if self._at_op('('):
                depth += 1
            elif self._at_op(')'):
                depth -= 1
            elif depth == 0 and self._at_kw(*keywords):
                return
            self.i += 1

    def parse_expr(self):
        return self._parse_or()

    def _parse_or(self):
        left = self._parse_and()
        while self._accept_kw('or'):
            right = self._parse_and()
            left = _as_bool(left) or _as_bool(right)
        return left

    def _parse_and(self):
        left = self._parse_cmp()
        while self._accept_kw('and'):
            right = self._parse_cmp()
            left = _as_bool(left) and _as_bool(right)
        return left

    def _parse_cmp(self):
        left = self._parse_add()
        if self._at_op('=', '<>', '<', '>', '<=', '>='):
            op = self._peek().text
            self.i += 1
            right = self._parse_add()
            if op == '=':
                return left == right
            if op == '<>':
                return left != right
            if op == '<':
                return left < right
            if op == '>':
                return left > right
            if op == '<=':
                return left <= right
            return left >= right
        return left

    def _parse_add(self):
        left = self._parse_unary()
        while self._at_op('+', '-'):
            op = self._peek().text
            self.i += 1
            right = self._parse_unary()
            if op == '+':
                if isinstance(left, str) or isinstance(right, str):
                    left = str(left) + str(right)
                else:
                    left = left + right
            else:
                left = left - right
        return left

    def _parse_unary(self):
        if self._accept_kw('not'):
            return not _as_bool(self._parse_unary())
        if self._accept_op('-'):
            return -self._parse_unary()
        if self._accept_op('+'):
            return self._parse_unary()
        return self._parse_primary()

    def _parse_primary(self):
        tok = self._peek()
        if tok is None:
            raise AssertionError('unexpected end of expression')
        if tok.kind == 'number':
            self.i += 1
            if '.' in tok.text:
                return float(tok.text)
            return int(tok.text)
        if tok.kind == 'string':
            self.i += 1
            return tok.text
        if tok.kind == 'kw' and tok.text.lower() == 'true':
            self.i += 1
            return True
        if tok.kind == 'kw' and tok.text.lower() == 'false':
            self.i += 1
            return False
        if tok.kind == 'kw' and tok.text.lower() == 'nil':
            self.i += 1
            return None
        if self._accept_op('('):
            value = self.parse_expr()
            self._expect_op(')')
            return value
        if self._accept_op('['):
            values = []
            if not self._at_op(']'):
                values.append(self.parse_expr())
                while self._accept_op(','):
                    values.append(self.parse_expr())
            self._expect_op(']')
            return values
        if tok.kind == 'ident':
            return self._parse_atom()
        raise AssertionError('unexpected token in expression: %s' % tok)

    def _parse_atom(self):
        name = self._peek().text
        self.i += 1
        value = self._resolve(name)
        # Delphi allows a parameterless call without parentheses.
        if callable(value) and not self._at_op('('):
            value = value()
        while True:
            if self._accept_op('.'):
                member = self._peek().text
                self.i += 1
                value = _member(value, member)
                if callable(value) and not self._at_op('('):
                    value = value()
                continue
            if self._accept_op('['):
                index = self.parse_expr()
                self._expect_op(']')
                value = value.get(index) if isinstance(value, IndexedStore) else value[index]
                continue
            if self._accept_op('('):
                args = []
                if not self._at_op(')'):
                    args.append(self.parse_expr())
                    while self._accept_op(','):
                        args.append(self.parse_expr())
                self._expect_op(')')
                value = _call(value, args)
                continue
            return value

    def _resolve(self, name):
        lowered = name.lower()
        for scope in self.env:
            if lowered in scope:
                return scope[lowered]
        # Type names and set elements (TypeInfo(TMVCNameCase), rfIgnoreCase)
        # are not values the security check reads. Keep the identifier.
        return name

    def _parse_lvalue(self):
        name = self._peek().text
        if self._peek().kind != 'ident':
            raise AssertionError('expected statement, got %s' % self._peek())
        self.i += 1
        container_box = [self._resolve(name)]
        member_box = [None]

        def current():
            return container_box[0] if member_box[0] is None else _member(container_box[0], member_box[0])

        while True:
            if self._at_op('.') and self.tokens[self.i + 1].text.lower() != 'create':
                # peek ahead: assignment target member, not a call we execute yet
                self.i += 1
                member = self._peek().text
                self.i += 1
                if member_box[0] is None:
                    parent = container_box[0]
                else:
                    parent = _member(container_box[0], member_box[0])
                container_box[0] = parent
                member_box[0] = member
                continue
            if self._accept_op('['):
                index = self.parse_expr()
                self._expect_op(']')
                store = current()
                return lambda value, store=store, index=index: store.set(index, value)
            if self._accept_op('('):
                args = []
                if not self._at_op(')'):
                    args.append(self.parse_expr())
                    while self._accept_op(','):
                        args.append(self.parse_expr())
                self._expect_op(')')
                result = _call(current(), args)
                return lambda value, result=result: None
            break

        parent = container_box[0]
        member = member_box[0]
        if member is None:
            scope = self.env[0]

            def assign_name(value, scope=scope, key=name.lower()):
                scope[key] = value

            return assign_name

        def assign_member(value, parent=parent, member=member):
            setattr(parent, member, value)

        return assign_member


def _member(value, name):
    if isinstance(value, IndexedStore):
        raise AssertionError('member %s on indexed store' % name)
    if isinstance(value, dict) and name in value:
        return value[name]
    return getattr(value, name)


def _call(fn, args):
    if fn is None:
        raise AssertionError('calling nil')
    if isinstance(fn, str):
        raise AssertionError('calling a string %r' % (fn,))
    return fn(*args)


def _load_string_consts(src):
    found = {}
    # class const blocks: Name = 'value'
    for match in re.finditer(r"^\s*(\w+)\s*=\s*'([^']*)'\s*;", src, flags=re.M):
        found[match.group(1).lower()] = match.group(2)
    classes = {}
    for match in re.finditer(r'\b(\w+)\s*=\s*class\b', src):
        classes[match.group(1).lower()] = {}
    # Assign consts that appear after `Name = class` until the next `end;`.
    for class_match in re.finditer(r'\b(\w+)\s*=\s*(?:class|record)\b', src):
        body_start = class_match.end()
        body_end = src.find('\nend;', body_start)
        body = src[body_start:body_end if body_end >= 0 else body_start]
        bucket = {}
        for item in re.finditer(r"^\s*(\w+)\s*=\s*'([^']*)'\s*;", body, flags=re.M):
            bucket[item.group(1).lower()] = item.group(2)
        if bucket:
            classes[class_match.group(1).lower()] = bucket
    return classes


class ConstClass(object):
    def __init__(self, mapping):
        object.__setattr__(self, '_map', {key.lower(): value for key, value in mapping.items()})

    def __getattr__(self, name):
        mapping = object.__getattribute__(self, '_map')
        key = name.lower()
        if key in mapping:
            return mapping[key]
        raise AttributeError(name)


def _load_dfm_controls(src):
    controls = {}
    stack = []
    lines = src.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        obj = re.match(r'\s*object\s+(\w+)\s*:\s*(\w+)', line)
        if obj:
            control = Control(obj.group(2))
            controls[obj.group(1).lower()] = control
            stack.append(control)
            i += 1
            continue
        if re.match(r'\s*end\b', line):
            if stack:
                stack.pop()
            i += 1
            continue
        if not stack:
            i += 1
            continue
        control = stack[-1]
        checked = re.match(r'\s*Checked\s*=\s*(True|False)', line, flags=re.I)
        if checked:
            control.Checked = checked.group(1).lower() == 'true'
            i += 1
            continue
        item_index = re.match(r'\s*ItemIndex\s*=\s*(-?\d+)', line)
        if item_index:
            control.ItemIndex = int(item_index.group(1))
            i += 1
            continue
        text = re.match(r"\s*Text\s*=\s*'([^']*)'", line)
        if text:
            control.Text = text.group(1)
            i += 1
            continue
        hint = re.match(r"\s*TextHint\s*=\s*'([^']*)'", line)
        if hint:
            control.TextHint = hint.group(1)
            i += 1
            continue
        if re.match(r'\s*Items\.Strings\s*=\s*\(', line):
            items = []
            depth = 0
            in_string = False
            buf = []
            while i < len(lines):
                for ch in lines[i]:
                    if in_string:
                        if ch == "'":
                            in_string = False
                            items.append(''.join(buf))
                            buf = []
                        else:
                            buf.append(ch)
                    elif ch == "'":
                        in_string = True
                    elif ch == '(':
                        depth += 1
                    elif ch == ')':
                        depth -= 1
                i += 1
                if depth <= 0 and not in_string:
                    break
            control.Items = StringList(items)
            continue
        i += 1
    return controls


def _extract_routine_body(src, name):
    tokens = tokenize(src)
    target = name.lower()
    found = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.kind == 'kw' and tok.text.lower() in ('procedure', 'function'):
            j = i + 1
            parts = []
            while j < len(tokens) and tokens[j].kind == 'ident':
                parts.append(tokens[j].text.lower())
                j += 1
                if j < len(tokens) and tokens[j].text == '.':
                    j += 1
                    continue
                break
            routine = parts[-1] if parts else ''
            if routine == target:
                found.append(j)
        i += 1
    if not found:
        raise AssertionError('routine not found: ' + name)
    # The implementation follows any interface declaration. Use the last match.
    return _body_after_header(tokens, found[-1])


def _body_after_header(tokens, i):
    # Skip the parameter list and return type through the header semicolon.
    depth = 0
    while i < len(tokens):
        if tokens[i].text == '(':
            depth += 1
        elif tokens[i].text == ')':
            depth -= 1
        elif tokens[i].text == ';' and depth == 0:
            i += 1
            break
        i += 1
    while i < len(tokens) and tokens[i].kind == 'kw' and tokens[i].text.lower() in ('procedure', 'function'):
        i = _skip_nested_routine(tokens, i)
    if i >= len(tokens) or tokens[i].text.lower() != 'begin':
        raise AssertionError('routine has no begin, at %s' % (tokens[i] if i < len(tokens) else 'EOF',))
    begin_at = i
    depth = 0
    while i < len(tokens):
        word = tokens[i].text.lower() if tokens[i].kind == 'kw' else ''
        # case/end and begin/end both close with end.
        if word in ('begin', 'case'):
            depth += 1
        elif word == 'end':
            depth -= 1
            if depth == 0:
                return tokens[begin_at + 1:i]
        i += 1
    raise AssertionError('routine begin without end')


def _skip_nested_routine(tokens, i):
    # i points at procedure/function. Consume through the matching end.
    depth = 0
    seen_begin = False
    i += 1
    while i < len(tokens):
        word = tokens[i].text.lower() if tokens[i].kind == 'kw' else ''
        if word in ('begin', 'case'):
            seen_begin = True
            depth += 1
        elif word == 'end':
            depth -= 1
            if seen_begin and depth == 0:
                i += 1
                if i < len(tokens) and tokens[i].text == ';':
                    i += 1
                return i
        i += 1
    raise AssertionError('unclosed nested routine')


def _same_text(left, right):
    return str(left).lower() == str(right).lower()


def _get_enum_name(_type_info, index):
    return 'ncItem%d' % int(index)


def _extract_file_name(path):
    return os.path.basename(str(path).replace('\\', os.sep))


def _string_replace(text, old, new, _flags=None):
    return str(text).replace(str(old), str(new))


def _substring(text, start, count=None):
    # TStringHelper.Substring is 0-based.
    start = int(start)
    if count is None:
        return str(text)[start:]
    return str(text)[start:start + int(count)]


class _StrHelper(object):
    def __init__(self, text):
        self.text = str(text)

    def Substring(self, start, count=None):
        return _substring(self.text, start, count)

    def ToString(self):
        return self.text

    def IsEmpty(self):
        return self.text == ''

    def __str__(self):
        return self.text


def _run_routine(src, name, scopes):
    body = _extract_routine_body(src, name)
    parser = Parser(body, scopes)
    parser.parse_statements()
    if parser._peek() is not None:
        raise AssertionError('%s stopped early at %s' % (name, parser._peek()))


def _wizard_scopes(form, constants):
    """Names visible inside the form's methods and the preset procedures."""

    def get_project_name():
        text = str(form.edtprojectname.Text).strip()
        return text or 'DMVCFrameworkProject1'

    def get_server_port():
        text = str(form.edtserverport.Text).strip()
        try:
            port = int(text)
        except ValueError:
            return 8080
        if 0 < port < 65535:
            return port
        return 8080

    def port_to_string():
        return str(get_server_port())

    class _Port(int):
        def ToString(self):
            return str(int(self))

    def get_server_port_value():
        return _Port(get_server_port())

    def get_controller_class_name():
        text = str(form.edtcontrollerclassname.Text).strip()
        return text or 'TController'

    def get_web_module_class_name():
        text = str(form.edtwebmodulename.Text).strip()
        raw = text or 'TWebModule'
        return _StrHelper(raw)

    def get_jsonrpc():
        return bool(form.chkjsonrpc.Checked)

    def get_jsonrpc_class_name():
        if not get_jsonrpc():
            return ''
        text = str(form.edtjsonrpcclassname.Text).strip()
        return text or str(form.edtjsonrpcclassname.TextHint)

    methods = {
        'getprojectname': get_project_name,
        'getserverport': get_server_port_value,
        'getcontrollerclassname': get_controller_class_name,
        'getwebmoduleclassname': get_web_module_class_name,
        'getcreatejsonrpcinterface': get_jsonrpc,
        'getjsonrpcclassname': get_jsonrpc_class_name,
        'sametext': _same_text,
        'getenumname': _get_enum_name,
        'typeinfo': lambda _name: _name,
        'extractfilename': _extract_file_name,
        'stringreplace': _string_replace,
        'trim': lambda value: str(value).strip(),
        'syncserverport': lambda _port: None,
        'inttostr': lambda value: str(int(value)),
    }
    # Form fields are addressed without a qualifier inside the form,
    # and as AForm.<field> from the preset unit.
    form_names = {}
    for key, control in form._fields.items():
        form_names[key.lower()] = control
    form_names['fmodel'] = form.fmodel
    form_names['self'] = form
    const_names = {}
    for key, value in constants.items():
        const_names[key.lower()] = value
    preset_names = {'aform': form}
    return [methods, form_names, const_names, preset_names]


class WizardForm(object):
    def __init__(self, controls, model):
        fields = {}
        for name, control in controls.items():
            fields[name.lower()] = control
        fields['fmodel'] = model
        object.__setattr__(self, '_fields', fields)

    def __getattr__(self, name):
        fields = object.__getattribute__(self, '_fields')
        key = name.lower()
        if key in fields:
            return fields[key]
        raise AttributeError(name)

    def __setattr__(self, name, value):
        fields = object.__getattribute__(self, '_fields')
        fields[name.lower()] = value


def load_constants():
    classes = _load_string_consts(_read(COMMONS_PAS))
    wrapped = {}
    for name, mapping in classes.items():
        wrapped[name] = ConstClass(mapping)
    return wrapped


def new_form():
    controls = _load_dfm_controls(_read(WIZARD_DFM))
    model = JsonModel()
    form = WizardForm(controls, model)
    # FormCreate clears these before a preset runs.
    form.chkwebsocketserver.Checked = False
    form.chkjsonrpc.Checked = False
    return form


def apply_preset(form, preset_name, constants):
    scopes = _wizard_scopes(form, constants)
    _run_routine(_read(PRESETS_PAS), preset_name, scopes)


def run_idle_constraints(form, constants):
    scopes = _wizard_scopes(form, constants)
    _run_routine(_read(WIZARD_PAS), 'ApplicationEventsIdle', scopes)


def build_config_model(form, constants):
    form.fmodel.Clear()
    scopes = _wizard_scopes(form, constants)
    _run_routine(_read(WIZARD_PAS), 'GetConfigModel', scopes)
    config = form.fmodel.as_dict()
    # DMVC.Expert.ProjectGenerator.pas materializes these before Render.
    config['program.ssv.any'] = bool(
        config.get('program.ssv.mustache')
        or config.get('program.ssv.templatepro')
        or config.get('program.ssv.webstencils')
    )
    config['controller.main.generate'] = bool(
        config.get('controller.index_methods.generate')
        or config.get('controller.action_filters.generate')
        or config.get('program.ssv.any')
    )
    engine = config.get('program.server_engine') or ''
    if engine == '':
        config['program.server_engine'] = 'webbroker'
    return config


def startup_template_for(config):
    """The file ProjectGenerator renders that calls the WebSocket server Active.

    Indy Direct Windows service activates the listener in ServiceU
    (service_indydirect.pas.tpro), not in the dpr. Console Indy Direct
    activates it in program_indydirect.dpr.tpro. WebBroker console uses
    program.dpr.tpro. Other program types do not activate this listener.
    """
    engine = config.get('program.server_engine') or 'webbroker'
    program_type = config.get('program.type') or ''
    if engine == 'indydirect':
        if program_type == 'windows.service':
            return 'service_indydirect.pas.tpro'
        return 'program_indydirect.dpr.tpro'
    if engine == 'httpsys':
        return None
    if program_type == 'windows.service':
        return 'service.pas.tpro'
    if program_type in ('isapi', 'apache', 'fastcgi.console'):
        return None
    return 'program.dpr.tpro'


# ---------------------------------------------------------------------------
# Cleartext listener check.
# ---------------------------------------------------------------------------

def _strip_pascal_comments(src):
    out = []
    i = 0
    n = len(src)
    while i < n:
        if src.startswith('//', i):
            j = src.find('\n', i)
            if j < 0:
                break
            out.append('\n')
            i = j + 1
            continue
        if src.startswith('(*', i):
            j = src.find('*)', i + 2)
            i = n if j < 0 else j + 2
            continue
        if src[i] == '{':
            j = src.find('}', i + 1)
            i = n if j < 0 else j + 1
            continue
        if src[i] == "'":
            j = i + 1
            while j < n:
                if src[j] == "'":
                    if j + 1 < n and src[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(src[i:j])
            i = j
            continue
        out.append(src[i])
        i += 1
    return ''.join(out)


def _routine_body_text(src, kind, qualified_name):
    """Return the begin..end body of a constructor, procedure, or function."""
    pattern = re.compile(
        r'\b%s\s+%s\b' % (kind, qualified_name.replace('.', r'\.')),
        flags=re.IGNORECASE,
    )
    match = pattern.search(src)
    if not match:
        return ''
    tokens = tokenize(src[match.start():])
    # Find the first begin after the header.
    i = 0
    depth_paren = 0
    seen_semi = False
    while i < len(tokens):
        if tokens[i].text == '(':
            depth_paren += 1
        elif tokens[i].text == ')':
            depth_paren -= 1
        elif tokens[i].text == ';' and depth_paren == 0:
            seen_semi = True
        elif seen_semi and tokens[i].kind == 'kw' and tokens[i].text.lower() == 'begin':
            begin_at = i
            depth = 0
            while i < len(tokens):
                word = tokens[i].text.lower() if tokens[i].kind == 'kw' else ''
                if word == 'begin':
                    depth += 1
                elif word == 'end':
                    depth -= 1
                    if depth == 0:
                        return ' '.join(tok.text for tok in tokens[begin_at:i + 1])
                i += 1
            return ''
        i += 1
    return ''


_TLS_PROPERTY = re.compile(
    r'\b(\w+)\s*\.\s*(IOHandler|CertFile|KeyFile|UseHTTPS|SSLOptions|HTTPSConfigurator)\s*:=',
    flags=re.IGNORECASE,
)
_CLEARTEXT_WS = re.compile(r'(?<![sS])[wW][sS]://')
_CREATE_WS = re.compile(
    r'\b(\w+)\s*:=\s*(?:BuildWebSocketServer|TMVCWebSocketServer\s*\.\s*Create)\s*\(',
    flags=re.IGNORECASE,
)
_ALIAS = re.compile(r'\b(\w+)\s*:=\s*(\w+)\s*;')
_ACTIVE = re.compile(r'\b(\w+)\s*\.\s*Active\s*:=\s*True\b', flags=re.IGNORECASE)


def _statement_at(src, index):
    end = src.find(';', index)
    if end < 0:
        end = len(src)
    return src[index:end]


def _iohandler_is_tls(statement):
    if re.search(r'\bIOHandler\s*:=', statement, flags=re.IGNORECASE):
        return re.search(r'Taurus|SSL|TLS', statement, flags=re.IGNORECASE) is not None
    return True


def _body_installs_tls(body):
    if not body:
        return False
    for match in _TLS_PROPERTY.finditer(body):
        if _iohandler_is_tls(_statement_at(body, match.start())):
            return True
    return False


def _framework_constructor_installs_tls(server_source):
    body = _routine_body_text(server_source, 'constructor', 'TMVCWebSocketServer.Create')
    return _body_installs_tls(body)


def _unit_builder_installs_tls(unit_source):
    body = _routine_body_text(unit_source, 'function', 'BuildWebSocketServer')
    return _body_installs_tls(body)


def cleartext_websocket_reason(startup_source, websocket_unit_source, server_source):
    """Empty when this rendered startup does not expose a cleartext WebSocket.

    A listener is protected when it is not activated, or when TLS is installed
    on that server object before Active := True (in the startup file, in
    BuildWebSocketServer, or in TMVCWebSocketServer.Create) and the startup
    text does not advertise a ws:// URL.
    """
    startup = _strip_pascal_comments(startup_source)
    created = {}
    for match in _CREATE_WS.finditer(startup):
        created[match.group(1).lower()] = match.start()
    changed = True
    while changed:
        changed = False
        for match in _ALIAS.finditer(startup):
            dest, src = match.group(1).lower(), match.group(2).lower()
            if src in created and dest not in created:
                created[dest] = match.start()
                changed = True
    activations = []
    for match in _ACTIVE.finditer(startup):
        if match.group(1).lower() in created:
            activations.append(match)
    if not activations:
        return ''
    constructor_tls = _framework_constructor_installs_tls(server_source)
    builder_tls = _unit_builder_installs_tls(websocket_unit_source or '')
    for match in activations:
        name = match.group(1)
        active_at = match.start()
        configured = constructor_tls or builder_tls
        if not configured:
            for prop in _TLS_PROPERTY.finditer(startup):
                if prop.group(1).lower() != name.lower():
                    continue
                if prop.start() > active_at:
                    continue
                if _iohandler_is_tls(_statement_at(startup, prop.start())):
                    configured = True
                    break
        if not configured:
            snippet = startup[max(0, created[name.lower()] - 40):active_at + 80]
            return (
                '%s is set Active without a TLS IOHandler, certificate, or '
                'UseHTTPS assignment on that WebSocket server.\n%s'
                % (name, snippet)
            )
        window = startup[created[name.lower()]:active_at]
        if _CLEARTEXT_WS.search(window) or _CLEARTEXT_WS.search(startup[active_at:active_at + 400]):
            return (
                '%s is activated, but the startup text still advertises ws:// '
                'rather than wss://.' % name
            )
    return ''


def generate(form, constants):
    run_idle_constraints(form, constants)
    config = build_config_model(form, constants)
    template_name = startup_template_for(config)
    startup = render_named_template(template_name, config) if template_name else ''
    websocket_unit = ''
    if config.get('websocketserver.generate'):
        websocket_unit = render_named_template('websocketserver.pas.tpro', config)
    return config, template_name, startup, websocket_unit


class GeneratedWebSocketCleartextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.constants = load_constants()
        cls.server_source = _read(SERVER_PAS)

    def _form_from_preset(self, preset_name):
        form = new_form()
        apply_preset(form, preset_name, self.constants)
        return form

    def test_template_renderer_if_eq_and_truthiness(self):
        https = render_template(
            '{{if protocol|eq,"https"}}TLS{{else}}PLAIN{{endif}}',
            {'protocol': 'https'},
            TEMPLATES,
        )
        plain = render_template(
            '{{if protocol|eq,"https"}}TLS{{else}}PLAIN{{endif}}',
            {'protocol': 'http'},
            TEMPLATES,
        )
        self.assertEqual(https, 'TLS')
        self.assertEqual(plain, 'PLAIN')
        self.assertEqual(
            render_template('{{if flag}}YES{{else}}NO{{endif}}', {'flag': True}, TEMPLATES),
            'YES',
        )
        self.assertEqual(
            render_template('{{if flag}}YES{{else}}NO{{endif}}', {'flag': False}, TEMPLATES),
            'NO',
        )
        self.assertEqual(
            render_template('X{{if missing}}Y{{endif}}Z', {}, TEMPLATES),
            'XZ',
        )
        nested = render_template(
            '{{if outer}}A{{if inner|eq,"https"}}B{{else}}C{{endif}}{{else}}D{{endif}}',
            {'outer': True, 'inner': 'https'},
            TEMPLATES,
        )
        self.assertEqual(nested, 'AB')

    def test_helper_rejects_http_tls_next_to_plain_websocket(self):
        startup = '''
            LServer.HTTPSConfigurator := TaurusTLSIndyConfigurator();
            LServer.UseHTTPS := True;
            LServer.CertFile := 'certificates\\localhost.crt';
            LWSServer := BuildWebSocketServer(9000);
            LWSServer.Active := True;
            LogI('Listening on ws://localhost:' + LWSServer.DefaultPort.ToString);
        '''
        reason = cleartext_websocket_reason(startup, 'function BuildWebSocketServer;\nbegin\nend;', 'constructor TMVCWebSocketServer.Create;\nbegin\nend;')
        self.assertNotEqual(reason, '')
        self.assertIn('LWSServer', reason)

    def test_helper_accepts_listener_left_closed(self):
        startup = '''
            LServer.UseHTTPS := True;
            LogI('Listening on https://localhost:');
        '''
        reason = cleartext_websocket_reason(startup, '', self.server_source)
        self.assertEqual(reason, '')

    def test_helper_accepts_tls_handler_before_active_and_wss_log(self):
        startup = '''
            LWSServer := BuildWebSocketServer(9000);
            LWSServer.IOHandler := TTaurusTLSServerIOHandler.Create(LWSServer);
            LWSServer.Active := True;
            LogI('Listening on wss://localhost:' + LWSServer.DefaultPort.ToString);
        '''
        reason = cleartext_websocket_reason(
            startup,
            'function BuildWebSocketServer;\nbegin\nend;',
            'constructor TMVCWebSocketServer.Create;\nbegin\nend;',
        )
        self.assertEqual(reason, '')

    def test_helper_rejects_tls_that_still_logs_ws(self):
        startup = '''
            LWSServer := BuildWebSocketServer(9000);
            LWSServer.IOHandler := TTaurusTLSServerIOHandler.Create(LWSServer);
            LWSServer.Active := True;
            LogI('Listening on ws://localhost:');
        '''
        reason = cleartext_websocket_reason(
            startup,
            'function BuildWebSocketServer;\nbegin\nend;',
            'constructor TMVCWebSocketServer.Create;\nbegin\nend;',
        )
        self.assertIn('ws://', reason)

    def test_fullstack_preset_does_not_open_cleartext_websocket(self):
        form = self._form_from_preset('ApplyPreset_FullStack')
        config, template_name, startup, websocket_unit = generate(form, self.constants)
        self.assertEqual(config.get('program.server.protocol'), 'https')
        self.assertEqual(template_name, 'program_indydirect.dpr.tpro')
        self.assertIn('TaurusTLSIndyConfigurator', startup)
        reason = cleartext_websocket_reason(startup, websocket_unit, self.server_source)
        self.assertEqual(reason, '', reason)

    def test_https_websocket_indy_console_does_not_open_cleartext_websocket(self):
        form = new_form()
        form.rgserverprotocol.ItemIndex = 1
        form.cbserverengine.ItemIndex = 1
        form.rgapplicationtype.ItemIndex = 0
        form.chkwebsocketserver.Checked = True
        form.edtserverport.Text = '443'
        config, template_name, startup, websocket_unit = generate(form, self.constants)
        self.assertEqual(config.get('program.server.protocol'), 'https')
        self.assertEqual(config.get('websocketserver.generate'), True)
        self.assertEqual(template_name, 'program_indydirect.dpr.tpro')
        self.assertIn('TaurusTLSIndyConfigurator', startup)
        reason = cleartext_websocket_reason(startup, websocket_unit, self.server_source)
        self.assertEqual(reason, '', reason)

    def test_https_websocket_indy_service_does_not_open_cleartext_websocket(self):
        form = self._form_from_preset('ApplyPreset_FullStack')
        form.rgapplicationtype.ItemIndex = 1
        config, template_name, startup, websocket_unit = generate(form, self.constants)
        self.assertEqual(config.get('program.server.protocol'), 'https')
        self.assertEqual(config.get('program.type'), 'windows.service')
        self.assertEqual(template_name, 'service_indydirect.pas.tpro')
        self.assertIn('TaurusTLSIndyConfigurator', startup)
        reason = cleartext_websocket_reason(startup, websocket_unit, self.server_source)
        self.assertEqual(reason, '', reason)

    def test_https_websocket_webbroker_console_does_not_open_cleartext_websocket(self):
        form = self._form_from_preset('ApplyPreset_FullStack')
        form.cbserverengine.ItemIndex = 0
        config, template_name, startup, websocket_unit = generate(form, self.constants)
        self.assertEqual(config.get('program.server.protocol'), 'https')
        self.assertEqual(config.get('program.server_engine'), 'webbroker')
        self.assertEqual(config.get('program.type'), 'https.console')
        self.assertEqual(template_name, 'program.dpr.tpro')
        self.assertIn('ConfigureTLS', startup)
        reason = cleartext_websocket_reason(startup, websocket_unit, self.server_source)
        self.assertEqual(reason, '', reason)

    def test_realtime_http_preset_is_not_an_https_listener(self):
        # Real-Time selects HTTP. Cleartext WebSocket matches that protocol
        # selection; the requirement under test is the HTTPS project.
        form = self._form_from_preset('ApplyPreset_RealTime')
        config, template_name, startup, _websocket_unit = generate(form, self.constants)
        self.assertEqual(config.get('program.server.protocol'), 'http')
        self.assertEqual(template_name, 'program_indydirect.dpr.tpro')
        self.assertNotIn('TaurusTLSIndyConfigurator', startup)
        self.assertIn('LWSServer.Active := True', startup)


if __name__ == '__main__':
    unittest.main()
