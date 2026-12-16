from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import json
import re

# ═══════════════════════════════════════════════════════════════
# HCL-SUBSET PARSER (stdlib only)
# ═══════════════════════════════════════════════════════════════


#   escapes and ${…}/%{…} interpolation, heredocs (<<EOF, <<-EOF),
#   numbers, bools, null, lists, objects/maps, function calls and
#   arbitrary expressions (kept as raw text), and #, //, /* */ comments.
# ═══════════════════════════════════════════════════════════════

class HCLError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(f"line {line}: {msg}" if line else msg)
        self.line = line

class Tok:
    __slots__ = ("kind", "val", "line")

    def __init__(self, kind: str, val: str, line: int) -> None:
        self.kind = kind
        self.val = val
        self.line = line

_PUNCT = "{}[]()=:,"
_IDENT_RE   = re.compile(r"[A-Za-z_][A-Za-z0-9_\-\.\*]*")
_NUM_RE     = re.compile(r"-?(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)")
_HEREDOC_RE = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")
_ESCAPES    = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}

def _read_string(text: str, i: int, line: int) -> Tuple[str, int, int]:
    """Read a double-quoted string starting at text[i] == '"'.
    Returns (value, index after closing quote, newlines consumed)."""
    out: List[str] = []
    j = i + 1
    n = len(text)
    nl = 0
    while j < n:
        c = text[j]
        if c == "\\" and j + 1 < n:
            e = text[j + 1]
            if e in _ESCAPES:
                out.append(_ESCAPES[e]); j += 2; continue
            if e == "u" and j + 6 <= n:
                try:
                    out.append(chr(int(text[j + 2:j + 6], 16))); j += 6; continue
                except ValueError:
                    pass
            out.append(c + e); j += 2; continue
        if c in "$%" and j + 1 < n and text[j + 1] == "{":
            depth = 0
            k = j + 1
            while k < n:
                ch = text[k]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                elif ch == "\n":
                    nl += 1
                k += 1
            out.append(text[j:k + 1])
            j = k + 1
            continue
        if c == '"':
            return "".join(out), j + 1, nl
        if c == "\n":
            nl += 1
        out.append(c)
        j += 1
    raise HCLError("unterminated string", line)

def _dedent_heredoc(lines: List[str]) -> List[str]:
    widths = [len(ln) - len(ln.lstrip(" \t")) for ln in lines if ln.strip()]
    cut = min(widths) if widths else 0
    return [ln[cut:] for ln in lines]

def hcl_tokenize(text: str) -> List[Tok]:
    toks: List[Tok] = []
    i = 0
    n = len(text)
    line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            toks.append(Tok("nl", "\n", line)); line += 1; i += 1; continue
        if ch in " \t\r\ufeff":
            i += 1; continue
        if ch == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise HCLError("unterminated block comment", line)
            line += text.count("\n", i, j)
            i = j + 2
            continue
        if text.startswith("<<", i):
            m = _HEREDOC_RE.match(text, i)
            if m:
                strip_indent = m.group(1) == "-"
                marker = m.group(2)
                startline = line
                line += 1
                pos = m.end()
                body: List[str] = []
                while True:
                    if pos >= n:
                        raise HCLError(f"unterminated heredoc <<{marker}", startline)
                    j = text.find("\n", pos)
                    end = n if j < 0 else j
                    ln = text[pos:end].rstrip("\r")
                    if ln.strip() == marker:
                        i = end
                        break
                    body.append(ln)
                    line += 1
                    pos = end + 1
                if strip_indent:
                    body = _dedent_heredoc(body)
                val = "\n".join(body) + ("\n" if body else "")
                toks.append(Tok("str", val, startline))
                continue
        if ch == '"':
            s, j, nl = _read_string(text, i, line)
            toks.append(Tok("str", s, line))
            line += nl
            i = j
            continue
        if ch in _PUNCT:
            toks.append(Tok(ch, ch, line)); i += 1; continue
        if ch.isdigit() or (ch == "-" and i + 1 < n and text[i + 1].isdigit()):
            m = _NUM_RE.match(text, i)
            if m:
                toks.append(Tok("num", m.group(0), line)); i = m.end(); continue
        m = _IDENT_RE.match(text, i)
        if m:
            toks.append(Tok("ident", m.group(0), line)); i = m.end(); continue
        toks.append(Tok("op", ch, line))
        i += 1
    toks.append(Tok("eof", "", line))
    return toks

class Body:
    """A parsed HCL body: attributes + nested blocks, with source locations."""
    __slots__ = ("attrs", "alines", "asrc", "blocks", "src")

    def __init__(self, src: str = "") -> None:
        self.attrs: Dict[str, Any] = {}
        self.alines: Dict[str, int] = {}
        self.asrc: Dict[str, str] = {}
        self.blocks: List["Block"] = []
        self.src = src

    def get(self, key: str, default: Any = None) -> Any:
        return self.attrs.get(key, default)

    def has(self, key: str) -> bool:
        return key in self.attrs

    def loc(self, key: str) -> Tuple[str, int]:
        return self.asrc.get(key, self.src), self.alines.get(key, 0)

class Block:
    __slots__ = ("type", "labels", "body", "line", "src")

    def __init__(self, btype: str, labels: List[str], body: Body, line: int, src: str) -> None:
        self.type = btype
        self.labels = labels
        self.body = body
        self.line = line
        self.src = src

    @property
    def label(self) -> str:
        return self.labels[0] if self.labels else ""

class HCLParser:
    _BREAK = ("nl", ",", "}", "]", ")", "eof")

    def __init__(self, text: str, src: str = "") -> None:
        self.t = hcl_tokenize(text)
        self.p = 0
        self.src = src

    # token helpers ------------------------------------------------
    def peek(self, skip_nl: bool = True) -> Tok:
        p = self.p
        while skip_nl and self.t[p].kind == "nl":
            p += 1
        return self.t[p]

    def next(self, skip_nl: bool = True) -> Tok:
        while skip_nl and self.t[self.p].kind == "nl":
            self.p += 1
        tk = self.t[self.p]
        if tk.kind != "eof":
            self.p += 1
        return tk

    def expect(self, kind: str) -> Tok:
        tk = self.next()
        if tk.kind != kind:
            got = tk.val if tk.val else tk.kind
            raise HCLError(f"expected '{kind}' but found '{got}'", tk.line)
        return tk

    # grammar ------------------------------------------------------
    def parse(self) -> Body:
        return self.body(top=True)

    def body(self, top: bool = False) -> Body:
        b = Body(self.src)
        while True:
            tk = self.peek()
            if tk.kind == "eof":
                if not top:
                    raise HCLError("unexpected end of file (missing '}')", tk.line)
                return b
            if tk.kind == "}":
                if top:
                    raise HCLError("unexpected '}'", tk.line)
                return b
            if tk.kind == ",":
                self.next(); continue
            if tk.kind not in ("ident", "str"):
                raise HCLError(f"unexpected token '{tk.val}'", tk.line)
            self.next()
            key = tk.val
            nx = self.peek(skip_nl=False)
            if nx.kind in ("=", ":"):
                self.next(skip_nl=False)
                b.attrs[key] = self.expr()
                b.alines[key] = tk.line
                continue
            labels: List[str] = []
            while True:
                nx = self.peek()
                if nx.kind in ("str", "ident"):
                    labels.append(self.next().val)
                    continue
                if nx.kind == "{":
                    break
                if nx.kind == "=" and labels:
                    raise HCLError(f"unexpected '=' after block labels of '{key}'", nx.line)
                raise HCLError(f"expected '{{' or '=' after '{key}'", nx.line)
            self.expect("{")
            inner = self.body()
            self.expect("}")
            b.blocks.append(Block(key, labels, inner, tk.line, self.src))

    def _raw_group(self, opener: str, closer: str) -> str:
        parts: List[str] = []
        depth = 0
        while True:
            tk = self.next(skip_nl=False)
            if tk.kind == "eof":
                raise HCLError(f"unbalanced '{opener}'", tk.line)
            if tk.kind == "nl":
                continue
            if tk.kind == opener:
                depth += 1
            elif tk.kind == closer:
                depth -= 1
            parts.append('"' + tk.val + '"' if tk.kind == "str" else tk.val)
            if depth == 0:
                return "".join(parts)

    def expr(self) -> Any:
        v = self.primary()
        tk = self.peek(skip_nl=False)
        if tk.kind in self._BREAK:
            return v
        # trailing operator / traversal → keep expression as raw text
        parts = [v if isinstance(v, str) else json.dumps(v)]
        depth = 0
        while True:
            tk = self.peek(skip_nl=False)
            if tk.kind == "eof":
                break
            if depth == 0 and tk.kind in self._BREAK:
                break
            if depth > 0 and tk.kind == "nl":
                self.next(skip_nl=False)
                continue
            self.next(skip_nl=False)
            if tk.kind in ("(", "[", "{"):
                depth += 1
            elif tk.kind in (")", "]", "}"):
                depth -= 1
            parts.append('"' + tk.val + '"' if tk.kind == "str" else tk.val)
        return " ".join(parts)

    def primary(self) -> Any:
        tk = self.next()
        k = tk.kind
        if k == "str":
            return tk.val
        if k == "num":
            s = tk.val
            try:
                if s.lower().startswith(("0x", "-0x")):
                    return int(s, 16)
                if any(c in s for c in ".eE"):
                    return float(s)
                return int(s)
            except ValueError:
                return s
        if k == "ident":
            low = tk.val
            if low == "true":
                return True
            if low == "false":
                return False
            if low == "null":
                return None
            if self.peek(skip_nl=False).kind == "(":
                return tk.val + self._raw_group("(", ")")
            return tk.val
        if k == "[":
            out: List[Any] = []
            while True:
                nx = self.peek()
                if nx.kind == "]":
                    self.next(); return out
                if nx.kind == ",":
                    self.next(); continue
                if nx.kind == "eof":
                    raise HCLError("unterminated list", tk.line)
                out.append(self.expr())
        if k == "{":
            obj: Dict[str, Any] = {}
            while True:
                nx = self.peek()
                if nx.kind == "}":
                    self.next(); return obj
                if nx.kind == ",":
                    self.next(); continue
                if nx.kind == "eof":
                    raise HCLError("unterminated object", tk.line)
                kt = self.next()
                if kt.kind == "(":
                    self.p -= 1
                    key = self._raw_group("(", ")")
                elif kt.kind in ("ident", "str", "num"):
                    key = kt.val
                else:
                    raise HCLError(f"bad object key '{kt.val}'", kt.line)
                sep = self.next()
                if sep.kind == "{":
                    # tolerate block-style nesting inside objects: key { ... }
                    self.p -= 1
                    obj[str(key)] = self.primary()
                    continue
                if sep.kind not in ("=", ":"):
                    raise HCLError(f"expected '=' after object key '{key}'", sep.line)
                obj[str(key)] = self.expr()
        if k == "(":
            self.p -= 1
            return self._raw_group("(", ")")
        if k == "op" and tk.val in "-!*":
            v = self.primary()
            return tk.val + (v if isinstance(v, str) else json.dumps(v))
        got = tk.val if tk.val else tk.kind
        raise HCLError(f"unexpected '{got}' in expression", tk.line)

def parse_hcl(text: str, src: str = "") -> Body:
    return HCLParser(text, src).parse()

# ── JSON → Body normalisation ─────────────────────────────────────

_LABELED_BLOCKS: Dict[str, int] = {
    "plugin": 1, "host_volume": 1, "job": 1, "group": 1, "task": 1,
    "volume": 1, "host_network": 1, "port": 1, "namespace": 1, "path": 1,
    "variable": 1, "service_account": 1,
}
_MAP_ATTRS = {"meta", "env", "options", "labels", "sysctl", "http_api_response_headers",
              "storage_opt", "args_map", "chroot_env", "node_class_meta"}

def _json_blocks(key: str, val: Any, src: str) -> List[Block]:
    nlab = _LABELED_BLOCKS.get(key, 0)
    items = val if isinstance(val, list) else [val]
    out: List[Block] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        if nlab:
            for lab, sub_v in it.items():
                subs_l = sub_v if isinstance(sub_v, list) else [sub_v]
                for s in subs_l:
                    if isinstance(s, dict):
                        out.append(Block(key, [str(lab)], json_to_body(s, src), 0, src))
        else:
            out.append(Block(key, [], json_to_body(it, src), 0, src))
    return out

def json_to_body(obj: Dict[str, Any], src: str = "") -> Body:
    b = Body(src)
    for k, v in obj.items():
        if k in _MAP_ATTRS and isinstance(v, (dict, list)):
            if isinstance(v, list):
                merged: Dict[str, Any] = {}
                for it in v:
                    if isinstance(it, dict):
                        merged.update(it)
                v = merged
            b.attrs[k] = v
            b.alines[k] = 0
            continue
        is_dict_list = isinstance(v, list) and bool(v) and all(isinstance(x, dict) for x in v)
        if isinstance(v, dict) or (is_dict_list and k not in ("mount", "mounts", "auth", "devices",
                                                              "ulimit", "port_map")):
            b.blocks.extend(_json_blocks(k, v, src))
        else:
            b.attrs[k] = v
            b.alines[k] = 0
    return b

def dict_body(d: Dict[str, Any], src: str = "", line: int = 0) -> Body:
    """Convert a plain dict (HCL object attribute) into a Body."""
    b = Body(src)
    for k, v in d.items():
        if isinstance(v, dict) and k not in _MAP_ATTRS:
            b.blocks.append(Block(k, [], dict_body(v, src, line), line, src))
        else:
            b.attrs[k] = v
            b.alines[k] = line
    return b

def body_to_dict(body: Body) -> Dict[str, Any]:
    d: Dict[str, Any] = dict(body.attrs)
    for blk in body.blocks:
        d.setdefault(blk.type, [])
        if isinstance(d[blk.type], list):
            sub_d = body_to_dict(blk.body)
            if blk.labels:
                sub_d["_label"] = blk.label
            d[blk.type].append(sub_d)
    return d

def merge_bodies(bodies: List[Body]) -> Body:
    m = Body(bodies[0].src if bodies else "")
    for b in bodies:
        for k, v in b.attrs.items():
            if k in m.attrs and isinstance(m.attrs[k], dict) and isinstance(v, dict):
                nv = dict(m.attrs[k]); nv.update(v); m.attrs[k] = nv
            else:
                m.attrs[k] = v
            m.alines[k] = b.alines.get(k, 0)
            m.asrc[k] = b.asrc.get(k, b.src)
        m.blocks.extend(b.blocks)
    return m

def sub(body: Optional[Body], name: str) -> Optional[Body]:
    """Return the (merged) body of all blocks named `name`, or a map attribute as a Body."""
    if body is None:
        return None
    bs = [blk.body for blk in body.blocks if blk.type == name]
    v = body.attrs.get(name)
    if isinstance(v, dict):
        src, line = body.loc(name)
        bs.append(dict_body(v, src, line))
    elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
        src, line = body.loc(name)
        bs.extend(dict_body(x, src, line) for x in v)
    if not bs:
        return None
    return bs[0] if len(bs) == 1 else merge_bodies(bs)

def subs(body: Optional[Body], name: str) -> List[Block]:
    if body is None:
        return []
    return [blk for blk in body.blocks if blk.type == name]
