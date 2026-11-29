"""Read a bounded subset of Android's Itanium C++ ABI symbol names."""

from __future__ import annotations

import re

# https://itanium-cxx-abi.github.io/cxx-abi/abi.html#mangling
_BUILTIN = {
    "v": "void",
    "w": "wchar_t",
    "b": "bool",
    "c": "char",
    "a": "signed char",
    "h": "unsigned char",
    "s": "short",
    "t": "unsigned short",
    "i": "int",
    "j": "unsigned int",
    "l": "long",
    "m": "unsigned long",
    "x": "long long",
    "y": "unsigned long long",
    "n": "__int128",
    "o": "unsigned __int128",
    "f": "float",
    "d": "double",
    "e": "long double",
    "g": "__float128",
    "z": "...",
    "Ds": "char16_t",
    "Di": "char32_t",
    "Du": "char8_t",
    "Dn": "decltype(nullptr)",
}
_OPERATORS = {
    "nw": " new",
    "na": " new[]",
    "dl": " delete",
    "da": " delete[]",
    "ps": "+",
    "ng": "-",
    "ad": "&",
    "de": "*",
    "co": "~",
    "pl": "+",
    "mi": "-",
    "ml": "*",
    "dv": "/",
    "rm": "%",
    "an": "&",
    "or": "|",
    "eo": "^",
    "aS": "=",
    "pL": "+=",
    "mI": "-=",
    "mL": "*=",
    "dV": "/=",
    "rM": "%=",
    "aN": "&=",
    "oR": "|=",
    "eO": "^=",
    "ls": "<<",
    "rs": ">>",
    "lS": "<<=",
    "rS": ">>=",
    "eq": "==",
    "ne": "!=",
    "lt": "<",
    "gt": ">",
    "le": "<=",
    "ge": ">=",
    "ss": "<=>",
    "nt": "!",
    "aa": "&&",
    "oo": "||",
    "pp": "++",
    "mm": "--",
    "cm": ",",
    "pm": "->*",
    "pt": "->",
    "cl": "()",
    "ix": "[]",
}
_STRING = "std::basic_string<char, std::char_traits<char>, std::allocator<char> >"
_STD = {
    "St": "std",
    "Sa": "std::allocator",
    "Sb": "std::basic_string",
    "Ss": _STRING,
    "Si": "std::basic_istream<char, std::char_traits<char> >",
    "So": "std::basic_ostream<char, std::char_traits<char> >",
    "Sd": "std::basic_iostream<char, std::char_traits<char> >",
}
_QUALIFIERS = {"K": " const", "V": " volatile", "r": " restrict", "R": " &", "O": " &&"}
_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_LENGTH = re.compile(r"[1-9][0-9]{0,3}")
_INTEGER = re.compile(r"n?(?:0|[1-9][0-9]{0,19})E")
_SEQ = re.compile(r"(?:[0-9A-Z]{1,3})?_")
_MAX_INPUT = 2048
_MAX_RENDER = 4096


class _Unsupported(ValueError):
    pass


class _Parser:
    def __init__(self, symbol: str):
        self.text = symbol
        self.pos = 2
        self.substitutions: list[str] = []
        self.template_params: list[str] = []
        self.scopes: dict[str, str] = {}
        self.nodes = 0
        self.work = 0

    def render(self, value: str) -> str:
        self.work += len(value)
        if len(value) > _MAX_RENDER or self.work > 32_768:
            raise _Unsupported
        return value

    def guard(self, depth: int) -> None:
        self.nodes += 1
        if depth > 32 or self.nodes > 256:
            raise _Unsupported

    def take(self, token: str) -> bool:
        if self.text.startswith(token, self.pos):
            self.pos += len(token)
            return True
        return False

    def source_name(self) -> str:
        count = _LENGTH.match(self.text, self.pos)
        if not count:
            raise _Unsupported
        self.pos = count.end() + int(count[0])
        value = self.text[count.end() : self.pos]
        if self.pos > len(self.text) or not _IDENT.fullmatch(value):
            raise _Unsupported
        return value

    def remember(self, value: str) -> None:
        # A template parameter and its instantiated type can render identically but have
        # distinct substitution slots. Existing substitutions are consumed without reinsertion.
        self.substitutions.append(value)

    def indexed(self, pool: list[str], base: int) -> str:
        seq = _SEQ.match(self.text, self.pos)
        if not seq:
            raise _Unsupported
        self.pos = seq.end()
        code = seq[0][:-1]
        if base == 10 and code and not code.isdecimal():
            raise _Unsupported
        index = int(code, base) + 1 if code else 0
        if index >= len(pool):
            raise _Unsupported
        return pool[index]

    def template(self, prefix: str, depth: int) -> tuple[str, list[str]]:
        args = []
        while not self.take("E"):
            if self.take("Li"):
                literal = _INTEGER.match(self.text, self.pos)
                if not literal:
                    raise _Unsupported
                self.pos = literal.end()
                value = int(literal[0][:-1].replace("n", "-"))
                if not -(2**31) <= value < 2**31:
                    raise _Unsupported
                args.append(str(value))
            else:
                args.append(self.type(depth + 1))
        if not args:
            raise _Unsupported
        closing = " >" if args[-1].endswith(">") else ">"
        opening = " <" if prefix.endswith("<") else "<"
        return self.render(prefix + opening + ", ".join(args) + closing), args

    def name(self, depth: int, *, method: bool) -> tuple[str, str, list[str], bool]:
        self.guard(depth)
        nested = self.take("N")
        qualifiers = []
        if nested and method:
            for q in ("r", "V", "K"):
                if self.take(q):
                    qualifiers.insert(0, _QUALIFIERS[q])
            for q in ("R", "O"):
                if self.take(q):
                    qualifiers.append(_QUALIFIERS[q])
                    break
        prefix = "std" if self.take("St") else ""
        previous = ""
        if nested and not prefix and self.take("S"):
            prefix = self.indexed(self.substitutions, 36)
            if prefix not in self.scopes:
                raise _Unsupported
            previous = self.scopes[prefix]
        while True:
            self.guard(depth)
            pair = self.text[self.pos : self.pos + 2]
            no_return = False
            if pair in _OPERATORS and method:
                self.pos += 2
                part = "operator" + _OPERATORS[pair]
            elif pair == "cv" and method:
                self.pos += 2
                part = "operator " + self.type(depth + 1)
                no_return = True
            elif pair in {"C1", "C2", "C3", "D0", "D1", "D2"} and previous and method:
                self.pos += 2
                part = ("~" if pair.startswith("D") else "") + previous
                no_return = True
            else:
                part = self.source_name()
            value = self.render((prefix + "::" if prefix else "") + part)
            args = []
            if self.take("I"):
                self.remember(value)
                value, args = self.template(value, depth)
            if not nested or self.take("E"):
                if not method:
                    self.scopes[value] = part
                return value, "".join(qualifiers), args, no_return
            if no_return or part.startswith("operator"):
                raise _Unsupported
            self.remember(value)
            self.scopes[value] = part
            prefix, previous = value, part

    def type(self, depth: int) -> str:
        self.guard(depth)
        pair = self.text[self.pos : self.pos + 2]
        token = self.text[self.pos : self.pos + 1]
        if pair in _BUILTIN:
            self.pos += 2
            return _BUILTIN[pair]
        if token in _BUILTIN:
            self.pos += 1
            return _BUILTIN[token]
        if token in {"P", "R", "O", "K", "V", "r"}:
            self.pos += 1
            base = self.type(depth + 1)
            suffix = {"P": "*", "R": "&", "O": "&&"}.get(token) or _QUALIFIERS[token]
            if token in {"R", "O"} and base.endswith("&"):
                suffix = "&&" if token == "O" and base.endswith("&&") else "&"
                base = base.rstrip("&")
            value = self.render(base + suffix)
        elif token == "T":
            self.pos += 1
            value = self.indexed(self.template_params, 10)
            if value.lstrip("-").isdigit():
                raise _Unsupported
        elif token == "S" and pair != "St":
            if pair in _STD:
                self.pos += 2
                value = _STD[pair]
            else:
                self.pos += 1
                value = self.indexed(self.substitutions, 36)
            if not self.take("I"):
                return value
            value, _ = self.template(value, depth)
        else:
            value, _, _, _ = self.name(depth, method=False)
        self.remember(value)
        return value

    def parse(self) -> str:
        for token, label in (
            ("TV", "vtable for "),
            ("TT", "VTT for "),
            ("TI", "typeinfo for "),
            ("TS", "typeinfo name for "),
        ):
            if self.take(token):
                value = label + self.type(1)
                if self.pos != len(self.text):
                    raise _Unsupported
                return self.render(value)
        name, qualifiers, args, no_return = self.name(1, method=True)
        if self.pos == len(self.text):
            if qualifiers or no_return:
                raise _Unsupported
            return name
        self.template_params = args
        result = self.type(1) + " " if args and not no_return else ""
        parameters = []
        while self.pos < len(self.text):
            parameters.append(self.type(1))
        if parameters == ["void"]:
            parameters = []
        elif not parameters or "void" in parameters:
            raise _Unsupported
        return self.render(result + name + "(" + ", ".join(parameters) + ")" + qualifiers)


def demangle_itanium(symbol: str) -> str | None:
    """Return a fully consumed Itanium spelling, or None so callers can retain the raw symbol."""
    if not symbol.startswith("_Z") or len(symbol) > _MAX_INPUT or not symbol.isascii():
        return None
    try:
        return _Parser(symbol).parse()
    except _Unsupported:
        return None
