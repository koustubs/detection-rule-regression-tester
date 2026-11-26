import re

from ..outcomes import InputError, Unsupported

_TOKEN = re.compile(r"\s*(?:(\()|(\))|([A-Za-z0-9_]+\*?)|(\S))")
_KEYWORDS = {"and", "or", "not", "of"}


def tokenize(text, bounds):
    tokens = []
    pos = 0
    text = text.rstrip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if m.group(4) == "|":
            raise Unsupported("aggregation", "detection.condition")
        if m.group(4):
            raise InputError("bad_condition", f"unexpected {m.group(4)!r}")
        tokens.append(m.group(1) or m.group(2) or m.group(3))
        pos = m.end()
    if not tokens:
        raise InputError("bad_condition", "empty")
    if len(tokens) > bounds["max_condition_tokens"]:
        raise InputError("bad_condition", "too many tokens")
    return tokens


class _Parser:
    def __init__(self, tokens, names, bounds):
        self.t = tokens
        self.i = 0
        self.names = names
        self.max_depth = bounds["max_condition_depth"]

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise InputError("bad_condition", "unexpected end")
        self.i += 1
        return tok

    def depth(self, d):
        if d > self.max_depth:
            raise InputError("bad_condition", "too deep")

    def parse(self):
        node = self.or_(0)
        if self.peek() is not None:
            raise InputError("bad_condition", f"unexpected {self.peek()!r}")
        return node

    def or_(self, d):
        self.depth(d)
        args = [self.and_(d + 1)]
        while self.peek() == "or":
            self.take()
            args.append(self.and_(d + 1))
        return args[0] if len(args) == 1 else ("or", args)

    def and_(self, d):
        self.depth(d)
        args = [self.not_(d + 1)]
        while self.peek() == "and":
            self.take()
            args.append(self.not_(d + 1))
        return args[0] if len(args) == 1 else ("and", args)

    def not_(self, d):
        self.depth(d)
        if self.peek() == "not":
            self.take()
            return ("not", self.not_(d + 1))
        return self.atom(d + 1)

    def atom(self, d):
        self.depth(d)
        tok = self.take()
        if tok == "(":
            node = self.or_(d + 1)
            if self.take() != ")":
                raise InputError("bad_condition", "missing )")
            return node
        if self.peek() == "of":
            self.take()
            target = self.take()
            if tok != "all" or target == "them":
                raise Unsupported("quantifier", f"detection.condition: {tok} of {target}")
            if not target.endswith("*") or "*" in target[:-1]:
                raise InputError("bad_condition", f"bad pattern {target!r}")
            matched = sorted(n for n in self.names if n.startswith(target[:-1]))
            if not matched:
                raise InputError("undefined_selection", target)
            sels = [("sel", n) for n in matched]
            return sels[0] if len(sels) == 1 else ("and", sels)
        if tok in _KEYWORDS or tok == ")" or "*" in tok:
            raise InputError("bad_condition", f"unexpected {tok!r}")
        if tok not in self.names:
            raise InputError("undefined_selection", tok)
        return ("sel", tok)


def parse(text, names, bounds):
    return _Parser(tokenize(text, bounds), set(names), bounds).parse()


def render(node, parent=None):
    kind = node[0]
    if kind == "sel":
        return node[1]
    if kind == "not":
        return "not " + render(node[1], "not")
    text = f" {kind} ".join(render(a, kind) for a in node[1])
    return f"({text})" if parent is not None else text


def referenced(node):
    if node[0] == "sel":
        return {node[1]}
    if node[0] == "not":
        return referenced(node[1])
    return set().union(*(referenced(a) for a in node[1]))
