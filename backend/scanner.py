"""最小静态 AST 规则引擎，不执行被审计代码。"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

import tree_sitter_php
import tree_sitter_python
import yaml
from tree_sitter import Language, Parser

from backend.config import ROOT_DIR


@dataclass(frozen=True)
class SourceFile:
    path: str
    language: str
    source: str


@dataclass
class Candidate:
    file_path: str
    line_number: int
    vulnerability_type: str
    severity: str
    rule_id: str
    rule_score: float
    reason: str
    suggestion: str
    code_snippet: str
    snippet_start_line: int


@dataclass
class ScanResult:
    candidates: list[Candidate] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


SUPPORTED_LANGUAGES = ("php", "python")


@lru_cache(maxsize=2)
def get_language(language: str) -> Language:
    if language == "php":
        return Language(tree_sitter_php.language_php())
    if language == "python":
        return Language(tree_sitter_python.language())
    raise ValueError(f"不支持的语言: {language}")


def parse(language: str, source: str):
    """返回 tree-sitter Tree；语法错误通过 tree.root_node.has_error 判断。"""
    if language not in SUPPORTED_LANGUAGES:
        raise ValueError(f"不支持的语言: {language}")
    # 每次新建 Parser，避免多线程共享 Parser 状态。
    parser = Parser(get_language(language))
    return parser.parse(source.encode("utf-8"))


def has_parse_errors(tree) -> bool:
    return bool(tree.root_node.has_error)


MAX_CANDIDATES = 200
MAX_SNIPPET_LINES = 120
MAX_SNIPPET_CHARS = 12000

_RULES_FILE = ROOT_DIR / "rules.yaml"

_STATIC = 0
_WEAK = 1
_TAINTED = 2

_PHP_CALL_NODES = {
    "function_call_expression",
    "member_call_expression",
    "nullsafe_member_call_expression",
    "scoped_call_expression",
}
_PHP_FUNCTION_SCOPES = {
    "function_definition",
    "method_declaration",
    "anonymous_function_creation_expression",
}
_PY_FUNCTION_SCOPES = {"function_definition", "lambda"}
_PHP_ASSIGN_NODES = {"assignment_expression"}
_PY_ASSIGN_NODES = {"assignment"}
_PHP_SUPERGLOBALS = {
    "$_GET",
    "$_POST",
    "$_REQUEST",
    "$_COOKIE",
    "$_FILES",
    "$_SERVER",
    "$_ENV",
    "$GLOBALS",
    "$HTTP_RAW_POST_DATA",
}

_ANALYZER_CATEGORY = {
    "sql_call": "sql",
    "command_call": "command",
    "deserialize_call": "deserialize",
    "php_output": "xss",
    "py_html": "xss",
    "secret_assignment": "secret",
}

_SQL_KEYWORDS = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH|PRAGMA|CREATE|ALTER|DROP)\b",
    re.IGNORECASE,
)
_SQL_NAME_HINT = re.compile(r"(?i)(sql|query|stmt|statement)")
_HTML_TAG = re.compile(r"<\s*[a-zA-Z!/][^>]*>")
_SAFE_LOADERS = {
    prefix + name
    for prefix in ("yaml.", "")
    for name in ("SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader")
}
_SENSITIVE_NAME = re.compile(
    r"(?i)(passwd|password|pwd|secret|token|api[_-]?key|apikey|"
    r"access[_-]?key|private[_-]?key|auth[_-]?key|credential)"
)


def _walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _max_level(values) -> int:
    return max(values, default=_STATIC)


@dataclass
class _Sink:
    arg: int
    require_shell: bool


class _Analyzer:
    def __init__(self, file_path: str, source: str, language: str, tree, rules):
        self.file_path = file_path
        self.source = source
        self.language = language
        self.tree = tree
        self.root = tree.root_node
        self.safe_wrappers: dict[str, set[str]] = {}
        self.weak_wrappers: dict[str, set[str]] = {}
        for rule in rules:
            category = _ANALYZER_CATEGORY.get(str(rule.get("analyzer")))
            if not category:
                continue
            self.safe_wrappers.setdefault(category, set()).update(
                str(item).lower() for item in rule.get("safe_wrappers", []) or []
            )
            self.weak_wrappers.setdefault(category, set()).update(
                str(item).lower() for item in rule.get("weak_wrappers", []) or []
            )
        self._assignments: dict[tuple, dict[str, list[tuple[int, object]]]] = {}
        self._params: dict[tuple, set[str]] = {}
        self._build_context()

    def _scope(self, node):
        current = node.parent
        function_types = (
            _PHP_FUNCTION_SCOPES if self.language == "php" else _PY_FUNCTION_SCOPES
        )
        while current is not None:
            if current.type in function_types:
                return current
            current = current.parent
        return self.root

    @staticmethod
    def _node_key(node) -> tuple:
        return (node.type, node.start_byte, node.end_byte)

    def _scope_key(self, node) -> tuple:
        return self._node_key(node)

    @staticmethod
    def _target_name(target) -> str | None:
        if target is None:
            return None
        if target.type in ("variable_name", "identifier"):
            return _text(target).lstrip("$")
        if target.type in ("member_access_expression", "attribute"):
            name = target.child_by_field_name("name") or target.child_by_field_name(
                "attribute"
            )
            if name is not None:
                return _text(name).lstrip("$")
        return None

    def _build_context(self) -> None:
        assign_nodes = _PHP_ASSIGN_NODES if self.language == "php" else _PY_ASSIGN_NODES
        param_nodes = (
            _PHP_FUNCTION_SCOPES if self.language == "php" else _PY_FUNCTION_SCOPES
        )
        secret_spans = []
        for node in _walk(self.root):
            if node.type in assign_nodes:
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                name = self._target_name(left)
                if name and right is not None:
                    scope_id = self._scope_key(self._scope(node))
                    self._assignments.setdefault(scope_id, {}).setdefault(
                        name, []
                    ).append((node.start_byte, right))
                    if _SENSITIVE_NAME.search(name):
                        secret_spans.extend(
                            (literal.start_byte, literal.end_byte)
                            for literal in _walk(right)
                            if self._is_literal_string(literal)
                        )
            elif node.type in param_nodes:
                params = node.child_by_field_name("parameters")
                if params is not None:
                    self._params[self._node_key(node)] = self._parameter_names(params)
        for entries in self._assignments.values():
            for values in entries.values():
                values.sort(key=lambda item: item[0])
        self.lines = self._masked_lines(secret_spans)

    def _masked_lines(self, spans) -> list[str]:
        # 只改片段副本并保留换行，AST 判断和行号仍来自原文。
        source = self.source.encode("utf-8")
        parts = []
        offset = 0
        for start, end in sorted(spans):
            if start < offset:
                continue
            parts.append(source[offset:start])
            parts.append(b'"[REDACTED]"' + b"\n" * source.count(b"\n", start, end))
            offset = end
        parts.append(source[offset:])
        return b"".join(parts).decode("utf-8").split("\n")

    def _parameter_names(self, params) -> set[str]:
        names: set[str] = set()
        for child in params.named_children:
            if child.type in ("identifier", "variable_name"):
                names.add(_text(child).lstrip("$"))
            elif child.type in (
                "simple_parameter",
                "typed_parameter",
                "default_parameter",
                "typed_default_parameter",
                "variadic_parameter",
                "list_splat_pattern",
                "dictionary_splat_pattern",
            ):
                for part in child.named_children:
                    if part.type in ("identifier", "variable_name"):
                        names.add(_text(part).lstrip("$"))
                        break
        return names

    def _resolve(self, raw_name, at_node, category: str, seen: frozenset) -> int:
        name = raw_name.lstrip("$")
        scopes = [self._scope(at_node)]
        if scopes[0] is not self.root:
            scopes.append(self.root)
        for scope in scopes:
            if name in self._params.get(self._scope_key(scope), set()):
                return _TAINTED
            entries = self._assignments.get(self._scope_key(scope), {}).get(name, [])
            prior = [item for item in entries if item[0] < at_node.start_byte]
            if not prior:
                continue
            rhs = prior[-1][1]
            key = (self._node_key(rhs), category)
            if key in seen:
                return _TAINTED
            return self._eval_dynamic(rhs, category, seen | {key})
        return _TAINTED

    def _assignment_rhs(self, raw_name, at_node):
        name = raw_name.lstrip("$")
        for scope in (self._scope(at_node), self.root):
            entries = self._assignments.get(self._scope_key(scope), {}).get(name, [])
            prior = [item for item in entries if item[0] < at_node.start_byte]
            if prior:
                return prior[-1][1]
        return None

    def _eval_dynamic(self, node, category: str, seen: frozenset = frozenset()) -> int:
        if node is None:
            return _TAINTED
        if self.language == "php":
            return self._eval_php(node, category, seen)
        return self._eval_python(node, category, seen)

    def _max_children(self, node, category: str, seen: frozenset) -> int:
        return _max_level(
            self._eval_dynamic(child, category, seen) for child in node.named_children
        )

    def _eval_php(self, node, category: str, seen: frozenset) -> int:
        kind = node.type
        if kind in ("string", "nowdoc"):
            return _STATIC
        if kind == "encapsed_string":
            level = _STATIC
            for child in node.children:
                if child.type in ('"', "'", "string_content", "escape_sequence"):
                    continue
                level = max(level, self._eval_dynamic(child, category, seen))
            return level
        if kind in ("integer", "float", "true", "false", "null"):
            return _STATIC
        if kind == "variable_name":
            name = _text(node)
            if name in _PHP_SUPERGLOBALS or name == "$this":
                return _TAINTED
            return self._resolve(name, node, category, seen)
        if kind in (
            "subscript_expression",
            "member_access_expression",
            "nullsafe_member_access_expression",
        ):
            return _TAINTED
        if kind == "cast_expression":
            cast_type = next(
                (child for child in node.named_children if child.type == "cast_type"),
                None,
            )
            value = next(
                (child for child in node.named_children if child.type != "cast_type"),
                None,
            )
            level = self._eval_dynamic(value, category, seen)
            cast = _text(cast_type).lower() if cast_type is not None else ""
            if cast in ("int", "integer", "float", "double", "bool", "boolean"):
                return _WEAK if category == "sql" and level != _STATIC else _STATIC
            return level
        if kind in (
            "binary_expression",
            "conditional_expression",
            "match_expression",
            "match_block",
            "match_conditional_expression",
            "array_creation_expression",
            "array_element_initializer",
            "sequence_expression",
            "parenthesized_expression",
        ):
            return self._max_children(node, category, seen)
        if kind in _PHP_CALL_NODES:
            name = self._call_name(node)[0]
            if name in self.safe_wrappers.get(category, set()):
                if name in self.weak_wrappers.get(category, set()):
                    args, _ = self._call_args(node)
                    if args and self._eval_dynamic(args[0], category, seen) != _STATIC:
                        return _WEAK
                return _STATIC
            return _TAINTED
        if kind in ("name", "qualified_name", "constant"):
            return _STATIC
        if kind == "assignment_expression":
            return self._eval_dynamic(node.child_by_field_name("right"), category, seen)
        if kind == "update_expression":
            return _STATIC
        return _TAINTED

    def _eval_python(self, node, category: str, seen: frozenset) -> int:
        kind = node.type
        if kind == "string":
            interpolations = [
                child for child in node.children if child.type == "interpolation"
            ]
            if not interpolations:
                return _STATIC
            return _max_level(
                self._max_children(item, category, seen) for item in interpolations
            )
        if kind in ("concatenated_string",):
            return self._max_children(node, category, seen)
        if kind in ("integer", "float", "true", "false", "none", "ellipsis"):
            return _STATIC
        if kind == "identifier":
            name = _text(node)
            if name in ("True", "False", "None"):
                return _STATIC
            return self._resolve(name, node, category, seen)
        if kind in ("attribute", "subscript"):
            return _TAINTED
        if kind in (
            "binary_operator",
            "parenthesized_expression",
            "conditional_expression",
            "named_expression",
            "await",
            "list",
            "tuple",
            "set",
            "dictionary",
            "list_comprehension",
            "set_comprehension",
            "dictionary_comprehension",
            "generator_expression",
        ):
            return self._max_children(node, category, seen)
        if kind == "call":
            name, _style = self._call_name(node)
            if name in self.safe_wrappers.get(category, set()):
                if name in self.weak_wrappers.get(category, set()):
                    args, _ = self._call_args(node)
                    if args and self._eval_dynamic(args[0], category, seen) != _STATIC:
                        return _WEAK
                return _STATIC
            if name == "str":
                args, _ = self._call_args(node)
                if not args:
                    return _TAINTED
                level = self._eval_dynamic(args[0], category, seen)
                if level == _WEAK:
                    return _WEAK
                return _STATIC if level == _STATIC else _TAINTED
            return _TAINTED
        if kind in ("comparison_operator", "boolean_operator", "not_operator"):
            return _STATIC
        if kind == "lambda":
            return _TAINTED
        return _TAINTED

    def _call_name(self, node) -> tuple[str, str]:
        if self.language == "python":
            function = node.child_by_field_name("function")
            if function is None:
                return "", "unknown"
            if function.type == "identifier":
                return _text(function).lower(), "function"
            if function.type == "attribute":
                return _text(function).lower(), "method"
            return _text(function).lower(), "unknown"
        if node.type == "function_call_expression":
            function = node.child_by_field_name("function")
            return (_text(function).lower() if function else ""), "function"
        name = node.child_by_field_name("name")
        return (_text(name).lower() if name else ""), "method"

    def _call_args(self, node):
        args_node = node.child_by_field_name("arguments")
        if args_node is None:
            args_node = next(
                (child for child in node.children if child.type == "arguments"),
                None,
            )
        if args_node is None:
            return [], {}
        positional = []
        keywords = {}
        if self.language == "php":
            for child in args_node.named_children:
                if child.type == "argument":
                    parts = child.named_children
                    if parts:
                        positional.append(parts[-1])
                else:
                    positional.append(child)
            return positional, keywords
        for child in args_node.named_children:
            if child.type == "keyword_argument":
                key = child.child_by_field_name("name")
                value = child.child_by_field_name("value")
                if key is not None and value is not None:
                    keywords[_text(key).lower()] = value
            else:
                positional.append(child)
        return positional, keywords

    def _match_sink(self, node, sink) -> _Sink | None:
        if self.language == "php" and node.type not in _PHP_CALL_NODES:
            return None
        if self.language == "python" and node.type != "call":
            return None
        name, style = self._call_name(node)
        short_name = name.rsplit(".", 1)[-1]
        sink_name = str(sink.get("name", "")).lower()
        sink_style = str(sink.get("style", "function")).lower()
        if sink_style == "function":
            if style != "function" or name != sink_name:
                return None
        elif sink_style == "method":
            if style != "method" or short_name != sink_name:
                return None
        elif sink_style == "qualified":
            if name != sink_name:
                return None
        elif sink_style == "any":
            if name != sink_name and short_name != sink_name:
                return None
        else:
            return None
        return _Sink(
            arg=int(sink.get("arg", 0)),
            require_shell=bool(sink.get("require_shell", False)),
        )

    def _has_shell_true(self, keywords) -> bool:
        value = keywords.get("shell")
        if value is None:
            return False
        if value.type == "true":
            return True
        return value.type == "identifier" and _text(value) == "True"

    def _yaml_loader_safe(self, node, args, keywords) -> bool:
        name, _ = self._call_name(node)
        if name != "yaml.load":
            return False
        loader = keywords.get("loader")
        if loader is None and len(args) > 1:
            loader = args[1]
        if loader is None:
            return False
        return _text(loader) in _SAFE_LOADERS

    def _looks_like_sql(self, node, seen: frozenset = frozenset()) -> bool:
        if node is None:
            return False
        text = _text(node)
        if _SQL_KEYWORDS.search(text):
            return True
        raw_name = ""
        if node.type in ("variable_name", "identifier"):
            raw_name = text
        elif node.type in ("member_access_expression", "attribute"):
            raw_name = text.split(".")[-1].split("->")[-1]
        if raw_name:
            rhs = self._assignment_rhs(raw_name, node)
            if rhs is not None and self._node_key(rhs) not in seen:
                if self._looks_like_sql(rhs, seen | {self._node_key(rhs)}):
                    return True
        return bool(_SQL_NAME_HINT.search(text))

    def _enclosing_function(self, node):
        function_types = (
            _PHP_FUNCTION_SCOPES if self.language == "php" else _PY_FUNCTION_SCOPES
        )
        current = node.parent
        while current is not None:
            if current.type in function_types:
                return current
            current = current.parent
        return None

    def _snippet(self, node) -> tuple[str, int]:
        total = len(self.lines)
        sink_line = node.start_point[0] + 1
        function = self._enclosing_function(node)
        start = max(1, sink_line - 15)
        end = min(total, start + MAX_SNIPPET_LINES - 1)
        if function is not None:
            func_start = function.start_point[0] + 1
            func_end = function.end_point[0] + 1
            byte_len = function.end_byte - function.start_byte
            if func_end - func_start + 1 <= MAX_SNIPPET_LINES and byte_len <= MAX_SNIPPET_CHARS:
                start, end = func_start, func_end
        left, right = sink_line - 1, sink_line
        size = len(self.lines[left])
        if size >= MAX_SNIPPET_CHARS:
            return self.lines[left][:MAX_SNIPPET_CHARS], sink_line
        # 先保留命中行，再按剩余字符预算扩展连续上下文。
        while True:
            expanded = False
            if left > start - 1:
                cost = len(self.lines[left - 1]) + 1
                if size + cost <= MAX_SNIPPET_CHARS:
                    left -= 1
                    size += cost
                    expanded = True
            if right < end:
                cost = len(self.lines[right]) + 1
                if size + cost <= MAX_SNIPPET_CHARS:
                    right += 1
                    size += cost
                    expanded = True
            if not expanded:
                break
        return "\n".join(self.lines[left:right]), left + 1

    def _candidate(self, rule, node, level: int) -> Candidate:
        snippet, snippet_start = self._snippet(node)
        weak = level == _WEAK
        reason = str(rule.get("reason", "命中危险模式。"))
        if weak:
            reason += " 该处存在整数/浮点转换，风险较低但依赖具体上下文，需人工复核。"
        else:
            reason += " 该结果为静态规则候选，需人工复核，不代表已确认漏洞。"
        severity = str(rule.get("severity", "medium"))
        score = float(rule.get("base_score", 0.5))
        if weak:
            severity = str(rule.get("weak_severity", "low"))
            score = float(rule.get("weak_score", 0.2))
        return Candidate(
            file_path=self.file_path,
            line_number=node.start_point[0] + 1,
            vulnerability_type=str(rule.get("vulnerability_type", "未知")),
            severity=severity,
            rule_id=str(rule.get("id", "")),
            rule_score=score,
            reason=reason,
            suggestion=str(rule.get("suggestion", "请人工复核并修复。")),
            code_snippet=snippet,
            snippet_start_line=snippet_start,
        )

    def scan(self, rules, limit: int, seen: set[tuple]) -> list[Candidate]:
        found: list[Candidate] = []
        if limit <= 0:
            return found
        for node in _walk(self.root):
            for rule in rules:
                key = (
                    self.file_path,
                    node.start_point[0] + 1,
                    str(rule.get("vulnerability_type", "未知")),
                    str(rule.get("id", "")),
                )
                if key in seen:
                    continue
                candidate = self._check(node, rule)
                if candidate is not None:
                    seen.add(key)
                    found.append(candidate)
                    if len(found) >= limit:
                        return found
        return found

    def _check(self, node, rule) -> Candidate | None:
        analyzer = str(rule.get("analyzer", ""))
        category = _ANALYZER_CATEGORY.get(analyzer)
        if not category:
            return None

        if analyzer in ("sql_call", "command_call", "deserialize_call", "py_html"):
            for raw_sink in rule.get("sinks", []) or []:
                sink = self._match_sink(node, raw_sink)
                if sink is None:
                    continue
                args, keywords = self._call_args(node)
                if sink.arg >= len(args):
                    continue
                arg = args[sink.arg]
                if analyzer == "command_call" and sink.require_shell:
                    if not self._has_shell_true(keywords):
                        continue
                if analyzer == "deserialize_call" and self._yaml_loader_safe(
                    node, args, keywords
                ):
                    continue
                if analyzer == "sql_call" and self.language == "python":
                    if not self._looks_like_sql(arg):
                        continue
                level = self._eval_dynamic(arg, category)
                if level == _STATIC:
                    continue
                return self._candidate(rule, node, level)

        if analyzer == "php_output" and self.language == "php":
            if node.type not in ("echo_statement", "print_intrinsic"):
                return None
            expressions = [
                child
                for child in node.named_children
                if child.type not in ("echo", "print")
            ]
            level = _max_level(
                self._eval_dynamic(item, category) for item in expressions
            )
            if level != _STATIC:
                return self._candidate(rule, node, level)

        if analyzer == "py_html" and self.language == "python":
            if node.type != "return_statement":
                return None
            expressions = [
                child for child in node.named_children if child.type != "return"
            ]
            if not expressions:
                return None
            expression = expressions[-1]
            # 避免将已按调用检查的静态模板误判为动态 HTML 返回。
            if any(
                self._match_sink(expression, sink) is not None
                for sink in rule.get("sinks", []) or []
            ):
                return None
            if not _HTML_TAG.search(_text(expression)):
                return None
            level = self._eval_dynamic(expression, category)
            if level != _STATIC:
                return self._candidate(rule, node, level)

        if analyzer == "secret_assignment":
            assign_nodes = (
                _PHP_ASSIGN_NODES if self.language == "php" else _PY_ASSIGN_NODES
            )
            if node.type not in assign_nodes:
                return None
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            name = self._target_name(left)
            if not name or right is None:
                return None
            min_length = int(rule.get("min_length", 8))
            if not _SENSITIVE_NAME.search(name):
                return None
            if not self._is_literal_string(right):
                return None
            literal = _text(right)
            if len(literal.strip("'\"` ")) < min_length:
                return None
            return self._candidate(rule, node, _TAINTED)
        return None

    def _is_literal_string(self, node) -> bool:
        if self.language == "php":
            if node.type in ("string", "nowdoc"):
                return True
            if node.type == "encapsed_string":
                return not any(
                    child.type not in ('"', "'", "string_content", "escape_sequence")
                    for child in node.children
                    if child.type != "string_content"
                )
            return False
        if node.type == "string":
            return not any(child.type == "interpolation" for child in node.children)
        return False


def _load_rules() -> tuple[list[dict], list[str]]:
    rules: list[dict] = []
    warnings: list[str] = []
    try:
        data = yaml.safe_load(_RULES_FILE.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        return rules, [
            f"规则文件读取失败，已跳过: {_RULES_FILE.name} ({exc})",
            "未加载到任何规则，扫描结果不能视为安全。",
        ]
    if not isinstance(data, list):
        return rules, [
            f"规则文件格式无效，必须为列表: {_RULES_FILE.name}",
            "未加载到任何规则，扫描结果不能视为安全。",
        ]
    required = ("id", "language", "vulnerability_type", "analyzer")
    for index, rule in enumerate(data, start=1):
        label = f"{_RULES_FILE.name} 第 {index} 项"
        if not isinstance(rule, dict):
            warnings.append(f"规则格式无效，已跳过（结果不完整，不能视为安全）: {label}")
            continue
        if any(not rule.get(key) for key in required):
            warnings.append(f"规则缺少必要字段，已跳过（结果不完整，不能视为安全）: {label}")
            continue
        if rule.get("language") not in SUPPORTED_LANGUAGES:
            warnings.append(f"规则语言不受支持，已跳过（结果不完整，不能视为安全）: {label}")
            continue
        rules.append(rule)
    if not rules:
        warnings.append("未加载到任何规则，扫描结果不能视为安全。")
    return rules, warnings


def _dedupe_and_cap(candidates: list[Candidate], warnings: list[str]) -> list[Candidate]:
    unique: dict[tuple, Candidate] = {}
    for item in candidates:
        key = (
            item.file_path,
            item.line_number,
            item.vulnerability_type,
            item.rule_id,
        )
        unique.setdefault(key, item)
    ordered = sorted(
        unique.values(),
        key=lambda item: (item.file_path, item.line_number, item.rule_id),
    )
    if len(ordered) > MAX_CANDIDATES:
        warnings.append(
            f"候选超过 {MAX_CANDIDATES} 条，已截断为前 {MAX_CANDIDATES} 条，"
            "结果不完整，需缩小范围或人工复核。"
        )
        ordered = ordered[:MAX_CANDIDATES]
    return ordered


def scan_sources(files: list[SourceFile]) -> ScanResult:
    """扫描给定源码，返回候选与警告；解析失败的文件会跳过并给出警告。"""
    rules, warnings = _load_rules()
    rules.sort(key=lambda rule: str(rule.get("id", "")))
    candidates: list[Candidate] = []
    seen: set[tuple] = set()
    for source_file in sorted(files, key=lambda item: item.path):
        if len(candidates) >= MAX_CANDIDATES + 1:
            break
        if source_file.language not in SUPPORTED_LANGUAGES:
            warnings.append(
                f"不支持的语言，已跳过文件（未扫描）: {source_file.path} "
                f"({source_file.language})"
            )
            continue
        language_rules = [
            rule for rule in rules if rule.get("language") == source_file.language
        ]
        if not language_rules:
            warnings.append(
                f"没有可用规则，已跳过文件（未扫描，不能视为安全）: {source_file.path}"
            )
            continue
        try:
            tree = parse(source_file.language, source_file.source)
        except (ValueError, UnicodeEncodeError) as exc:
            warnings.append(
                f"源码解析失败，已跳过文件（未扫描，不能视为安全）: "
                f"{source_file.path} ({exc})"
            )
            continue
        if has_parse_errors(tree):
            warnings.append(
                f"源码解析失败，已跳过文件（未扫描，不能视为安全）: {source_file.path}"
            )
            continue
        analyzer = _Analyzer(
            source_file.path,
            source_file.source,
            source_file.language,
            tree,
            language_rules,
        )
        candidates.extend(
            analyzer.scan(language_rules, MAX_CANDIDATES + 1 - len(candidates), seen)
        )

    return ScanResult(
        candidates=_dedupe_and_cap(candidates, warnings),
        warnings=list(dict.fromkeys(warnings)),
    )
