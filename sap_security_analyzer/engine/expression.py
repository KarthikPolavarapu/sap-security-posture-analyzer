"""Declarative expression evaluator — closed grammar for rule detection.

Per RULE_FORMAT.md §4.1: Boolean filter evaluated against each entity.
Supports: ==, !=, in, not in, <, <=, >, >=, AND, OR, NOT,
is null, is not null, starts_with, ends_with, contains, matches (regex).
No arbitrary code, no function calls, no shell-outs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


class ExpressionError(Exception):
    """Error in expression parsing or evaluation."""
    pass


@dataclass
class EvalContext:
    """Context for expression evaluation."""
    entity: Any      # the domain object being tested
    params: dict     # rule's params block


def evaluate_expression(expression: str, entity: Any, params: dict) -> bool:
    """Evaluate a declarative expression against an entity.

    The expression is a Boolean filter using a closed grammar:
    - `entity.<field>` references entity attributes
    - `params.<key>` references rule parameter values
    - Operators: ==, !=, in, not in, <, <=, >, >=
    - Logic: AND, OR, NOT
    - Null checks: is null, is not null
    - String ops: starts_with, ends_with, contains, matches
    """
    ctx = EvalContext(entity=entity, params=params)
    tokens = _tokenize(expression)
    result, _ = _parse_or(tokens, 0, ctx)
    return result


def validate_expression(expression: str) -> tuple[bool, str]:
    """Check if an expression parses without errors. Returns (ok, error_msg)."""
    try:
        _tokenize(expression)
        return True, ""
    except ExpressionError as e:
        return False, str(e)


# --- Tokenizer ---

_TOKEN_PATTERN = re.compile(
    r"""
    (?P<string>"[^"]*"|'[^']*')          |  # quoted strings
    (?P<number>-?\d+\.?\d*)               |  # numbers
    (?P<keyword>
        AND|OR|NOT|
        is\s+not\s+null|is\s+null|
        not\s+in|in|
        starts_with|ends_with|contains|matches|
        ==|!=|<=|>=|<|>
    )                                     |
    (?P<ident>[a-zA-Z_][a-zA-Z0-9_.*]*)  |  # identifiers (entity.field, params.key)
    (?P<lparen>\()                        |
    (?P<rparen>\))                        |
    (?P<lbracket>\[)                      |
    (?P<rbracket>\])                      |
    (?P<comma>,)                          |
    (?P<ws>\s+)                              # whitespace
    """,
    re.VERBOSE | re.IGNORECASE,
)


@dataclass
class Token:
    type: str
    value: str


def _tokenize(expression: str) -> list[Token]:
    """Tokenize expression into a list of typed tokens."""
    tokens: list[Token] = []
    pos = 0
    text = expression.strip()

    while pos < len(text):
        m = _TOKEN_PATTERN.match(text, pos)
        if not m:
            raise ExpressionError(f"Unexpected character at position {pos}: '{text[pos]}'")

        pos = m.end()

        if m.group("ws"):
            continue

        if m.group("string"):
            val = m.group("string")[1:-1]  # strip quotes
            tokens.append(Token("STRING", val))
        elif m.group("number"):
            tokens.append(Token("NUMBER", m.group("number")))
        elif m.group("keyword"):
            kw = m.group("keyword").upper().replace("  ", " ").strip()
            # Normalize multi-word keywords
            if "IS NOT NULL" in kw:
                tokens.append(Token("IS_NOT_NULL", "is not null"))
            elif "IS NULL" in kw:
                tokens.append(Token("IS_NULL", "is null"))
            elif "NOT IN" in kw:
                tokens.append(Token("NOT_IN", "not in"))
            else:
                tokens.append(Token(kw, kw.lower()))
        elif m.group("ident"):
            tokens.append(Token("IDENT", m.group("ident")))
        elif m.group("lparen"):
            tokens.append(Token("LPAREN", "("))
        elif m.group("rparen"):
            tokens.append(Token("RPAREN", ")"))
        elif m.group("lbracket"):
            tokens.append(Token("LBRACKET", "["))
        elif m.group("rbracket"):
            tokens.append(Token("RBRACKET", "]"))
        elif m.group("comma"):
            tokens.append(Token("COMMA", ","))

    return tokens


# --- Recursive descent parser ---

def _parse_or(tokens: list[Token], pos: int, ctx: EvalContext) -> tuple[bool, int]:
    """Parse OR expression (lowest precedence)."""
    left, pos = _parse_and(tokens, pos, ctx)
    while pos < len(tokens) and tokens[pos].type == "OR":
        pos += 1
        right, pos = _parse_and(tokens, pos, ctx)
        left = left or right
    return left, pos


def _parse_and(tokens: list[Token], pos: int, ctx: EvalContext) -> tuple[bool, int]:
    """Parse AND expression."""
    left, pos = _parse_not(tokens, pos, ctx)
    while pos < len(tokens) and tokens[pos].type == "AND":
        pos += 1
        right, pos = _parse_not(tokens, pos, ctx)
        left = left and right
    return left, pos


def _parse_not(tokens: list[Token], pos: int, ctx: EvalContext) -> tuple[bool, int]:
    """Parse NOT expression."""
    if pos < len(tokens) and tokens[pos].type == "NOT":
        pos += 1
        result, pos = _parse_not(tokens, pos, ctx)
        return not result, pos
    return _parse_comparison(tokens, pos, ctx)


def _parse_comparison(tokens: list[Token], pos: int, ctx: EvalContext) -> tuple[bool, int]:
    """Parse a comparison or atom."""
    if pos >= len(tokens):
        raise ExpressionError("Unexpected end of expression")

    # Parenthesized expression
    if tokens[pos].type == "LPAREN":
        pos += 1
        result, pos = _parse_or(tokens, pos, ctx)
        if pos < len(tokens) and tokens[pos].type == "RPAREN":
            pos += 1
        return result, pos

    # Get left-hand value
    left_val, pos = _resolve_value(tokens, pos, ctx)

    if pos >= len(tokens):
        # Just a value — truthy check
        return bool(left_val), pos

    op = tokens[pos].type

    # Null checks
    if op == "IS_NULL":
        pos += 1
        return left_val is None or left_val == "", pos
    elif op == "IS_NOT_NULL":
        pos += 1
        return left_val is not None and left_val != "", pos

    # Binary comparisons
    if op in ("==", "!=", "<", "<=", ">", ">="):
        pos += 1
        right_val, pos = _resolve_value(tokens, pos, ctx)
        return _compare(left_val, op, right_val), pos

    # In / not in
    if op in ("IN", "NOT_IN"):
        pos += 1
        collection, pos = _resolve_collection(tokens, pos, ctx)
        result = left_val in collection
        return (result if op == "IN" else not result), pos

    # String operations
    if op == "STARTS_WITH":
        pos += 1
        right_val, pos = _resolve_value(tokens, pos, ctx)
        return str(left_val).startswith(str(right_val)), pos
    elif op == "ENDS_WITH":
        pos += 1
        right_val, pos = _resolve_value(tokens, pos, ctx)
        return str(left_val).endswith(str(right_val)), pos
    elif op == "CONTAINS":
        pos += 1
        right_val, pos = _resolve_value(tokens, pos, ctx)
        return str(right_val) in str(left_val), pos
    elif op == "MATCHES":
        pos += 1
        right_val, pos = _resolve_value(tokens, pos, ctx)
        return bool(re.search(str(right_val), str(left_val))), pos

    # No operator — return truthiness
    return bool(left_val), pos


def _resolve_value(tokens: list[Token], pos: int, ctx: EvalContext) -> tuple[Any, int]:
    """Resolve a single value from tokens."""
    if pos >= len(tokens):
        raise ExpressionError("Expected value but reached end of expression")

    tok = tokens[pos]

    if tok.type == "STRING":
        return tok.value, pos + 1

    if tok.type == "NUMBER":
        val = tok.value
        return float(val) if "." in val else int(val), pos + 1

    if tok.type == "IDENT":
        return _resolve_identifier(tok.value, ctx), pos + 1

    if tok.type == "LBRACKET":
        # Inline list [a, b, c]
        items, pos = _parse_list(tokens, pos, ctx)
        return items, pos

    raise ExpressionError(f"Unexpected token: {tok.type} '{tok.value}'")


def _resolve_identifier(name: str, ctx: EvalContext) -> Any:
    """Resolve a dotted identifier like entity.user_id or params.threshold."""
    parts = name.split(".")
    if not parts:
        return None

    if parts[0] == "entity":
        obj = ctx.entity
        for part in parts[1:]:
            if hasattr(obj, part):
                obj = getattr(obj, part)
            elif isinstance(obj, dict):
                obj = obj.get(part)
            else:
                return None
        return obj

    if parts[0] == "params":
        obj = ctx.params
        for part in parts[1:]:
            if isinstance(obj, dict):
                obj = obj.get(part)
            else:
                return None
        return obj

    # Direct attribute name (shorthand for entity.X)
    if hasattr(ctx.entity, name):
        return getattr(ctx.entity, name)

    return None


def _resolve_collection(tokens: list[Token], pos: int, ctx: EvalContext) -> tuple[list, int]:
    """Resolve a collection for 'in' / 'not in' operations."""
    if pos >= len(tokens):
        raise ExpressionError("Expected collection after 'in'")

    tok = tokens[pos]

    if tok.type == "LBRACKET":
        return _parse_list(tokens, pos, ctx)

    if tok.type == "IDENT":
        val = _resolve_identifier(tok.value, ctx)
        if isinstance(val, (list, tuple, set)):
            return list(val), pos + 1
        return [val], pos + 1

    raise ExpressionError(f"Expected collection, got {tok.type} '{tok.value}'")


def _parse_list(tokens: list[Token], pos: int, ctx: EvalContext) -> tuple[list, int]:
    """Parse a bracketed list [a, b, c]."""
    if tokens[pos].type != "LBRACKET":
        raise ExpressionError("Expected '['")
    pos += 1

    items = []
    while pos < len(tokens) and tokens[pos].type != "RBRACKET":
        val, pos = _resolve_value(tokens, pos, ctx)
        items.append(val)
        if pos < len(tokens) and tokens[pos].type == "COMMA":
            pos += 1

    if pos < len(tokens) and tokens[pos].type == "RBRACKET":
        pos += 1

    return items, pos


def _compare(left: Any, op: str, right: Any) -> bool:
    """Compare two values with the given operator."""
    # Coerce types for comparison
    if isinstance(left, str) and isinstance(right, (int, float)):
        try:
            left = float(left) if "." in left else int(left)
        except (ValueError, TypeError):
            pass
    elif isinstance(right, str) and isinstance(left, (int, float)):
        try:
            right = float(right) if "." in right else int(right)
        except (ValueError, TypeError):
            pass

    try:
        if op == "==":
            return left == right
        elif op == "!=":
            return left != right
        elif op == "<":
            return left < right
        elif op == "<=":
            return left <= right
        elif op == ">":
            return left > right
        elif op == ">=":
            return left >= right
    except TypeError:
        return False

    return False
