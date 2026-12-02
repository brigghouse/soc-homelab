"""Minimal Sigma rule evaluator used by the unit tests.

It covers the subset of the Sigma specification that the rules in
../sigma use, so each rule can be checked against sample events without a
SIEM:

* selections as maps (AND of fields) or lists of maps (OR)
* value lists (OR), the ``all`` modifier (AND)
* modifiers: contains, startswith, endswith, re, all
* ``*`` and ``?`` wildcards in plain values
* case-insensitive string matching, as the Sigma spec requires
* conditions with and / or / not / parentheses, ``1 of x*``, ``all of x*``,
  ``1 of them`` and ``all of them``

Anything outside that subset raises ``NotImplementedError`` instead of
silently returning a wrong answer. Production matching is done by the SIEM
(see ../queries for the Splunk and Elastic conversions made by sigma-cli).
"""
from __future__ import annotations

import fnmatch
import re
from typing import Any

import yaml

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}


def load_rule(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _match_value(actual: Any, expected: Any, mods: list[str]) -> bool:
    if actual is None:
        return expected is None
    if isinstance(expected, (int, float)) and not isinstance(expected, bool):
        try:
            return float(actual) == float(expected)
        except (TypeError, ValueError):
            return False
    a = str(actual)
    e = str(expected)
    if "re" in mods:
        return re.search(e, a) is not None
    a_low, e_low = a.lower(), e.lower()
    if "contains" in mods:
        return e_low in a_low
    if "startswith" in mods:
        return a_low.startswith(e_low)
    if "endswith" in mods:
        return a_low.endswith(e_low)
    if "*" in e or "?" in e:
        return fnmatch.fnmatchcase(a_low, e_low)
    return a_low == e_low


def _match_field(event: dict, key: str, expected: Any) -> bool:
    field, *mods = key.split("|")
    unknown = set(mods) - SUPPORTED_MODIFIERS
    if unknown:
        raise NotImplementedError(f"modifier(s) not supported: {sorted(unknown)}")
    values = expected if isinstance(expected, list) else [expected]
    actual = event.get(field)
    results = (_match_value(actual, v, mods) for v in values)
    return all(results) if "all" in mods else any(results)


def _match_selection(event: dict, selection: Any) -> bool:
    if isinstance(selection, dict):
        return all(_match_field(event, k, v) for k, v in selection.items())
    if isinstance(selection, list) and all(isinstance(s, dict) for s in selection):
        return any(_match_selection(event, s) for s in selection)
    raise NotImplementedError("keyword (list of strings) selections are not supported")


def _tokenize(condition: str) -> list[str]:
    return re.findall(r"\(|\)|[^\s()]+", condition)


class _Parser:
    def __init__(self, tokens: list[str], names: list[str], results: dict[str, bool]):
        self.t, self.i, self.names, self.r = tokens, 0, names, results

    def peek(self) -> str | None:
        return self.t[self.i].lower() if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def parse(self) -> bool:
        value = self.parse_or()
        if self.i != len(self.t):
            raise ValueError(f"unexpected token {self.t[self.i]!r}")
        return value

    def parse_or(self) -> bool:
        value = self.parse_and()
        while self.peek() == "or":
            self.take()
            rhs = self.parse_and()
            value = value or rhs
        return value

    def parse_and(self) -> bool:
        value = self.parse_not()
        while self.peek() == "and":
            self.take()
            rhs = self.parse_not()
            value = value and rhs
        return value

    def parse_not(self) -> bool:
        if self.peek() == "not":
            self.take()
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self) -> bool:
        tok = self.take()
        low = tok.lower()
        if tok == "(":
            value = self.parse_or()
            if self.take() != ")":
                raise ValueError("missing ')'")
            return value
        if low in ("1", "all") and self.peek() == "of":
            self.take()
            pattern = self.take()
            if pattern.lower() == "them":
                matched = [n for n in self.names if not n.startswith("_")]
            else:
                matched = [n for n in self.names if fnmatch.fnmatchcase(n, pattern)]
            if not matched:
                raise ValueError(f"'{pattern}' matches no selection")
            vals = [self.r[n] for n in matched]
            return any(vals) if low == "1" else all(vals)
        if tok not in self.r:
            raise ValueError(f"unknown selection {tok!r}")
        return self.r[tok]


def matches(rule: dict, event: dict) -> bool:
    detection = dict(rule["detection"])
    condition = detection.pop("condition")
    if isinstance(condition, list):
        raise NotImplementedError("multiple conditions are not supported")
    results = {name: _match_selection(event, sel) for name, sel in detection.items()}
    return _Parser(_tokenize(condition), list(detection), results).parse()
