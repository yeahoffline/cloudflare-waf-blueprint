#!/usr/bin/env python3
"""Validate the Cloudflare WAF blueprint expressions locally. Does not call Cloudflare.

Checks base/rules.json, tiers/rules-*.json, expression code blocks in addons/*.md
and base/*.md, and expression / ratelimit blocks in examples/terraform/*.tf.

Usage:
  python3 scripts/validate-expressions.py              # validate the repo
  python3 scripts/validate-expressions.py --self-test  # mutate copies, expect failures
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE_PATH = ROOT / "base" / "rules.json"
TIER_PATHS = {
    "pro": ROOT / "tiers" / "rules-pro.json",
    "business": ROOT / "tiers" / "rules-business.json",
}
MAX_EXPR = 4096

# Per-plan limits (developers.cloudflare.com: custom rules, rate limiting rules).
PLAN_LIMITS = {
    "free": {"custom": 5, "ratelimit": 1, "rl_method": False, "rl_period_max": 10, "rl_mitigation_max": 10},
    "pro": {"custom": 20, "ratelimit": 2, "rl_method": False, "rl_period_max": 60, "rl_mitigation_max": 3600},
    "business": {"custom": 100, "ratelimit": 5, "rl_method": True, "rl_period_max": 600, "rl_mitigation_max": 86400},
}
RL_PERIOD_VALUES = {10, 15, 20, 30, 40, 45, 60, 90, 120, 180, 240, 300, 480, 600, 900, 1200, 1800, 2400, 3600, 65535, 86400}

# Actions allowed per phase. "log" is Enterprise-only, so it is rejected for free/pro/business.
PHASE_ACTIONS = {
    "http_request_firewall_custom": {"block", "managed_challenge", "js_challenge", "challenge", "skip"},
    "http_ratelimit": {"block", "managed_challenge", "js_challenge", "challenge"},
    "http_request_firewall_managed": {"execute"},
}
ENTERPRISE_ONLY_ACTIONS = {"log"}

KNOWN_FIELDS = {
    "http.request.uri.path",
    "http.request.uri.path.extension",
    "http.request.uri.query",
    "http.user_agent",
    "http.request.method",
    "cf.client.bot",
    "ip.src.country",
    "ip.src.asnum",
    "cf.waf.credential_check.password_leaked",
    "cf.waf.credential_check.username_and_password_leaked",
}
KNOWN_FUNCS = {"starts_with", "ends_with", "lower", "upper", "len"}
COMPARISON_OPS = {"eq", "ne", "lt", "le", "gt", "ge", "contains", "in", "matches", "wildcard"}
LOGICAL_OPS = {"and", "or", "not", "xor"}


# ---------------------------------------------------------------- tokenizer

TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<string>"(?:\\.|[^"\\])*")
  | (?P<lparen>\()
  | (?P<rparen>\))
  | (?P<lbrace>\{)
  | (?P<rbrace>\})
  | (?P<comma>,)
  | (?P<number>-?\d+(?:\.\d+)?)
  | (?P<symbol>==|!=|<=|>=|~)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_.\-]*)
    """,
    re.VERBOSE,
)


def tokenize(expr: str):
    tokens = []
    pos = 0
    while pos < len(expr):
        m = TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"unexpected character {expr[pos]!r} at position {pos}")
        kind = m.lastgroup
        if kind != "ws":
            tokens.append((kind, m.group(0)))
        pos = m.end()
    return tokens


def split_top_level(tokens):
    """Return list of segments at paren depth 0, separated by top-level and/or.
    Each separator is recorded with the segment before it."""
    segments = [[]]
    seps = []
    depth = 0
    for kind, val in tokens:
        if kind == "lparen":
            depth += 1
        elif kind == "rparen":
            depth -= 1
        if depth == 0 and kind == "ident" and val in ("and", "or"):
            seps.append(val)
            segments.append([])
            continue
        segments[-1].append((kind, val))
    return segments, seps


def strip_outer_parens(tokens):
    changed = True
    while changed and len(tokens) >= 2 and tokens[0][0] == "lparen" and tokens[-1][0] == "rparen":
        depth = 0
        wraps = True
        for i, (kind, _) in enumerate(tokens):
            if kind == "lparen":
                depth += 1
            elif kind == "rparen":
                depth -= 1
                if depth == 0 and i != len(tokens) - 1:
                    wraps = False
                    break
        if wraps:
            tokens = tokens[1:-1]
        else:
            changed = False
    return tokens


def check_precedence(tokens, label, errors, *, allow_leading_logical=False):
    toks = strip_outer_parens(tokens)
    depth = 0
    top_ops = []
    for kind, val in toks:
        if kind == "lparen":
            depth += 1
        elif kind == "rparen":
            depth -= 1
            if depth < 0:
                errors.append(f"{label}: unbalanced parentheses")
                return
    segments, seps = split_top_level(toks)
    if len(seps) > 1 or (seps and not allow_leading_logical):
        distinct = set(seps)
        # leading fragment like "and not ..." : one leading separator, allowed for fragments
        leading_fragment = allow_leading_logical and segments[0] == []
        effective = seps[1:] if leading_fragment else seps
        if len(set(effective)) > 1:
            errors.append(f"{label}: mixes 'and' and 'or' at the same level without parentheses (operator precedence)")
    elif allow_leading_logical and seps and segments[0] != []:
        if len(set(seps)) > 1:
            errors.append(f"{label}: mixes 'and' and 'or' at the same level without parentheses (operator precedence)")
    # recurse into parenthesized groups
    i = 0
    n = len(toks)
    while i < n:
        if toks[i][0] == "lparen":
            d = 0
            j = i
            while j < n:
                if toks[j][0] == "lparen":
                    d += 1
                elif toks[j][0] == "rparen":
                    d -= 1
                    if d == 0:
                        break
                j += 1
            inner = toks[i + 1:j]
            check_precedence(inner, label, errors)
            i = j + 1
        else:
            i += 1


def check_syntax_tokens(tokens, label, errors):
    """Check identifiers: fields and functions must be known."""
    in_set = 0
    for i, (kind, val) in enumerate(tokens):
        if kind == "lbrace":
            in_set += 1
            continue
        if kind == "rbrace":
            in_set -= 1
            continue
        if kind != "ident":
            continue
        low = val.lower()
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        if nxt and nxt[0] == "lparen" and low not in LOGICAL_OPS and low not in COMPARISON_OPS:
            if low not in KNOWN_FUNCS:
                errors.append(f"{label}: unknown function {val}()")
            continue
        if low in COMPARISON_OPS or low in LOGICAL_OPS:
            if val != low and low != "in":
                errors.append(f"{label}: operator {val!r} must be lowercase")
            continue
        if in_set:
            continue  # set element like bare word? allowed only if quoted; bare words flagged below
        if val in KNOWN_FIELDS:
            continue
        errors.append(f"{label}: unknown field {val!r}")
    # bare identifiers inside sets (e.g. {env}) are invalid unless numeric
    depth_set = 0
    for i, (kind, val) in enumerate(tokens):
        if kind == "lbrace":
            depth_set += 1
        elif kind == "rbrace":
            depth_set -= 1
        elif depth_set and kind == "ident" and val.lower() not in LOGICAL_OPS:
            errors.append(f"{label}: bare value {val!r} in a set; strings must be quoted")


def check_expression(expr: str, label: str, errors: list[str], *, must_exclude_bots: bool = False, fragment: bool = False):
    if not expr or not expr.strip():
        errors.append(f"{label}: empty expression")
        return
    if len(expr) > MAX_EXPR:
        errors.append(f"{label}: expression is {len(expr)} characters (max {MAX_EXPR})")
    if 'contains "wp-"' in expr:
        errors.append(f'{label}: do not use contains "wp-" (breaks hashed SPA assets)')
    if must_exclude_bots and "not cf.client.bot" not in expr:
        errors.append(f"{label}: challenge/rate-limit rules must include 'not cf.client.bot'")
    try:
        tokens = tokenize(expr)
    except ValueError as e:
        errors.append(f"{label}: {e}")
        return
    if sum(1 for k, _ in tokens if k == "lparen") != sum(1 for k, _ in tokens if k == "rparen"):
        errors.append(f"{label}: unbalanced parentheses")
        return
    check_syntax_tokens(tokens, label, errors)
    check_grammar(expr, tokens, label, errors, fragment=fragment)
    check_precedence(tokens, label, errors, allow_leading_logical=fragment)


# ---------------------------------------------------------------- grammar check

OPERATOR_TOKENS = COMPARISON_OPS | {"and", "or", "xor"}


def check_grammar(expr: str, tokens, label: str, errors: list[str], *, fragment: bool = False):
    """Simple structural grammar check for Cloudflare Rules language expressions.

    Catches: commas (in sets, between operands), dangling and/or, doubled operators.
    """
    def err(msg):
        errors.append(f"{label}: grammar: {msg}")

    # Commas: only allowed as argument separators inside function calls.
    paren_stack = []  # True if the '(' opened a function call
    set_depth = 0
    for i, (kind, val) in enumerate(tokens):
        if kind == "lparen":
            prev = tokens[i - 1] if i else None
            is_func = bool(prev and prev[0] == "ident" and prev[1].lower() in KNOWN_FUNCS)
            paren_stack.append(is_func)
        elif kind == "rparen":
            if paren_stack:
                paren_stack.pop()
        elif kind == "lbrace":
            set_depth += 1
        elif kind == "rbrace":
            set_depth -= 1
        elif kind == "comma":
            if set_depth:
                err("comma inside a set literal; separate set values with spaces, e.g. {\"env\" \"bak\"}")
            elif not (paren_stack and paren_stack[-1]):
                err("comma outside a function call")

    # Neighbour checks on the expression tokens (commas kept).
    def is_op(tok, names):
        return tok[0] == "ident" and tok[1].lower() in names

    n = len(tokens)
    for i, tok in enumerate(tokens):
        kind, val = tok
        nxt = tokens[i + 1] if i + 1 < n else None
        prev = tokens[i - 1] if i else None
        # doubled operators: contains contains, and and, or or, eq eq ...
        if nxt and is_op(tok, OPERATOR_TOKENS) and is_op(nxt, OPERATOR_TOKENS) and not is_op(nxt, {"not"}):
            # 'and not' / 'or not' are fine; two operators in a row are not
            err(f"doubled operator {val!r} {nxt[1]!r}")
        # dangling logical operator before a closing paren, closing brace, or end
        if is_op(tok, {"and", "or", "xor"}) or (is_op(tok, {"not"}) and kind == "ident"):
            if nxt is None:
                if not fragment:
                    err(f"dangling {val!r} at end of expression")
            elif nxt[0] in ("rparen", "rbrace"):
                err(f"dangling {val!r} before {nxt[1]!r}")
        # comparison operator with no right-hand side
        if is_op(tok, COMPARISON_OPS):
            if nxt is None or nxt[0] in ("rparen",):
                err(f"comparison operator {val!r} without a right-hand side")
        # logical operator right after an opening paren or at the start (except fragment leading and/or)
        if is_op(tok, {"and", "or", "xor"}):
            if prev is None:
                if not fragment:
                    err(f"expression starts with {val!r}")
            elif prev[0] == "lparen":
                err(f"{val!r} directly after '('")
        # empty parentheses / empty set
        if kind == "lparen" and nxt and nxt[0] == "rparen":
            err("empty parentheses '()'")
        if kind == "lbrace" and nxt and nxt[0] == "rbrace":
            err("empty set '{}'")
        # two operands in a row outside sets, e.g. `"a" "b"` or `) (` without an operator
    set_depth = 0
    operand_end = {"string", "number", "rparen", "rbrace"}
    operand_start = {"string", "number", "lparen", "lbrace"}
    for i, (kind, val) in enumerate(tokens):
        if kind == "lbrace":
            set_depth += 1
            continue
        if kind == "rbrace":
            set_depth -= 1
            continue
        if i + 1 >= n or set_depth:
            continue
        nkind, nval = tokens[i + 1]
        left = kind in operand_end or (kind == "ident" and val in KNOWN_FIELDS)
        right = nkind in operand_start or (nkind == "ident" and (nval in KNOWN_FIELDS or nval.lower() in KNOWN_FUNCS))
        if not (left and right):
            continue
        if kind == "rparen":
            prev = matching_open_is_function(tokens, i)
            if prev:
                continue  # end of a function call
        if nkind == "lparen" and kind == "ident" and val.lower() in KNOWN_FUNCS:
            continue
        err(f"missing operator between {val!r} and {nval!r}")


def matching_open_is_function(tokens, close_idx) -> bool:
    depth = 0
    for j in range(close_idx, -1, -1):
        kind = tokens[j][0]
        if kind == "rparen":
            depth += 1
        elif kind == "lparen":
            depth -= 1
            if depth == 0:
                prev = tokens[j - 1] if j else None
                return bool(prev and prev[0] == "ident" and prev[1].lower() in KNOWN_FUNCS)
    return False


# ---------------------------------------------------------------- rule checks

def phase_for_group(group: str) -> str:
    if "ratelimit" in group:
        return "http_ratelimit"
    if "managed" in group:
        return "http_request_firewall_managed"
    return "http_request_firewall_custom"


def check_action(action, phase, plan, rule, label, errors):
    if action is None:
        errors.append(f"{label}: missing action")
        return
    if action in ENTERPRISE_ONLY_ACTIONS:
        errors.append(f"{label}: action 'log' is Enterprise-only, not allowed on {plan}")
        return
    allowed = PHASE_ACTIONS.get(phase, set())
    if action not in allowed:
        errors.append(f"{label}: invalid action {action!r} for phase {phase} (allowed: {', '.join(sorted(allowed))})")
        return
    if action == "skip":
        params = rule.get("action_parameters")
        if not isinstance(params, dict) or not params:
            errors.append(f"{label}: action 'skip' requires action_parameters")


def check_rule(plan, group, rule, errors, *, fragment=False):
    label = f"{group}/{rule.get('ref') or rule.get('description') or 'rule'}"
    expr = rule.get("expression", "")
    phase = rule.get("phase") or phase_for_group(group)
    is_ratelimit = phase == "http_ratelimit" or "ratelimit" in rule
    is_challenge = rule.get("action") in ("managed_challenge", "challenge", "js_challenge")
    check_expression(expr, label, errors, must_exclude_bots=is_challenge or is_ratelimit, fragment=fragment)
    if "action" in rule or not fragment:
        check_action(rule.get("action"), phase, plan, rule, label, errors)
    if is_ratelimit and "ratelimit" in rule:
        limits = PLAN_LIMITS[plan]
        rl = rule["ratelimit"]
        period = rl.get("period")
        mitigation = rl.get("mitigation_timeout")
        rpp = rl.get("requests_per_period")
        if not isinstance(period, int) or period not in RL_PERIOD_VALUES or period > limits["rl_period_max"]:
            errors.append(f"{label}: period {period} not allowed on {plan} (max {limits['rl_period_max']} s)")
        action = rule.get("action")
        if is_challenge:
            # Cloudflare docs (rate limiting parameters): on Free, Pro, and Business a challenge
            # action on a rate limiting rule always throttles, which requires mitigation_timeout 0.
            if mitigation != 0:
                errors.append(f"{label}: rate-limit action {action!r} on {plan} requires mitigation_timeout 0 (request throttling), got {mitigation!r}")
        elif mitigation == 0:
            errors.append(f"{label}: mitigation_timeout 0 (throttling) with action {action!r} is Enterprise-only; use a duration > 0 on {plan}")
        elif not isinstance(mitigation, int) or mitigation not in RL_PERIOD_VALUES or mitigation > limits["rl_mitigation_max"]:
            errors.append(f"{label}: mitigation_timeout {mitigation} not allowed on {plan} (max {limits['rl_mitigation_max']} s)")
        if not isinstance(rpp, int) or isinstance(rpp, bool) or rpp < 1:
            errors.append(f"{label}: requests_per_period must be an integer >= 1 (got {rpp!r})")
        chars = rl.get("characteristics") or []
        if "cf.colo.id" not in chars or "ip.src" not in chars:
            errors.append(f"{label}: ratelimit.characteristics must include cf.colo.id and ip.src")
        if "http.request.method" in expr and not limits["rl_method"]:
            errors.append(f"{label}: {plan} rate-limit expressions cannot use http.request.method")
    return label


# ---------------------------------------------------------------- collectors

def json_rules(base: dict):
    for rule in base["base"]["custom_rules"]["rules"]:
        yield "free", "base.custom", rule
    for rule in base["base"]["rate_limiting_rules"]["rules"]:
        yield "free", "base.ratelimit", rule
    for name, addon in base.get("addons", {}).items():
        if "rule" in addon:
            yield "free", f"addons.{name}", addon["rule"]
        if "rate_limiting_rule" in addon:
            yield "free", f"addons.{name}.ratelimit", addon["rate_limiting_rule"]
        for plan, rule in (addon.get("rate_limiting_by_plan") or {}).items():
            yield plan, f"addons.{name}.ratelimit.{plan}", rule
        if "scanner_paths_expression_wordpress" in addon:
            yield "free", f"addons.{name}", {
                "ref": "scanner-paths-wordpress",
                "action": "block",
                "expression": addon["scanner_paths_expression_wordpress"],
            }
        woo = addon.get("woocommerce") or {}
        if "empty_user_agent_exceptions" in woo:
            yield "free", f"addons.{name}.woocommerce", {
                "ref": "empty-user-agent-exceptions",
                "expression": woo["empty_user_agent_exceptions"],
                "_fragment": True,
                "_no_action": True,
            }


def tier_rules(tier: str, obj: dict):
    for rule in obj["custom_rules"]["rules"]:
        yield tier, f"{tier}.custom", rule
    for rule in obj["rate_limiting_rules"]["rules"]:
        yield tier, f"{tier}.ratelimit", rule


MD_BLOCK = re.compile(r"```[a-zA-Z]*\n(.*?)```", re.S)


def markdown_blocks(root: Path):
    for folder in ("addons", "base", "tiers"):
        for p in sorted((root / folder).glob("*.md")):
            text = p.read_text()
            for m in MD_BLOCK.finditer(text):
                body = m.group(1)
                line = text[: m.start()].count("\n") + 1
                if not re.search(r"\b(http|cf|ip)\.[a-z_.]+", body):
                    continue
                yield f"{p.relative_to(root)}:{line}", body


TF_EXPR = re.compile(r'expression\s*=\s*<<-?EOT\n(.*?)\n\s*EOT', re.S)
TF_EXPR_STR = re.compile(r'expression\s*=\s*"((?:\\.|[^"\\])*)"')


def terraform_rules(root: Path):
    """Very small HCL reader for the example: one rule object per '{' block inside rules = [...]."""
    for p in sorted((root / "examples" / "terraform").glob("*.tf")):
        text = p.read_text()
        for m in TF_EXPR.finditer(text):
            line = text[: m.start()].count("\n") + 1
            tail = text[m.end(): m.end() + 600]
            # action after expression until next expression
            nxt = TF_EXPR.search(text, m.end())
            chunk = text[m.end(): nxt.start() if nxt else len(text)]
            am = re.search(r'action\s*=\s*"([^"]*)"', chunk)
            phase = "http_ratelimit" if re.search(r"ratelimit\s*=\s*\{", chunk) else "http_request_firewall_custom"
            rule = {"ref": f"tf", "expression": m.group(1).strip(), "action": am.group(1) if am else None}
            if phase == "http_ratelimit":
                rl = {}
                for key in ("period", "requests_per_period", "mitigation_timeout"):
                    km = re.search(rf"{key}\s*=\s*(-?\d+)", chunk)
                    if km:
                        rl[key] = int(km.group(1))
                cm = re.search(r"characteristics\s*=\s*\[([^\]]*)\]", chunk)
                if cm:
                    rl["characteristics"] = re.findall(r'"([^"]+)"', cm.group(1))
                rule["ratelimit"] = rl
            yield f"{p.relative_to(root)}:{line}", phase, rule


def norm_expr(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


# ---------------------------------------------------------------- main validation

def validate(root: Path):
    errors: list[str] = []
    report: list[str] = []

    base = json.loads((root / "base" / "rules.json").read_text())
    if base.get("name") != "cloudflare-waf-blueprint":
        errors.append("base/rules.json: name must be cloudflare-waf-blueprint")
    custom = base["base"]["custom_rules"]["rules"]
    rl = base["base"]["rate_limiting_rules"]["rules"]
    if len(custom) > PLAN_LIMITS["free"]["custom"]:
        errors.append("base: too many custom rules for Free")
    if len(rl) > PLAN_LIMITS["free"]["ratelimit"]:
        errors.append("base: too many rate-limit rules for Free")
    slots = base["base"]["custom_rules"].get("slots_free_remaining")
    if slots is not None and slots != PLAN_LIMITS["free"]["custom"] - len(custom):
        errors.append(f"base: slots_free_remaining {slots} != {PLAN_LIMITS['free']['custom'] - len(custom)}")

    for plan, group, rule in json_rules(base):
        frag = bool(rule.get("_fragment"))
        label = check_rule(plan, group, rule, errors, fragment=frag)
        if rule.get("_no_action"):
            # fragment exceptions have no action; drop the "missing action" error
            errors[:] = [e for e in errors if not (e.startswith(label + ":") and "missing action" in e)]
        report.append(f"  {label}: {len(rule.get('expression', ''))} chars, action={rule.get('action')}")

    base_custom_exprs = {r["ref"]: r["expression"] for r in custom}
    for tier, rel in TIER_PATHS.items():
        path = root / rel.relative_to(ROOT)
        if not path.exists():
            errors.append(f"missing tier file {rel.name}")
            continue
        obj = json.loads(path.read_text())
        if obj.get("tier") != tier:
            errors.append(f"{path.name}: tier field is {obj.get('tier')!r}, expected {tier!r}")
        t_custom = obj["custom_rules"]["rules"]
        t_rl = obj["rate_limiting_rules"]["rules"]
        enabled_rl = [r for r in t_rl if r.get("enabled", True)]
        if len(t_custom) > PLAN_LIMITS[tier]["custom"]:
            errors.append(f"{path.name}: too many custom rules for {tier}")
        if len(enabled_rl) > PLAN_LIMITS[tier]["ratelimit"]:
            errors.append(f"{path.name}: {len(enabled_rl)} enabled rate-limit rules exceed the {tier} cap")
        for r in t_custom:
            if base_custom_exprs.get(r["ref"]) != r["expression"]:
                errors.append(f"{path.name}: custom rule {r['ref']} differs from the base rule")
        for plan, group, rule in tier_rules(tier, obj):
            label = check_rule(plan, group, rule, errors)
            state = "" if rule.get("enabled", True) else ", disabled"
            report.append(f"  {label}: {len(rule.get('expression', ''))} chars, action={rule.get('action')}{state}")

    md_norms = []
    for label, body in markdown_blocks(root):
        stripped = body.strip()
        fragment = bool(re.match(r"^(and|or)\b", stripped))
        before = len(errors)
        check_expression(body, label, errors, fragment=fragment)
        if not fragment:
            md_norms.append(norm_expr(body))
        report.append(f"  {label}: md expression block{' (fragment)' if fragment else ''}{'' if len(errors) == before else ' [errors]'}")

    tf_norms = []
    for label, phase, rule in terraform_rules(root):
        before = len(errors)
        check_rule("free", f"tf.{phase}", rule, errors)
        tf_norms.append((norm_expr(rule["expression"]), rule.get("action"), rule.get("ratelimit")))
        report.append(f"  {label}: tf {phase}, action={rule.get('action')}{'' if len(errors) == before else ' [errors]'}")

    # Drift checks: base rule expressions must appear in the base docs and in the Terraform example.
    base_rules = custom + rl
    for r in base_rules:
        n = norm_expr(r["expression"])
        if n not in md_norms:
            errors.append(f"drift: base rule {r['ref']} expression is not present in any base/*.md or addons/*.md code block")
        matches = [a for (e, a, _rl) in tf_norms if e == n]
        if not matches:
            errors.append(f"drift: base rule {r['ref']} expression is not present in examples/terraform/*.tf")
        elif r.get("action") not in matches:
            errors.append(f"drift: base rule {r['ref']} action {r.get('action')!r} differs in examples/terraform/*.tf ({matches})")

    # Drift: base rate-limit values must match the Terraform example.
    for r in rl:
        n = norm_expr(r["expression"])
        for (e, _a, trl) in tf_norms:
            if e == n and trl is not None and r.get("ratelimit"):
                for key in ("period", "requests_per_period", "mitigation_timeout", "characteristics"):
                    if trl.get(key) != r["ratelimit"].get(key):
                        errors.append(f"drift: base rate-limit rule {r['ref']} {key}={r['ratelimit'].get(key)!r} differs in examples/terraform/*.tf ({trl.get(key)!r})")

    # Drift: tier docs (tiers/pro.md, tiers/business.md) must show the tier's rate-limit
    # expressions, and the threshold line under each expression must match the JSON values.
    for tier in TIER_PATHS:
        jpath = root / "tiers" / f"rules-{tier}.json"
        mpath = root / "tiers" / f"{tier}.md"
        if not jpath.exists() or not mpath.exists():
            errors.append(f"drift: missing tiers/rules-{tier}.json or tiers/{tier}.md")
            continue
        obj = json.loads(jpath.read_text())
        blocks = list(tier_doc_blocks(mpath))
        block_exprs = [norm_expr(b) for (b, _after) in blocks]
        tier_rl_exprs = {norm_expr(r["expression"]) for r in obj["rate_limiting_rules"]["rules"]}
        for r in obj["rate_limiting_rules"]["rules"]:
            n = norm_expr(r["expression"])
            hit = [after for (b, after) in blocks if norm_expr(b) == n]
            if not hit:
                errors.append(f"drift: {tier} rate-limit rule {r['ref']} expression is not present in tiers/{tier}.md")
                continue
            vals = parse_threshold_line(hit[0])
            rl_vals = r.get("ratelimit") or {}
            if vals is None:
                errors.append(f"drift: tiers/{tier}.md has no 'N requests / P s ... mitigation timeout M s' line under {r['ref']}")
                continue
            for key, got in zip(("requests_per_period", "period", "mitigation_timeout"), vals):
                if rl_vals.get(key) != got:
                    errors.append(f"drift: {tier} rate-limit rule {r['ref']} {key}={rl_vals.get(key)!r} differs in tiers/{tier}.md ({got!r})")
        for b in block_exprs:
            if b not in tier_rl_exprs and b not in {norm_expr(r["expression"]) for r in obj["custom_rules"]["rules"]}:
                errors.append(f"drift: tiers/{tier}.md contains an expression block that is not in tiers/rules-{tier}.json: {b[:80]}")

    # Relative Markdown links must resolve (including #anchors).
    errors.extend(check_relative_links(root))

    return errors, report


def tier_doc_blocks(path: Path):
    """Yield (code block body, text after the block until the next heading or code block)."""
    text = path.read_text()
    matches = list(MD_BLOCK.finditer(text))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        after = text[m.end():end]
        h = re.search(r"^#{1,6} ", after, re.M)
        if h:
            after = after[: h.start()]
        yield m.group(1), after


THRESHOLD_RE = re.compile(
    r"(\d+)\s+requests\s*/\s*(\d+)\s*s\b.*?mitigation timeout\s+(\d+)\s*s\b", re.S
)


def parse_threshold_line(after: str):
    m = THRESHOLD_RE.search(after)
    if not m:
        return None
    return tuple(int(x) for x in m.groups())


LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)\)")


def gh_anchor(heading: str) -> str:
    h = heading.strip().lower()
    h = re.sub(r"[^\w\- ]", "", h)
    return h.replace(" ", "-")


def check_relative_links(root: Path):
    errs = []
    for p in sorted(root.rglob("*.md")):
        text = p.read_text()
        for m in LINK_RE.finditer(text):
            link = m.group(1)
            if link.startswith(("http://", "https://", "mailto:")):
                continue
            target, _, frag = link.partition("#")
            full = p if not target else (p.parent / target)
            line = text[: m.start()].count("\n") + 1
            label = f"{p.relative_to(root)}:{line}"
            if not full.exists():
                errs.append(f"{label}: dead relative link {link!r}")
                continue
            if frag and full.is_file():
                heads = {gh_anchor(h) for h in re.findall(r"^#+\s+(.*)$", full.read_text(), re.M)}
                if frag.lower() not in heads:
                    errs.append(f"{label}: link {link!r} points to a missing anchor")
    return errs


# ---------------------------------------------------------------- self-test

def _write_json(path: Path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def self_test(root: Path) -> int:
    import shutil
    import tempfile

    cases = []

    def mutate_base(fn):
        def apply(tmp: Path):
            p = tmp / "base" / "rules.json"
            d = json.loads(p.read_text())
            fn(d)
            _write_json(p, d)
        return apply

    def set_rule(d, **kw):
        r = d["base"]["custom_rules"]["rules"][0]
        r.update(kw)

    cases.append(("unknown field", mutate_base(lambda d: set_rule(d, expression='( http.request.uri.pth eq "/x" )')), "unknown field"))
    cases.append(("unknown function", mutate_base(lambda d: set_rule(d, expression='( starts_withh(http.request.uri.path, "/x") )')), "unknown function"))
    cases.append(("invalid action 'blok'", mutate_base(lambda d: set_rule(d, action="blok")), "invalid action"))
    cases.append(("log action on free", mutate_base(lambda d: set_rule(d, action="log")), "Enterprise-only"))
    cases.append(("skip without action_parameters", mutate_base(lambda d: set_rule(d, action="skip")), "requires action_parameters"))
    cases.append(("requests_per_period 0", mutate_base(lambda d: d["base"]["rate_limiting_rules"]["rules"][0]["ratelimit"].update(requests_per_period=0)), "requests_per_period"))
    cases.append(("mixed and/or without parens", mutate_base(lambda d: set_rule(d, expression='starts_with(http.request.uri.path, "/api/") or http.request.uri.path eq "/b" and not cf.client.bot')), "operator precedence"))

    def md_mut(tmp: Path):
        p = tmp / "addons" / "laravel-php.md"
        t = p.read_text()
        t = t.replace('http.request.uri.path.extension in', 'http.request.uri.path.extenson in', 1)
        p.write_text(t)
    cases.append(("markdown code block unknown field", md_mut, "unknown field"))

    def tf_mut(tmp: Path):
        p = tmp / "examples" / "terraform" / "rulesets.tf"
        t = p.read_text()
        t = t.replace('action      = "managed_challenge"', 'action      = "blok"', 1)
        p.write_text(t)
    cases.append(("terraform action 'blok'", tf_mut, "invalid action"))

    def tf_drift(tmp: Path):
        pth = tmp / "examples" / "terraform" / "rulesets.tf"
        txt = pth.read_text()
        assert "/wc-api/" in txt
        pth.write_text(txt.replace('/wc-api/', '/wc-apix/', 1))
    cases.append(("terraform expression drift from base", tf_drift, "drift"))

    def md_drift(tmp: Path):
        pth = tmp / "base" / "02-dot-paths.md"
        txt = pth.read_text()
        assert 'contains "/."' in txt
        pth.write_text(txt.replace('contains "/."', 'contains "/.."', 1))
    cases.append(("markdown expression drift from base", md_drift, "drift"))

    def slots(tmp: Path):
        pth = tmp / "base" / "rules.json"
        d = json.loads(pth.read_text())
        d["base"]["custom_rules"]["slots_free_remaining"] = 1
        _write_json(pth, d)
    cases.append(("wrong free-slot count", slots, "slots_free_remaining"))

    def tier_log(tmp: Path):
        p = tmp / "tiers" / "rules-business.json"
        d = json.loads(p.read_text())
        d["custom_rules"]["rules"][0]["action"] = "log"
        _write_json(p, d)
    cases.append(("log action on business tier", tier_log, "Enterprise-only"))

    # --- round 2 cases ---
    def file_replace(rel, old, new):
        def apply(tmp: Path):
            pth = tmp / rel
            txt = pth.read_text()
            assert old in txt, f"{rel}: {old!r} not found"
            pth.write_text(txt.replace(old, new, 1))
        return apply

    def base_expr_replace(old, new, idx=0):
        def apply(tmp: Path):
            pth = tmp / "base" / "rules.json"
            d = json.loads(pth.read_text())
            r = d["base"]["custom_rules"]["rules"][idx]  # 0 = scanner-paths, 1 = dot-paths
            assert old in r["expression"]
            r["expression"] = r["expression"].replace(old, new, 1)
            _write_json(pth, d)
        return apply

    cases.append(("comma in a set literal", base_expr_replace('{"env" "bak"', '{"env", "bak"'), "comma inside a set"))
    cases.append(("dangling 'and' before ')'", base_expr_replace('and not http.request.uri.path eq "/.well-known"', 'and not http.request.uri.path eq "/.well-known" and', idx=1), "dangling"))
    cases.append(("doubled operator 'contains contains'", base_expr_replace('contains "/."', 'contains contains "/."', idx=1), "doubled operator"))

    def set_json_rl(rel, ref, **kw):
        def apply(tmp: Path):
            pth = tmp / rel
            d = json.loads(pth.read_text())
            rules = d["rate_limiting_rules"]["rules"] if "tiers" in rel else d["base"]["rate_limiting_rules"]["rules"]
            r = next(x for x in rules if x["ref"] == ref)
            action = kw.pop("action", None)
            if action:
                r["action"] = action
            r["ratelimit"].update(kw)
            _write_json(pth, d)
        return apply

    def pro_challenge_zero(tmp: Path):
        set_json_rl("tiers/rules-pro.json", "rate-limit-login-register", action="managed_challenge", mitigation_timeout=0)(tmp)
        file_replace("tiers/pro.md", "mitigation timeout 600 s.", "mitigation timeout 0 s.")(tmp)
    cases.append(("rate-limit managed_challenge with mitigation_timeout 0 (allowed)", pro_challenge_zero, None))
    cases.append(("rate-limit managed_challenge with mitigation_timeout 600",
                  set_json_rl("tiers/rules-pro.json", "rate-limit-login-register", action="managed_challenge", mitigation_timeout=600),
                  "requires mitigation_timeout 0"))
    cases.append(("rate-limit block with mitigation_timeout 0",
                  set_json_rl("base/rules.json", "rate-limit-login-register", mitigation_timeout=0),
                  "Enterprise-only"))

    cases.append(("tier doc expression drift (tiers/pro.md)",
                  file_replace("tiers/pro.md", '"/register" "/register/"', '"/register" "/signup"'), "drift"))
    cases.append(("tier doc threshold drift (tiers/business.md)",
                  file_replace("tiers/business.md", "- 300 requests / 60 s / IP, mitigation timeout 60 s.", "- 200 requests / 60 s / IP, mitigation timeout 60 s."), "drift"))
    cases.append(("terraform ratelimit value drift",
                  file_replace("examples/terraform/rulesets.tf", "requests_per_period = 5", "requests_per_period = 7"), "drift"))
    cases.append(("dead relative link",
                  file_replace("base/01-scanner-paths.md", "](../addons/wordpress.md)", "](addons/wordpress.md)"), "dead relative link"))

    failures = 0
    base_errors, _ = validate(root)
    if base_errors:
        print("SELF-TEST: real files already fail; fix them first:")
        for e in base_errors:
            print(f"  ERROR: {e}")
        return 1

    for name, mut, expect in cases:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "repo"
            shutil.copytree(root, tmp)
            mut(tmp)
            errors, _ = validate(tmp)
            if expect is None:
                # case that must be accepted
                status = "PASS" if not errors else "FAIL"
                if status == "FAIL":
                    failures += 1
                print(f"SELF-TEST {status}: {name} -> {len(errors)} error(s); expected no errors")
                for e in errors[:3]:
                    print(f"    {e}")
                continue
            hit = any(expect in e for e in errors)
            status = "PASS" if errors and hit else "FAIL"
            if status == "FAIL":
                failures += 1
            print(f"SELF-TEST {status}: {name} -> {len(errors)} error(s); expected text {expect!r}")
            for e in errors[:3]:
                print(f"    {e}")
    if failures:
        print(f"SELF-TEST FAILED: {failures} case(s) did not fail as expected")
        return 1
    print(f"SELF-TEST OK: all {len(cases)} cases behaved as expected")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--root", default=str(ROOT))
    args = ap.parse_args()
    root = Path(args.root)
    if args.self_test:
        return self_test(root)
    errors, report = validate(root)
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"Failed with {len(errors)} error(s).")
        return 1
    print("OK: base (free), pro, business, add-on docs, terraform example - 0 error(s).")
    print("\n".join(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
