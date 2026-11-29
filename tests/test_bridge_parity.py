# This file is part of binja-agent-mcp, a modified version of "Binary Ninja MCP" by fosdickio and
# CX330Blake (https://github.com/fosdickio/binary_ninja_mcp).
# Copyright (C) 2026 Kazuma Matsumoto
# SPDX-License-Identifier: GPL-3.0-or-later
# Not affiliated with or endorsed by Vector 35 Inc. This program comes with ABSOLUTELY NO WARRANTY.
"""Parameter parity between the bn_* tools of the bridge and the verbs behind them.

Stdlib only: the sources are read as ASTs (plugin/core/expert_ops.py, plugin/api/endpoints.py and
bridge/binja_mcp_bridge.py); nothing is imported, so these tests run without mcp.

* every parameter a verb reads (c.s / c.i / c.b / c.req, p.get, p[...], also inside the helpers the verb passes its
  parameters to) is sent by the bn_* tool routed to that verb, unless SERVER_ONLY says why it is not a tool
  parameter: a parameter the server reads but no tool sends cannot be reached by an MCP client;
* every key a bn_* tool sends is read by its verb (no parameter that does nothing);
* every routed verb has a tool, and every tool names a routed path;
* the check itself notices a dropped tool parameter and a new server parameter.
"""

import ast
import os
import unittest

import run_tests as H

# Parameters that are never tool parameters, for every verb.
GLOBAL_SERVER_ONLY = {
    'time_budget_s': 'set by the bridge itself for the scanning verbs (X_SCAN_BUDGET_S), not by the caller',
}
# (verb, parameter) pairs the server reads that no tool sends, each with the reason.
SERVER_ONLY = {
    ('load_binary', 'path'): 'an alias of filepath, which bn_load_binary sends',
    ('batch', 'items_json'): 'an alias of items, which bn_batch sends',
    ('batch', 'batch'): 'an alias of items, which bn_batch sends',
}
# Keys the bridge adds to a request on its own (not a dict key in the tool body).
INJECTED = frozenset(('time_budget_s', 'request_id', 'deadline_ms'))
_ACCESSORS = frozenset(('s', 'i', 'b', 'req'))
_CTX_NAMES = frozenset(('c', 'p'))


def _read(*rel):
    with open(os.path.join(H.plugin_dir(), *rel), encoding='utf-8') as f:
        return f.read()


def _strings(node):
    """The string constants of `node` (a str constant, or a tuple / list / set of them), else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)) and node.elts:
        if all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
            return [e.value for e in node.elts]
    return None


def _own_reads(fn, module_funcs):
    """(keys, helpers) of one function: the parameter names it reads itself, and the module functions it hands its
    parameters (c or p) to."""
    keys, helpers, loop_vars = set(), set(), {}
    for n in ast.walk(fn):
        if isinstance(n, ast.For) and isinstance(n.target, ast.Name) and _strings(n.iter):
            loop_vars[n.target.id] = _strings(n.iter)
    for n in ast.walk(fn):
        if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id == 'p':
            if _strings(n.slice):
                keys.update(_strings(n.slice))
            continue
        if not isinstance(n, ast.Call):
            continue
        func, args = n.func, list(n.args)
        if isinstance(func, ast.Attribute) and args:
            owner = ast.unparse(func.value)
            if (func.attr in _ACCESSORS and owner == 'c') or (func.attr == 'get' and owner in ('p', 'c.p')):
                if _strings(args[0]):
                    keys.update(_strings(args[0]))
                elif isinstance(args[0], ast.Name) and args[0].id in loop_vars:
                    keys.update(loop_vars[args[0].id])
        if isinstance(func, ast.Name) and func.id in module_funcs:
            passed = [a for a in args + [k.value for k in n.keywords] if isinstance(a, ast.Name)
                      and a.id in _CTX_NAMES]
            if passed:
                helpers.add(func.id)
                if len(args) >= 2 and isinstance(args[0], ast.Name) and args[0].id in _CTX_NAMES \
                        and _strings(args[1]):
                    keys.update(_strings(args[1]))      # helper(c, 'key', ...): the helper reads c.s(key)
    return keys, helpers


def verb_reads():
    """{verb: set(parameter names)} for every verb of expert_ops._RAW_VERBS, helpers included."""
    tree = ast.parse(_read('plugin', 'core', 'expert_ops.py'))
    funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    table = None
    for n in tree.body:
        if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', None) == '_RAW_VERBS':
            table = {e.elts[0].value: e.elts[1].id for e in n.value.elts}
    if not table:
        raise AssertionError('expert_ops.py has no _RAW_VERBS table')
    memo = {}

    def closure(name, stack=()):
        if name in stack:
            return set()
        if name not in memo:
            keys, helpers = _own_reads(funcs[name], funcs)
            for h in sorted(helpers):
                keys = keys | closure(h, stack + (name,))
            memo[name] = keys
        return memo[name]
    return {verb: closure(fname) for verb, fname in table.items()}


def routes():
    """{'/x/<route>': verb} from the literal ROUTES_GET and ROUTES_POST_ONLY dicts of endpoints.py."""
    tree = ast.parse(_read('plugin', 'api', 'endpoints.py'))
    out = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', None) in ('ROUTES_GET', 'ROUTES_POST_ONLY'):
            out.update(ast.literal_eval(n.value))
    return out


def bridge_tree():
    return ast.parse(_read('bridge', 'binja_mcp_bridge.py'))


def tool_sends(tree):
    """{bn_* tool: ('/x/<route>', set(keys))}: the route and the dict keys of the tool's request (_x or _post_once)."""
    out = {}
    for fn in tree.body:
        if not (isinstance(fn, ast.FunctionDef) and fn.name.startswith('bn_')):
            continue
        for n in ast.walk(fn):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)):
                continue
            if n.func.id == '_x':
                route, rest = n.args[1], n.args[2:]
            elif n.func.id == '_post_once':
                route, rest = n.args[0], n.args[1:]
            else:
                continue
            keys = set()
            for a in list(rest) + [k.value for k in n.keywords if k.arg in ('params', 'body')]:
                if isinstance(a, ast.Dict):
                    keys.update(k.value for k in a.keys if isinstance(k, ast.Constant))
            out[fn.name] = ('/' + route.value, keys)
    return out


def problems(reads, sends, route_map):
    """Contract violations as (tool, verb, kind, name): kind 'unrouted' (the tool's path has no verb), 'hidden' (the
    verb reads it, the tool never sends it) or 'dead' (the tool sends it, the verb never reads it)."""
    out = []
    for tool, (route, sent) in sorted(sends.items()):
        verb = route_map.get(route)
        if verb is None:
            out.append((tool, None, 'unrouted', route))
            continue
        read = reads.get(verb, set())
        for k in sorted(read - sent):
            if k not in GLOBAL_SERVER_ONLY and (verb, k) not in SERVER_ONLY:
                out.append((tool, verb, 'hidden', k))
        for k in sorted(sent - read - INJECTED):
            out.append((tool, verb, 'dead', k))
    return out


@unittest.skipUnless(os.path.isfile(os.path.join(H.plugin_dir(), 'bridge', 'binja_mcp_bridge.py')),
                     'no bridge/binja_mcp_bridge.py in the plugin tree')
class ParameterParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reads = verb_reads()
        cls.routes = routes()
        cls.sends = tool_sends(bridge_tree())

    def test_every_verb_parameter_is_a_tool_parameter_and_every_tool_key_is_read(self):
        self.assertEqual(problems(self.reads, self.sends, self.routes), [])

    def test_every_routed_verb_has_a_tool(self):
        covered = {self.routes[r] for r, _keys in self.sends.values() if r in self.routes}
        self.assertEqual(sorted(set(self.routes.values()) - covered), [])

    def test_allowlist_entries_are_still_read(self):
        for (verb, k) in sorted(SERVER_ONLY):
            with self.subTest(verb=verb, param=k):
                self.assertIn(k, self.reads.get(verb, set()), 'SERVER_ONLY names a parameter %s does not read' % verb)

    def test_the_reader_follows_helpers(self):
        self.assertTrue({'instr_index', 'callee'} <= self.reads['backward_slice'])
        self.assertTrue({'function', 'var', 'version', 'at_va', 'generate'} <= self.reads['ssa_def'])
        self.assertIn('preset', self.reads['undominated_sinks'])
        self.assertIn('options', self.reads['possible_values'])

    def test_a_dropped_tool_parameter_is_reported(self):
        tree = bridge_tree()
        for fn in tree.body:
            if isinstance(fn, ast.FunctionDef) and fn.name == 'bn_sinks':
                for n in ast.walk(fn):
                    if isinstance(n, ast.Dict):
                        keep = [i for i, k in enumerate(n.keys)
                                if not (isinstance(k, ast.Constant) and k.value == 'max_refs_per_symbol')]
                        n.keys = [n.keys[i] for i in keep]
                        n.values = [n.values[i] for i in keep]
        self.assertEqual(problems(self.reads, tool_sends(tree), self.routes),
                         [('bn_sinks', 'sinks', 'hidden', 'max_refs_per_symbol')])

    def test_a_new_server_parameter_and_a_dead_tool_key_are_reported(self):
        reads = dict(self.reads, decompile=set(self.reads['decompile']) | {'zz_new_param'})
        self.assertEqual(problems(reads, self.sends, self.routes),
                         [('bn_decompile', 'decompile', 'hidden', 'zz_new_param')])
        route, keys = self.sends['bn_compute']
        sends = dict(self.sends, bn_compute=(route, set(keys) | {'zz_unread'}))
        self.assertEqual(problems(self.reads, sends, self.routes), [('bn_compute', 'compute', 'dead', 'zz_unread')])


if __name__ == '__main__':
    unittest.main()
