# This file is part of binja-agent-mcp, a modified version of "Binary Ninja MCP" by fosdickio and
# CX330Blake (https://github.com/fosdickio/binary_ninja_mcp, upstream commit
# d8a2709df69ff475d6be6366c2eec733663b008b, 2025-12-16).
# Copyright (C) 2025 fosdickio, CX330Blake
# Copyright (C) 2026 Kazuma Matsumoto
# Modified by Kazuma Matsumoto between 2026-10-14 and 2026-11-18; see NOTICE.md and CHANGES-FROM-UPSTREAM.md.
# SPDX-License-Identifier: GPL-3.0-or-later
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file for details.
"""Add or remove the binja-agent-mcp server entry in the configuration files of supported MCP clients.

  --install     add the entry to each supported client whose configuration folder exists; for Claude Code, print
                its own `claude mcp add` command instead of editing ~/.claude.json; then print the next steps
  --uninstall   remove the entry again (for Claude Code: print `claude mcp remove`)
  --config      print an entry for other clients (read-only: creates nothing, installs nothing)
  --list        print the supported clients and their configuration files (read-only)
  --client NAME with --install / --uninstall: only this client (repeatable; a name from --list, case, spaces, '-'
                and '_' ignored, so "claude-desktop" is Claude Desktop)
  --claude-code with --install / --uninstall: also run that `claude mcp add` / `claude mcp remove` command through
                Claude Code's own `claude` CLI (when it is on PATH). Claude Code then edits its own configuration;
                this script still never writes ~/.claude.json
  --python P    run the bridge with interpreter P (it must import mcp, requests and anyio) instead of
                <plugin>/.venv; then no virtual environment is created
  --copy-python-env  also write the PYTHONHOME / PYTHONPATH / ... variables of this shell into the entries

Without --python, --install uses <plugin>/.venv and creates it when it is missing: pip then downloads the packages of
bridge/requirements.txt from PyPI and shows its output. No configuration file is written unless the interpreter can
import mcp, requests and anyio. Without a flag the script prints its usage and changes nothing.

Exit codes: 0 done, 1 the bridge interpreter is not usable (nothing was written) or the requested `claude` command
was not found or failed, 2 a usage error (an unknown --client name, more than one action).
"""
import argparse
import json
import os
import sys

# Import shared utilities
try:
    # Try relative import first (when run as module)
    from ..plugin.utils import mcp_clients as mc
    from ..plugin.utils.python_detection import copy_python_env
except ImportError:
    # Fallback for direct script execution
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "plugin"))
    from utils import mcp_clients as mc
    from utils.python_detection import copy_python_env


def _root() -> str:
    """The plugin folder (one level above this scripts directory)."""
    return os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


def _env(copy_env: bool) -> dict:
    env = {}
    if copy_env:
        copy_python_env(env)
    return env


def print_config(python=None, copy_env=False) -> int:
    """Print a generic mcpServers entry (read-only)."""
    root = _root()
    command = python or mc.bridge_python(root)
    if not python and not os.path.isfile(command):
        print("Note: %s does not exist yet; run this script with --install to create it (or see README.md, Manual "
              "install, step 3)." % command, file=sys.stderr)
    entry = mc.generic_entry(command, mc.bridge_path(root), _env(copy_env))
    print(json.dumps({"mcpServers": {mc.SERVER_KEY: entry}}, indent=2))
    return 0


def list_clients() -> int:
    for c in mc.clients():
        state = "folder exists" if os.path.isdir(c.config_dir) else "folder missing"
        how = "" if c.writes_file else " (the installer prints a command instead of editing this file)"
        print("%-15s %s  [%s]%s" % (c.name, c.config_path, state, how))
    return 0


def _run_claude_code(argv) -> bool:
    """Run a `claude mcp add` / `claude mcp remove` argv through Claude Code's own CLI; -> True when it succeeded."""
    exe = mc.find_claude_cli()
    if not exe:
        print("%-15s the claude command was not found on PATH; run the command above yourself" % mc.CLAUDE_CODE)
        return False
    print("%-15s running: %s" % (mc.CLAUDE_CODE, mc.shell_join([exe] + argv[1:])))
    code, out = mc.run_claude_cli(exe, argv)
    for line in out.splitlines():
        print("  " + line.encode("ascii", "replace").decode("ascii"))    # any console encoding can print it
    if code != 0:
        print("%-15s failed%s" % (mc.CLAUDE_CODE, "" if code is None else " (exit code %s)" % code))
        if code is not None and argv[2:3] == ["add"]:
            print("  If Claude Code already has a %s entry, remove it first (%s) and run this again."
                  % (mc.SERVER_KEY, mc.shell_join(mc.claude_code_remove_argv())))
        return False
    print("%-15s done (restart Claude Code)" % mc.CLAUDE_CODE)
    return True


def _next_steps(root, command, claude_code_left) -> list:
    """The steps after --install, with this installation's real paths."""
    steps = []
    if claude_code_left:
        steps.append("Claude Code: run the `claude mcp add` command above (or run this script again with "
                     "--claude-code).")
    steps.append("Restart Binary Ninja, then start the server: Plugins > MCP Server > Start MCP Server, or the "
                 "\"MCP: Stopped\" button in the status bar. To start it every time, set BN_MCP_AUTOSTART=1 or turn "
                 "on the Binary Ninja setting binja_agent_mcp.autostart.")
    steps.append("Restart your MCP client.")
    last = "Ask the agent to call list_binaries."
    client = os.path.join(os.path.dirname(root), "bn_mcp_client.py")     # the repository's client, when present
    if os.path.isfile(client):
        last = ("Check the server without an MCP client: %s (exit code 0: it answered and accepted the token). Then "
                "ask the agent to call list_binaries." % mc.shell_join([command, client, "caps", "--strict"]))
    steps.append(last)
    return steps


def run(uninstall=False, python=None, copy_env=False, quiet=False, clients=None, claude_code=False) -> int:
    """Install or uninstall; -> process exit code (0: done, 1: the bridge interpreter is not usable or the requested
    claude command failed, 2: an unknown client name). `clients`: names that limit the targets (--client);
    `claude_code`: also run Claude Code's own command (--claude-code; it adds Claude Code to the targets)."""
    root = _root()
    every = mc.clients()
    if not every:
        print("Unsupported platform: %s" % sys.platform)
        return 1
    targets = every
    if clients:
        targets, unknown = mc.select_clients(every, clients)
        if unknown:
            print("Unknown client: %s. The clients are: %s" % (", ".join(unknown), ", ".join(c.name for c in every)))
            return 2
    if claude_code and not any(c.name == mc.CLAUDE_CODE for c in targets):
        targets = targets + [c for c in every if c.name == mc.CLAUDE_CODE]
    command = python or mc.bridge_python(root)
    if not uninstall:
        try:
            if python:
                ok, why = mc.modules_importable(python)
                if not ok:
                    raise RuntimeError(why)
            else:
                command = mc.ensure_bridge_python(root, create=True, stream=not quiet,
                                                  log=(lambda m: None) if quiet else print)
        except RuntimeError as e:
            print("Not installed: %s" % e)
            print("No configuration file was changed.")
            return 1
    env = _env(copy_env)
    results = mc.install(targets, command, mc.bridge_path(root), env, uninstall=uninstall)
    for name, path, what in results:
        if quiet and what.startswith("skipped"):
            continue
        print("%-15s %s\n  %s" % (name, what, path))
    has_claude_code = any(c.name == mc.CLAUDE_CODE for c in targets)
    claude_ok = None
    if claude_code:
        claude_ok = _run_claude_code(mc.claude_code_remove_argv() if uninstall
                                     else mc.claude_code_argv(command, mc.bridge_path(root), env))
    if not uninstall and not quiet:
        if not has_claude_code and not any(what.startswith("installed") for _n, _p, what in results):
            print("\nNo configuration file was written (see the lines above); --config prints an entry to add by "
                  "hand.")
        else:
            print("\nNext steps:")
            for i, step in enumerate(_next_steps(root, command, has_claude_code and not claude_ok), 1):
                print("  %d. %s" % (i, step))
    if uninstall:
        sentinel = os.path.join(root, ".mcp_auto_setup_done")
        try:
            os.remove(sentinel)
            if not quiet:
                print("Removed the auto-setup marker: %s" % sentinel)
        except FileNotFoundError:
            pass
        except OSError as e:
            print("Warning: could not remove the auto-setup marker %s: %s" % (sentinel, e))
    return 1 if claude_ok is False else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="binja-agent-mcp: add or remove the MCP server entry in the "
                                                 "configuration files of supported MCP clients")
    parser.add_argument("--install", action="store_true", help="add the entry to the supported clients")
    parser.add_argument("--uninstall", action="store_true", help="remove the entry from the supported clients")
    parser.add_argument("--config", action="store_true", help="print an entry for other clients (read-only)")
    parser.add_argument("--list", action="store_true", help="print the supported clients and their files")
    parser.add_argument("--client", action="append", default=None, metavar="NAME",
                        help="with --install / --uninstall: only this client (repeatable; a name from --list, "
                             "case, spaces, '-' and '_' ignored)")
    parser.add_argument("--claude-code", action="store_true",
                        help="with --install / --uninstall: also run the claude mcp add / remove command through "
                             "Claude Code's own claude CLI")
    parser.add_argument("--python", default=None, help="the interpreter that runs the bridge (default: "
                                                       "<plugin>/.venv, created when missing)")
    parser.add_argument("--copy-python-env", action="store_true",
                        help="write this shell's PYTHONHOME / PYTHONPATH / ... into the entries")
    parser.add_argument("--quiet", action="store_true", help="print less")
    args = parser.parse_args(argv)
    python = os.path.abspath(args.python) if args.python else None
    if sum(bool(x) for x in (args.install, args.uninstall, args.config, args.list)) > 1:
        print("Use one of --install, --uninstall, --config, --list")
        return 2
    if (args.client or args.claude_code) and not (args.install or args.uninstall):
        print("--client and --claude-code go with --install or --uninstall")
        return 2
    if args.config:
        return print_config(python, args.copy_python_env)
    if args.list:
        return list_clients()
    if args.install or args.uninstall:
        return run(uninstall=args.uninstall, python=python, copy_env=args.copy_python_env, quiet=args.quiet,
                   clients=args.client, claude_code=args.claude_code)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
