"""Mode 1 AST Policy Engine using tree-sitter-bash for fail-closed command validation."""

from __future__ import annotations

import os
import shlex
from pathlib import Path
from typing import NamedTuple, Tuple

import tree_sitter
import tree_sitter_bash

from mcp_term.config import Config

_BASH_LANGUAGE = tree_sitter.Language(tree_sitter_bash.language())
_PARSER = tree_sitter.Parser(_BASH_LANGUAGE)

SAFE_BASE_NODE_TYPES = {
    "program",
    "list",
    "pipeline",
    "command",
    "command_name",
    "word",
    "string",
    "string_content",
    "raw_string",
    "concatenation",
    "number",
    '"',
    "'",
    "|",
    "&&",
    "||",
    ";",
    "comment",
}

SAFE_REDIRECT_NODE_TYPES = {
    "redirected_statement",
    "file_redirect",
    ">",
    ">>",
    "<",
    "&>",
    ">&",
    "<source_file_descriptor",
    "destination_file_descriptor",
    "file_descriptor",
}

_SAFE_BASE_FROZEN = frozenset(SAFE_BASE_NODE_TYPES)
_SAFE_WITH_REDIRECTS_FROZEN = frozenset(SAFE_BASE_NODE_TYPES | SAFE_REDIRECT_NODE_TYPES)

FORBIDDEN_COMMAND_NAMES = {"sudo", "su", "doas", "pkexec"}


def _get_forbidden_dirs() -> tuple[tuple[str, str], ...]:
    home = Path.home()
    dirs = (
        os.path.realpath(str(home / ".config" / "mcp-term")),
        os.path.realpath(str(home / ".local" / "share" / "mcp-term")),
    )
    return tuple((d, d + os.sep) for d in dirs)


def _strip_quotes(text: str) -> str:
    """Strips leading/trailing matching quotes from a string."""
    text = text.strip()
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    return text


def _is_path_forbidden(path_str: str, cwd: str) -> bool:
    """Checks if a string argument refers to mcp-term config, secrets, or data directories."""
    cleaned = _unquote_shell_token(path_str)
    if not cleaned:
        return False

    lowered = cleaned.lower()
    if ".config/mcp-term" in lowered or ".local/share/mcp-term" in lowered:
        return True
    if "secrets.env" in lowered:
        return True

    # If the argument looks like a filesystem path, resolve it and check realpath
    if (
        cleaned.startswith("/")
        or cleaned.startswith("~")
        or cleaned.startswith("./")
        or cleaned.startswith("../")
        or "/" in cleaned
    ):
        try:
            expanded = os.path.expanduser(cleaned)
            if not os.path.isabs(expanded):
                target_path = os.path.realpath(os.path.join(cwd, expanded))
            else:
                target_path = os.path.realpath(expanded)

            for fdir, fdir_prefix in _get_forbidden_dirs():
                if target_path == fdir or target_path.startswith(fdir_prefix):
                    return True
        except (ValueError, OSError):
            pass

    return False


class Mode1Inspection(NamedTuple):
    """Structured result of Mode 1 AST policy validation."""

    allowed: bool
    error: str | None
    promptable: bool
    missing_commands: tuple[str, ...]


def inspect_mode1_command(
    command_str: str,
    config: Config,
    cwd: str | None = None,
) -> Mode1Inspection:
    """Validates a shell command against Mode 1 AST and semantic policy rules.

    Hard security invariants (syntax errors, protected config/secret paths,
    blocked privilege escalation, and allowed_roots directory escapes) are
    marked ``promptable=False``. Unlisted commands and disallowed shell syntax
    are marked ``promptable=True``; ``missing_commands`` is populated only when
    adding those binary names to ``allowlist.commands`` would alone satisfy the
    policy.
    """
    cmd_bytes = command_str.encode("utf-8")
    if not command_str.strip():
        return Mode1Inspection(False, "Empty command string", False, ())

    tree = _PARSER.parse(cmd_bytes)
    root = tree.root_node

    if root.has_error:
        return Mode1Inspection(False, "Syntax error in command", False, ())

    effective_cwd = cwd or os.getcwd()
    allowlist_cfg = config.allowlist
    allowed_commands = set(allowlist_cfg.commands)

    # Allowed node types set
    allowed_node_types = (
        _SAFE_WITH_REDIRECTS_FROZEN
        if allowlist_cfg.allow_redirects
        else _SAFE_BASE_FROZEN
    )

    # Collect all AST nodes in document order
    all_nodes: list[tree_sitter.Node] = []
    stack = [root]
    while stack:
        curr = stack.pop()
        all_nodes.append(curr)
        stack.extend(reversed(curr.children))

    for node in all_nodes:
        if node.is_error or node.type == "ERROR":
            return Mode1Inspection(False, "Syntax error in command", False, ())

    # Hard-block 1: Path & Secret Guards across all words and strings
    for node in all_nodes:
        if node.type in ("word", "string", "raw_string", "string_content", "concatenation"):
            text = node.text.decode("utf-8")
            if _is_path_forbidden(text, effective_cwd):
                return Mode1Inspection(
                    False,
                    f"Access referencing mcp-term configuration or secrets is forbidden: '{text}'",
                    False,
                    (),
                )

    # Hard-block 2: Privilege escalation (direct or wrapped) when block_sudo is enabled
    if allowlist_cfg.block_sudo:
        sudo_blocked, sudo_reason = check_sudo_blocked(command_str)
        if sudo_blocked:
            return Mode1Inspection(False, sudo_reason, False, ())

    # 1. Fail-closed grammar traversal (promptable for Allow Once, not Always Allow)
    grammar_error: str | None = None
    for node in all_nodes:
        if node.type not in allowed_node_types:
            # Map specific dangerous constructs to descriptive error messages
            if "substitution" in node.type or node.type in ("$(", "`", "<(", ">("):
                grammar_error = f"Command or process substitution is forbidden: '{node.type}'"
            elif node.type in ("subshell", "compound_statement", "(", "{"):
                grammar_error = f"Subshells and command groups are forbidden: '{node.type}'"
            elif "expansion" in node.type or node.type in ("variable_name", "$", "${"):
                grammar_error = f"Parameter and variable expansion is forbidden: '{node.type}'"
            elif "assignment" in node.type:
                grammar_error = f"Variable assignment is forbidden: '{node.type}'"
            elif node.type == "&":
                grammar_error = "Background execution is forbidden"
            elif "redirect" in node.type or node.type in (">", ">>", "<", "<<", "<<<", "&>"):
                grammar_error = "Redirection is forbidden by policy"
            else:
                grammar_error = f"Disallowed syntax construct: '{node.type}'"
            break

    # 2. Check every command node in the AST
    command_nodes = [n for n in all_nodes if n.type == "command"]
    if not command_nodes and grammar_error is None:
        return Mode1Inspection(False, "No executable command found", False, ())

    non_addable_error: str | None = None
    missing_commands: list[str] = []
    seen_missing: set[str] = set()

    for cmd_node in command_nodes:
        # Extract command name
        cmd_name_node = cmd_node.child_by_field_name("name")
        if not cmd_name_node:
            for child in cmd_node.children:
                if child.type == "command_name":
                    cmd_name_node = child
                    break

        if not cmd_name_node:
            if grammar_error is None:
                return Mode1Inspection(
                    False, "Malformed command structure (missing command name)", False, ()
                )
            continue

        cmd_name = cmd_name_node.text.decode("utf-8").strip()
        clean_cmd_name = _unquote_shell_token(cmd_name)

        # Reject path invocations in command_name (any slash like /bin/rm or ./script)
        if "/" in cmd_name or "/" in clean_cmd_name:
            if non_addable_error is None:
                non_addable_error = (
                    f"Explicit path invocation in command name is forbidden: '{cmd_name}'"
                )
            continue

        # Check cd: enforce allowed_roots hard-block unconditionally before allow_cd
        if clean_cmd_name == "cd":
            static_arg_types = {
                "word",
                "string",
                "string_content",
                "raw_string",
                "concatenation",
                "number",
                '"',
                "'",
            }
            args: list[str] = []
            has_dynamic_cd_arg = False
            for child in cmd_node.children:
                if child == cmd_name_node:
                    continue
                # Walk all descendants of each argument child to catch expansions/substitutions
                sub_stack = [child]
                while sub_stack:
                    sub = sub_stack.pop()
                    if sub.type not in static_arg_types:
                        has_dynamic_cd_arg = True
                        break
                    sub_stack.extend(sub.children)
                if has_dynamic_cd_arg:
                    break
                if child.type in ("word", "string", "raw_string", "concatenation", "number"):
                    args.append(child.text.decode("utf-8"))

            if allowlist_cfg.allowed_roots and has_dynamic_cd_arg:
                return Mode1Inspection(
                    False,
                    "Directory boundary violation: dynamic 'cd' target is forbidden when allowed_roots is configured",
                    False,
                    (),
                )

            # Verify static cd targets against allowed_roots (hard-block directory escape)
            # cd takes at most one directory target (ignoring options like -L, -P if any)
            target_arg = None
            after_double_dash = False
            for arg in args:
                cleaned_arg = _unquote_shell_token(arg)
                if not after_double_dash and cleaned_arg == "--":
                    after_double_dash = True
                    continue
                if cleaned_arg == "-":
                    if allowlist_cfg.allowed_roots:
                        return Mode1Inspection(
                            False,
                            "Directory boundary violation: 'cd -' is forbidden when allowed_roots is configured",
                            False,
                            (),
                        )
                    target_arg = "-"
                    break
                if after_double_dash or not cleaned_arg.startswith("-"):
                    target_arg = cleaned_arg
                    break

            # If no target arg, cd defaults to $HOME
            target_dir = target_arg if target_arg is not None else str(Path.home())
            expanded_target = os.path.expanduser(target_dir)
            if not os.path.isabs(expanded_target):
                resolved_target = os.path.realpath(
                    os.path.join(effective_cwd, expanded_target)
                )
            else:
                resolved_target = os.path.realpath(expanded_target)

            if allowlist_cfg.allowed_roots:
                canonical_roots = [
                    os.path.realpath(os.path.expanduser(r))
                    for r in allowlist_cfg.allowed_roots
                ]
                in_root = any(
                    resolved_target == root or resolved_target.startswith(root + os.sep)
                    for root in canonical_roots
                )
                if not in_root:
                    return Mode1Inspection(
                        False,
                        f"Directory boundary violation: 'cd {target_dir}' escapes allowed roots",
                        False,
                        (),
                    )
            if not allowlist_cfg.allow_cd:
                if non_addable_error is None:
                    non_addable_error = "Command 'cd' is disabled by policy"
                continue
            if cmd_name != clean_cmd_name and non_addable_error is None:
                non_addable_error = f"Quoted or escaped command name is forbidden: '{cmd_name}'"
        else:
            if cmd_name != clean_cmd_name:
                if non_addable_error is None:
                    non_addable_error = (
                        f"Quoted or escaped command name is forbidden: '{cmd_name}'"
                    )
            elif clean_cmd_name not in allowed_commands:
                if clean_cmd_name not in seen_missing:
                    seen_missing.add(clean_cmd_name)
                    missing_commands.append(clean_cmd_name)

    if grammar_error is not None:
        return Mode1Inspection(False, grammar_error, True, ())

    if non_addable_error is not None:
        return Mode1Inspection(False, non_addable_error, True, ())

    if missing_commands:
        if len(missing_commands) == 1:
            err = f"Command '{missing_commands[0]}' is not in the allowlist"
        else:
            joined = ", ".join(f"'{c}'" for c in missing_commands)
            err = f"Commands {joined} are not in the allowlist"
        return Mode1Inspection(False, err, True, tuple(missing_commands))

    return Mode1Inspection(True, None, False, ())


def validate_mode1_command(
    command_str: str,
    config: Config,
    cwd: str | None = None,
) -> Tuple[bool, str | None]:
    """Validates a shell command against Mode 1 AST and semantic policy rules.

    Returns:
        (True, None) if the command is allowed.
        (False, error_reason) if the command is rejected.
    """
    result = inspect_mode1_command(command_str, config, cwd=cwd)
    return result.allowed, result.error


SUDO_WRAPPER_COMMANDS = {
    "env",
    "command",
    "builtin",
    "exec",
    "nohup",
    "nice",
    "time",
    "setsid",
    "timeout",
    "stdbuf",
    "ionice",
    "chrt",
}


def _unquote_shell_token(token: str) -> str:
    """Strips quotes and backslash escapes from a shell token for privilege-escalation checks."""
    out: list[str] = []
    i = 0
    in_single = False
    in_double = False
    while i < len(token):
        ch = token[i]
        if ch == "\\" and not in_single and i + 1 < len(token):
            out.append(token[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_sudo_blocked(command: str) -> tuple[bool, str | None]:
    """AST-based check for privilege-escalation binaries across chains, quotes, and wrappers.

    Returns (is_blocked, reason).
    """
    if not command or not command.strip():
        return False, None

    tree = _PARSER.parse(command.encode("utf-8"))
    nodes = []
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        nodes.append(n)
        stack.extend(reversed(n.children))

    for node in nodes:
        if node.type != "command":
            continue
        cmd_name_node = node.child_by_field_name("name")
        if cmd_name_node is None:
            for c in node.children:
                if c.type == "command_name":
                    cmd_name_node = c
                    break
        if cmd_name_node is None:
            continue

        raw_name = cmd_name_node.text.decode("utf-8", errors="replace").strip()
        clean_name = _unquote_shell_token(raw_name)
        base = Path(clean_name).name

        if base in FORBIDDEN_COMMAND_NAMES:
            return True, f"Privilege escalation is blocked by configuration: '{raw_name}'"

        if base in SUDO_WRAPPER_COMMANDS:
            args = [
                _unquote_shell_token(c.text.decode("utf-8", errors="replace").strip())
                for c in node.children
                if c != cmd_name_node
                and c.type in ("word", "number", "string", "raw_string", "concatenation")
            ]
            blocked_w, reason_w = _inspect_wrapper_tokens(base, args)
            if blocked_w:
                return True, reason_w

    return False, None


_WRAPPER_OPTS_WITH_VALUE: dict[str, set[str]] = {
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P", "--default-signal", "--ignore-signal", "--block-signal"},
    "nice": {"-n", "--adjustment"},
    "exec": {"-a"},
    "timeout": {"-k", "--kill-after", "-s", "--signal"},
    "stdbuf": {"-i", "--input", "-o", "--output", "-e", "--error"},
    "ionice": {"-c", "--class", "-n", "--classdata", "-p", "-P", "-u"},
    "chrt": {"-p", "--pid"},
}
_WRAPPER_POSITIONAL_PRE_ARGS: dict[str, int] = {
    "timeout": 1,
    "chrt": 1,
}


def _inspect_wrapper_tokens(wrapper: str, args: list[str], depth: int = 0) -> tuple[bool, str | None]:
    """Steps through wrapper flags/options to identify the actual wrapped command without false positives."""
    if depth > 8:
        return False, None

    current_wrapper = wrapper
    skip_positional = _WRAPPER_POSITIONAL_PRE_ARGS.get(current_wrapper, 0)
    opts_with_val = _WRAPPER_OPTS_WITH_VALUE.get(current_wrapper, set())

    i = 0
    end_of_opts = False
    while i < len(args):
        arg = args[i]
        if not arg:
            i += 1
            continue

        if current_wrapper == "env" and not end_of_opts:
            split_payload: str | None = None
            if arg in ("-S", "--split-string") and i + 1 < len(args):
                split_payload = args[i + 1]
                i += 2
            elif arg.startswith("--split-string="):
                split_payload = arg.split("=", 1)[1]
                i += 1
            elif arg.startswith("-S") and len(arg) > 2:
                split_payload = arg[2:]
                i += 1
            if split_payload is not None:
                try:
                    split_tokens = shlex.split(split_payload)
                except ValueError:
                    split_tokens = split_payload.split()
                if split_tokens:
                    b_sub, r_sub = _inspect_wrapper_tokens("env", split_tokens, depth + 1)
                    if b_sub:
                        return True, r_sub
                continue

        if not end_of_opts and arg == "--":
            end_of_opts = True
            i += 1
            continue

        if not end_of_opts and arg.startswith("-"):
            if arg in opts_with_val:
                i += 2
            else:
                i += 1
            continue

        if current_wrapper == "env" and "=" in arg and not arg.startswith("/"):
            i += 1
            continue

        if skip_positional > 0:
            skip_positional -= 1
            i += 1
            continue

        wrapped_base = Path(arg).name
        if wrapped_base in FORBIDDEN_COMMAND_NAMES:
            return (
                True,
                f"Privilege escalation via wrapper '{current_wrapper}' is blocked by configuration: '{arg}'",
            )
        if wrapped_base in SUDO_WRAPPER_COMMANDS:
            current_wrapper = wrapped_base
            skip_positional = _WRAPPER_POSITIONAL_PRE_ARGS.get(current_wrapper, 0)
            opts_with_val = _WRAPPER_OPTS_WITH_VALUE.get(current_wrapper, set())
            end_of_opts = False
            i += 1
            continue

        break

    return False, None
