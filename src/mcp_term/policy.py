"""Mode 1 AST Policy Engine using tree-sitter-bash for fail-closed command validation."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Tuple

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

FORBIDDEN_COMMAND_NAMES = {"sudo", "su", "doas", "pkexec"}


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
    cleaned = _strip_quotes(path_str)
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

            forbidden_dirs = [
                os.path.realpath(str(Path.home() / ".config" / "mcp-term")),
                os.path.realpath(str(Path.home() / ".local" / "share" / "mcp-term")),
            ]
            for fdir in forbidden_dirs:
                if target_path == fdir or target_path.startswith(fdir + os.sep):
                    return True
        except (ValueError, OSError):
            pass

    return False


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
    cmd_bytes = command_str.encode("utf-8")
    if not command_str.strip():
        return False, "Empty command string"

    tree = _PARSER.parse(cmd_bytes)
    root = tree.root_node

    if root.has_error:
        return False, "Syntax error in command"

    effective_cwd = cwd or os.getcwd()
    allowlist_cfg = config.allowlist
    allowed_commands = set(allowlist_cfg.commands)

    # Allowed node types set
    allowed_node_types = set(SAFE_BASE_NODE_TYPES)
    if allowlist_cfg.allow_redirects:
        allowed_node_types.update(SAFE_REDIRECT_NODE_TYPES)

    # 1. Fail-closed grammar traversal: Walk all nodes
    all_nodes: list[tree_sitter.Node] = []
    stack = [root]
    while stack:
        curr = stack.pop()
        all_nodes.append(curr)
        for child in curr.children:
            stack.append(child)

    for node in all_nodes:
        if node.is_error or node.type == "ERROR":
            return False, "Syntax error in command"

        if node.type not in allowed_node_types:
            # Map specific dangerous constructs to descriptive error messages
            if "substitution" in node.type or node.type in ("$(", "`", "<(", ">("):
                return False, f"Command or process substitution is forbidden: '{node.type}'"
            if node.type in ("subshell", "compound_statement", "(", "{"):
                return False, f"Subshells and command groups are forbidden: '{node.type}'"
            if "expansion" in node.type or node.type in ("variable_name", "$", "${"):
                return False, f"Parameter and variable expansion is forbidden: '{node.type}'"
            if "assignment" in node.type:
                return False, f"Variable assignment is forbidden: '{node.type}'"
            if node.type == "&":
                return False, "Background execution is forbidden"
            if "redirect" in node.type or node.type in (">", ">>", "<", "<<", "<<<", "&>"):
                return False, "Redirection is forbidden by policy"
            return False, f"Disallowed syntax construct: '{node.type}'"

    # 2. Check every command node in the AST
    command_nodes = [n for n in all_nodes if n.type == "command"]
    if not command_nodes:
        return False, "No executable command found"

    for cmd_node in command_nodes:
        # Extract command name
        cmd_name_node = cmd_node.child_by_field_name("name")
        if not cmd_name_node:
            for child in cmd_node.children:
                if child.type == "command_name":
                    cmd_name_node = child
                    break

        if not cmd_name_node:
            return False, "Malformed command structure (missing command name)"

        cmd_name = cmd_name_node.text.decode("utf-8").strip()

        # Reject path invocations in command_name (any slash like /bin/rm or ./script)
        if "/" in cmd_name:
            return (
                False,
                f"Explicit path invocation in command name is forbidden: '{cmd_name}'",
            )

        # Check block_sudo
        if allowlist_cfg.block_sudo and cmd_name in FORBIDDEN_COMMAND_NAMES:
            return False, f"Privilege escalation command is forbidden: '{cmd_name}'"

        # Check allow_cd
        if cmd_name == "cd":
            if not allowlist_cfg.allow_cd:
                return False, "Command 'cd' is disabled by policy"
        else:
            if cmd_name not in allowed_commands:
                return False, f"Command '{cmd_name}' is not in the allowlist"

        # Check arguments for this command
        args: list[str] = []
        for child in cmd_node.children:
            if child != cmd_name_node and child.type in (
                "word",
                "string",
                "raw_string",
                "concatenation",
            ):
                args.append(child.text.decode("utf-8"))

        # Verify cd targets against allowed_roots
        if cmd_name == "cd":
            # cd takes at most one directory target (ignoring options like -L, -P if any)
            target_arg = None
            for arg in args:
                cleaned_arg = _strip_quotes(arg)
                if not cleaned_arg.startswith("-") or cleaned_arg == "--":
                    if cleaned_arg != "--":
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
                    return (
                        False,
                        f"Directory boundary violation: 'cd {target_dir}' escapes allowed roots",
                    )

    # 3. Path & Secret Guards across all words and strings in the entire command
    for node in all_nodes:
        if node.type in ("word", "string", "raw_string", "string_content"):
            text = node.text.decode("utf-8")
            if _is_path_forbidden(text, effective_cwd):
                return (
                    False,
                    f"Access referencing mcp-term configuration or secrets is forbidden: '{text}'",
                )

    return True, None
