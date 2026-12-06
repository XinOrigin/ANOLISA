#!/usr/bin/env python3
"""
命令安全分类器 - 四层分类 + 统一规则引擎

分类层级（优先级从高到低）：
1. destructive → 直接拒绝，不进沙箱
2. dangerous   → 沙箱执行，禁止自动补权限
3. safe        → 沙箱执行，无需补权限
4. default     → 沙箱执行，可自动补最小权限

注：分类直接决定沙箱策略（safe→只读，dangerous/default→workspace-write），分类层同时控制是否允许扩权。

用法：
    python3 classify_command.py "git status"
    python3 classify_command.py --json "rm -rf /"
"""

import json
import posixpath
import re
import shlex
import sys
from pathlib import PurePath
from typing import Any, Dict, List, Optional, Tuple

from agent_sec_cli.sandbox.rules import (
    DANGEROUS_RULES,
    DESTRUCTIVE_RULES,
    PERMISSION_RULES,
    SAFE_COMMANDS,
    SAFE_COMMANDS_LINUX,
    SAFE_CONDITIONAL,
    SHELL_UNSAFE_OPERATORS,
)

# 取值 flag：后面一个 token 是它的值，不是子命令。
# 只列出可能出现在子命令之前、且确定需要单独取值的选项；
# --flag=value 和 -Cvalue 是单 token，仍按普通 flag 跳过。
_VALUE_FLAGS: Dict[str, frozenset] = {
    "git": frozenset(
        {
            "-C",
            "-c",
            "--git-dir",
            "--work-tree",
            "--namespace",
            "--super-prefix",
            "--config-env",
            "--attr-source",
        }
    ),
    "npm": frozenset(
        {
            "--registry",
            "--prefix",
            "--cache",
            "--userconfig",
            "--globalconfig",
            "--loglevel",
            "--proxy",
            "--https-proxy",
            "--tag",
            "--otp",
            "--scope",
            "--workspace",
            "-w",
            "--omit",
            "--include",
            "--install-strategy",
            "--save-prefix",
            "--location",
            "--before",
            "--node-version",
            "--audit-level",
        }
    ),
    "pip": frozenset(
        {
            "-i",
            "--index-url",
            "--extra-index-url",
            "--proxy",
            "--cache-dir",
            "-t",
            "--target",
            "--prefix",
            "--root",
            "--log",
            "--timeout",
            "--retries",
            "--trusted-host",
            "--cert",
            "--client-cert",
            "--python-version",
            "--platform",
            "--implementation",
            "--abi",
            "--src",
            "--upgrade-strategy",
            "--progress-bar",
            "--root-user-action",
            "--report",
            "--exists-action",
            "-C",
            "--config-settings",
            "--global-option",
            "--no-binary",
            "--only-binary",
        }
    ),
    "pip3": frozenset(
        {
            "-i",
            "--index-url",
            "--extra-index-url",
            "--proxy",
            "--cache-dir",
            "-t",
            "--target",
            "--prefix",
            "--root",
            "--log",
            "--timeout",
            "--retries",
            "--trusted-host",
            "--cert",
            "--client-cert",
            "--python-version",
            "--platform",
            "--implementation",
            "--abi",
            "--src",
            "--upgrade-strategy",
            "--progress-bar",
            "--root-user-action",
            "--report",
            "--exists-action",
            "-C",
            "--config-settings",
            "--global-option",
            "--no-binary",
            "--only-binary",
        }
    ),
    "docker": frozenset(
        {
            "-H",
            "--host",
            "-c",
            "--context",
            "--config",
            "-l",
            "--log-level",
            "--tlscacert",
            "--tlscert",
            "--tlskey",
        }
    ),
    "cargo": frozenset(
        {
            "--manifest-path",
            "--config",
            "-Z",
            "--target-dir",
            "--color",
            "-j",
            "--jobs",
            "-F",
            "--features",
            "--target",
            "--profile",
            "--message-format",
            "-p",
            "--package",
        }
    ),
    "go": frozenset({"-C"}),
    "gem": frozenset(
        {
            "--source",
            "-s",
            "--install-dir",
            "-i",
            "--bindir",
            "-n",
            "--platform",
            "--http-proxy",
            "-p",
            "--config-file",
            "--build-root",
            "--trust-policy",
        }
    ),
    "yarn": frozenset(
        {
            "--cwd",
            "--mutex",
            "--modules-folder",
            "--cache-folder",
            "--network-timeout",
            "--registry",
            "--network-concurrency",
            "--global-folder",
            "--link-folder",
            "--preferred-cache-folder",
            "--ignore-path",
            "--use-yarnrc",
        }
    ),
    "pnpm": frozenset(
        {
            "--filter",
            "-F",
            "--dir",
            "-C",
            "--registry",
            "--store-dir",
            "--reporter",
            "--config-dir",
            "--state-dir",
            "--global-dir",
            "--cache-dir",
        }
    ),
    "bundle": frozenset(
        {
            "--gemfile",
            "--path",
            "--jobs",
            "-j",
            "--retry",
            "--without",
            "--with",
            "--binstubs",
            "--shebang",
        }
    ),
}


_SUDO_SHORT_VALUE_FLAGS: frozenset[str] = frozenset(
    {"u", "g", "C", "p", "r", "t", "h", "U", "T", "D", "R", "a", "c"}
)

_SUDO_LONG_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--user",
        "--group",
        "--close-from",
        "--prompt",
        "--role",
        "--type",
        "--host",
        "--other-user",
        "--command-timeout",
        "--chdir",
        "--chroot",
        "--auth-type",
        "--login-class",
    }
)

_SHELL_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\|)\s*")
_SHELL_SPLIT_UNSAFE_RE = re.compile(r"\s*(?:&&|\|\||;|\||&|\n)\s*")
_MAX_SHELL_SUBST_DEPTH = 8


def _is_env_assignment(arg: str) -> bool:
    """判断 token 是否为前置环境变量赋值（NAME=value）。"""
    return (
        "=" in arg and not arg.startswith("=") and arg.split("=", 1)[0].isidentifier()
    )


def _strip_sudo_options(args: list[str]) -> tuple[list[str], bool]:
    """跳过 sudo 选项、取值参数与前置环境变量赋值，返回 (内部命令 token, 是否 shell 模式)。"""
    i = 0
    shell_mode = False
    while i < len(args):
        arg = args[i]
        if arg == "--":
            i += 1
            while i < len(args) and _is_env_assignment(args[i]):
                i += 1
            return args[i:], shell_mode
        if arg.startswith("--"):
            if arg in ("--shell", "--login"):
                shell_mode = True
            i += 2 if arg in _SUDO_LONG_VALUE_FLAGS else 1
            continue
        if arg.startswith("-") and len(arg) >= 2:
            takes_next = False
            for idx, ch in enumerate(arg[1:]):
                if ch in _SUDO_SHORT_VALUE_FLAGS:
                    takes_next = idx == len(arg) - 2
                    break
                if ch in ("s", "i"):
                    shell_mode = True
            i += 2 if takes_next else 1
            continue
        if _is_env_assignment(arg):
            i += 1
            continue
        return args[i:], shell_mode
    return [], shell_mode


def _normalize_target(target: str) -> str:
    """规范化目标路径（折叠重复前导斜杠、'.' 与 '..'）。"""
    if not target:
        return target
    normalized = posixpath.normpath(target)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def _find_command_subst_end(script: str, start: int) -> int:
    """查找 $( ... ) 命令替换对应的右括号下标（未闭合时返回 len(script)）。"""
    depth = 1
    in_quote: Optional[str] = None
    i = start
    n = len(script)
    while i < n:
        ch = script[i]
        if in_quote == "'":
            if ch == "'":
                in_quote = None
            i += 1
        elif in_quote == '"':
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_quote = None
            i += 1
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in ("'", '"'):
                in_quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return i
            i += 1
    return n


def _find_backtick_end(script: str, start: int) -> int:
    """查找反引号命令替换结束位置（未闭合时返回 len(script)）。"""
    i = start
    n = len(script)
    while i < n:
        ch = script[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "`":
            return i
        i += 1
    return n


def _skip_redirection_target(script: str, start: int) -> tuple[int, list[str]]:
    """跳过重定向操作符后的单个目标词（尊重引号），并提取其中的命令替换。"""
    i = start
    n = len(script)
    substs: list[str] = []
    while i < n and script[i] in (" ", "\t"):
        i += 1
    in_quote: Optional[str] = None
    while i < n:
        ch = script[i]
        if in_quote == "'":
            if ch == "'":
                in_quote = None
            i += 1
        elif in_quote == '"':
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_quote = None
                i += 1
                continue
            if ch == "$" and i + 1 < n and script[i + 1] == "(":
                end = _find_command_subst_end(script, i + 2)
                substs.append(script[i + 2 : end])
                i = end + 1 if end < n else n
                continue
            if ch == "`":
                end = _find_backtick_end(script, i + 1)
                substs.append(script[i + 1 : end])
                i = end + 1 if end < n else n
                continue
            i += 1
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in ("'", '"'):
                in_quote = ch
                i += 1
            elif ch == "$" and i + 1 < n and script[i + 1] == "(":
                end = _find_command_subst_end(script, i + 2)
                substs.append(script[i + 2 : end])
                i = end + 1 if end < n else n
            elif ch == "`":
                end = _find_backtick_end(script, i + 1)
                substs.append(script[i + 1 : end])
                i = end + 1 if end < n else n
            elif ch in (" ", "\t", ";", "&", "|", "(", ")", "\n", "<", ">"):
                break
            else:
                i += 1
    return i, substs


def _parse_heredoc_delimiter(script: str, start: int) -> tuple[str, bool, int]:
    """解析 heredoc 定界符，返回 (定界符文本, 是否含引号/转义, 下一个字符下标)。"""
    i = start
    n = len(script)
    while i < n and script[i] in (" ", "\t"):
        i += 1
    delim_chars: list[str] = []
    was_quoted = False
    in_quote: Optional[str] = None
    while i < n:
        ch = script[i]
        if in_quote == "'":
            if ch == "'":
                in_quote = None
            else:
                delim_chars.append(ch)
            i += 1
        elif in_quote == '"':
            if ch == "\\" and i + 1 < n:
                if script[i + 1] != "\n":
                    delim_chars.append(script[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = None
            else:
                delim_chars.append(ch)
            i += 1
        else:
            if ch == "\\" and i + 1 < n:
                was_quoted = True
                if script[i + 1] != "\n":
                    delim_chars.append(script[i + 1])
                i += 2
            elif ch in ("'", '"'):
                was_quoted = True
                in_quote = ch
                i += 1
            elif ch in (" ", "\t", ";", "&", "|", "(", ")", "\n", "<", ">"):
                break
            else:
                delim_chars.append(ch)
                i += 1
    return "".join(delim_chars), was_quoted, i


def _extract_heredoc_substitutions(body: str) -> list[str]:
    """从非引号 heredoc 正文中提取命令替换（$(...) 与反引号）。"""
    substs: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == "\\" and i + 1 < n and body[i + 1] in ("$", "`", "\\", "\n"):
            i += 2
            continue
        if ch == "$" and i + 1 < n and body[i + 1] == "(":
            end = _find_command_subst_end(body, i + 2)
            substs.append(body[i + 2 : end])
            i = end + 1 if end < n else n
            continue
        if ch == "`":
            end = _find_backtick_end(body, i + 1)
            substs.append(body[i + 1 : end])
            i = end + 1 if end < n else n
            continue
        i += 1
    return substs


def _split_shell_script_unsafe(script: str, depth: int = 0) -> list[list[str]]:
    """引号感知地拆分含重定向/子 shell/命令替换的 shell 脚本，供阻断层检查。"""
    if depth > _MAX_SHELL_SUBST_DEPTH:
        return []

    commands: list[list[str]] = []
    current_cmd: list[str] = []
    buf: list[str] = []
    has_token = False
    in_quote: Optional[str] = None
    quote_start = -1
    pending_heredocs: list[tuple[str, bool, bool]] = []

    def flush_token() -> None:
        nonlocal has_token
        if has_token or buf:
            current_cmd.append("".join(buf))
            buf.clear()
            has_token = False

    def flush_cmd() -> None:
        flush_token()
        if current_cmd:
            commands.append(list(current_cmd))
            current_cmd.clear()

    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if in_quote == "'":
            if ch == "'":
                in_quote = None
            else:
                buf.append(ch)
            i += 1
            continue

        if in_quote == '"':
            if ch == "\\" and i + 1 < n:
                buf.append(script[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = None
                i += 1
                continue
            if ch == "$" and i + 1 < n and script[i + 1] == "(":
                end = _find_command_subst_end(script, i + 2)
                commands.extend(
                    _split_shell_script_unsafe(script[i + 2 : end], depth + 1)
                )
                i = end + 1 if end < n else n
                continue
            if ch == "`":
                end = _find_backtick_end(script, i + 1)
                commands.extend(
                    _split_shell_script_unsafe(script[i + 1 : end], depth + 1)
                )
                i = end + 1 if end < n else n
                continue
            buf.append(ch)
            i += 1
            continue

        if ch in (" ", "\t"):
            flush_token()
            i += 1
        elif ch == "#" and not has_token and not buf:
            flush_cmd()
            while i < n and script[i] != "\n":
                i += 1
        elif ch in ("'", '"'):
            in_quote = ch
            quote_start = i
            has_token = True
            i += 1
        elif ch == "\\" and i + 1 < n:
            buf.append(script[i + 1])
            has_token = True
            i += 2
        elif ch == "$" and i + 1 < n and script[i + 1] == "(":
            end = _find_command_subst_end(script, i + 2)
            commands.extend(_split_shell_script_unsafe(script[i + 2 : end], depth + 1))
            i = end + 1 if end < n else n
        elif ch == "`":
            end = _find_backtick_end(script, i + 1)
            commands.extend(_split_shell_script_unsafe(script[i + 1 : end], depth + 1))
            i = end + 1 if end < n else n
        elif ch in (">", "<") or (ch == "&" and i + 1 < n and script[i + 1] == ">"):
            if buf and "".join(buf).isdigit():
                buf.clear()
                has_token = False
            else:
                flush_token()
            if script[i : i + 2] == "<<" and script[i : i + 3] != "<<<":
                i += 2
                strip_tabs = False
                if i < n and script[i] == "-":
                    strip_tabs = True
                    i += 1
                delim, was_quoted, i = _parse_heredoc_delimiter(script, i)
                if delim:
                    pending_heredocs.append((delim, strip_tabs, not was_quoted))
            else:
                if script[i : i + 3] in ("&>>", "<<<"):
                    i += 3
                elif script[i : i + 2] in ("&>", ">>", ">&", "<&"):
                    i += 2
                else:
                    i += 1
                i, substs = _skip_redirection_target(script, i)
                for sub in substs:
                    commands.extend(_split_shell_script_unsafe(sub, depth + 1))
        elif ch in (";", "\n", "|", "&", "(", ")"):
            flush_cmd()
            if script[i : i + 2] in ("&&", "||"):
                i += 2
            else:
                i += 1
            if ch == "\n" and pending_heredocs:
                for delim, strip_tabs, expand_body in pending_heredocs:
                    body_lines: list[str] = []
                    while i < n:
                        line_end = script.find("\n", i)
                        if line_end == -1:
                            raw_line = script[i:]
                            i = n
                        else:
                            raw_line = script[i:line_end]
                            i = line_end + 1
                        candidate = raw_line.lstrip("\t") if strip_tabs else raw_line
                        if candidate == delim:
                            break
                        body_lines.append(raw_line)
                    if expand_body and body_lines:
                        body = "\n".join(body_lines)
                        for sub in _extract_heredoc_substitutions(body):
                            commands.extend(_split_shell_script_unsafe(sub, depth + 1))
                pending_heredocs.clear()
        else:
            buf.append(ch)
            has_token = True
            i += 1

    flush_cmd()

    # 未闭合引号兜底：按分隔符拆解未闭合尾部，防止通过未闭合引号隐藏后续命令
    if in_quote is not None and quote_start >= 0:
        for seg in _SHELL_SPLIT_UNSAFE_RE.split(script[quote_start + 1 :]):
            tokens = seg.strip().split()
            if tokens:
                commands.append(tokens)

    return commands


def _extract_subcommand(cmd: str, args: List[str]) -> Optional[str]:
    """返回第一个子命令参数，跳过取值 flag 的值。"""
    value_flags = _VALUE_FLAGS.get(cmd, frozenset())
    skip_value = False
    for arg in args:
        if skip_value:
            skip_value = False
            continue
        if arg.startswith("-"):
            skip_value = arg in value_flags
            continue
        return arg
    return None


class RuleEngine:
    """统一规则匹配引擎 - 支持 rules.py 中所有 Match Schema 字段"""

    @staticmethod
    def match_rule(rule: dict, parts: List[str], full_cmd: str) -> Tuple[bool, str]:
        """
        检查命令是否匹配规则。
        返回 (matched, reason)
        """
        if not parts:
            return False, ""

        cmd = PurePath(parts[0]).name
        args = parts[1:]
        reason = rule.get("reason", "")

        # OS 限制
        if "os" in rule and sys.platform != rule["os"]:
            return False, ""

        # --- 主匹配条件（互斥） ---

        # pattern: 全命令字面子串匹配
        if "pattern" in rule:
            return (True, reason) if rule["pattern"] in full_cmd else (False, "")

        # command_prefix: 前缀匹配（mkfs.ext4 等）
        if "command_prefix" in rule:
            return (
                (True, reason)
                if cmd.startswith(rule["command_prefix"])
                else (False, "")
            )

        # command: 精确匹配可执行文件名
        if "command" in rule:
            if cmd != rule["command"]:
                return False, ""
        else:
            return False, ""

        # --- 附加条件（AND 逻辑，全部满足才命中） ---

        # recursive: sudo 等递归检查子命令
        if rule.get("recursive") and len(parts) > 1:
            return True, reason

        # first_arg_in: 第一个参数须在列表中
        if "first_arg_in" in rule:
            if not args or args[0] not in rule["first_arg_in"]:
                return False, ""

        # flags: 含这些 flag 才命中（OR 逻辑）
        if "flags" in rule:
            if not any(arg in rule["flags"] for arg in args):
                return False, ""

        # subcommands: 子命令匹配（第一个非 flag 参数，跳过取值 flag 的值）
        if "subcommands" in rule:
            subcmd = _extract_subcommand(cmd, args)
            if subcmd not in rule["subcommands"]:
                return False, ""

        # target_in: 位置参数在此列表中
        if "target_in" in rule:
            targets = [_normalize_target(a) for a in args if not a.startswith("-")]
            if not any(
                t == d or t.startswith(d + "/")
                for t in targets
                for d in rule["target_in"]
            ):
                return False, ""

        # args_contain: 参数含这些子串（OR 逻辑）
        if "args_contain" in rule:
            found = False
            for pat in rule["args_contain"]:
                if " " in pat:
                    if all(t in args for t in pat.split()):
                        found = True
                        break
                else:
                    if any(pat in arg for arg in args):
                        found = True
                        break
            if not found:
                return False, ""

        return True, reason


class CommandClassifier:
    def __init__(self) -> None:
        self.engine = RuleEngine()

    @staticmethod
    def _parse_command(command: str) -> List[str]:
        try:
            return shlex.split(command)
        except ValueError:
            return command.split()

    @staticmethod
    def _extract_shell_commands(
        parts: List[str], *, allow_unsafe_operators: bool = False
    ) -> Optional[List[List[str]]]:
        """从 bash -c "..." 形式提取内部命令"""
        if len(parts) < 3:
            return None

        cmd = PurePath(parts[0]).name
        if cmd not in ("bash", "sh", "zsh") or parts[1] not in ("-c", "-lc"):
            return None

        script = parts[2]
        if not allow_unsafe_operators:
            if any(op in script for op in SHELL_UNSAFE_OPERATORS):
                return None
            result = []
            for s in _SHELL_SPLIT_RE.split(script):
                s = s.strip()
                if s:
                    try:
                        result.append(shlex.split(s))
                    except ValueError:
                        return None
            return result or None

        return _split_shell_script_unsafe(script) or None

    def _check_rules(
        self, rules: List[dict], parts: List[str], full_cmd: str
    ) -> Tuple[bool, str]:
        """检查命令是否匹配规则列表"""
        for rule in rules:
            matched, reason = self.engine.match_rule(rule, parts, full_cmd)
            if matched:
                return True, reason
        return False, ""

    def _check_with_shell_wrapper(
        self,
        rules: List[dict],
        parts: List[str],
        full_cmd: str,
        *,
        allow_unsafe_operators: bool = False,
    ) -> Tuple[bool, str]:
        """检查命令（含 shell wrapper 递归，任一子命令匹配即可）"""
        matched, reason = self._check_rules(rules, parts, full_cmd)
        if matched:
            return True, reason
        all_commands = self._extract_shell_commands(
            parts, allow_unsafe_operators=allow_unsafe_operators
        )
        if all_commands:
            for cmd in all_commands:
                m, r = self._check_rules(rules, cmd, " ".join(cmd))
                if m:
                    return True, r
        return False, ""

    # --- 四层检测 ---

    def _is_destructive(self, parts: List[str], full_cmd: str) -> Tuple[bool, str]:
        """检查是否为毁灭性命令（含 sudo 与 shell wrapper 递归）"""
        if parts and PurePath(parts[0]).name == "sudo" and len(parts) > 1:
            inner, shell_mode = _strip_sudo_options(parts[1:])
            if inner:
                if shell_mode:
                    shell_cmd = ["sh", "-c", " ".join(inner)]
                    ok, reason = self._is_destructive(shell_cmd, " ".join(shell_cmd))
                else:
                    ok, reason = self._is_destructive(inner, " ".join(inner))
                if ok:
                    return True, f"sudo 提权 + {reason}"
        matched, reason = self._check_rules(DESTRUCTIVE_RULES, parts, full_cmd)
        if matched:
            return True, reason
        all_commands = self._extract_shell_commands(parts, allow_unsafe_operators=True)
        if all_commands:
            for cmd in all_commands:
                ok, reason = self._is_destructive(cmd, " ".join(cmd))
                if ok:
                    return True, reason
        return False, ""

    def _is_dangerous(self, parts: List[str], full_cmd: str) -> Tuple[bool, str]:
        """检查是否为危险命令"""
        # sudo 递归：所有 sudo 子命令视为 dangerous（destructive 层已优先检查）
        if parts and PurePath(parts[0]).name == "sudo" and len(parts) > 1:
            return True, f"sudo 提权执行: {' '.join(parts[1:])}"
        return self._check_with_shell_wrapper(
            DANGEROUS_RULES, parts, full_cmd, allow_unsafe_operators=True
        )

    @staticmethod
    def _is_safe_command(parts: List[str]) -> Tuple[bool, str]:
        """单条命令安全检查（frozenset + 条件规则 + 特殊处理）"""
        if not parts:
            return False, ""
        cmd = PurePath(parts[0]).name
        args = parts[1:]

        # 1. 无条件安全命令
        if cmd in SAFE_COMMANDS:
            return True, f"安全命令: {cmd}"
        if sys.platform == "linux" and cmd in SAFE_COMMANDS_LINUX:
            return True, f"安全命令(Linux): {cmd}"

        # 2. 条件安全命令（deny_args / deny_arg_prefixes 检查）
        for rule in SAFE_CONDITIONAL:
            if cmd != rule["command"]:
                continue
            deny_args = rule.get("deny_args", [])
            deny_prefixes = rule.get("deny_arg_prefixes", [])
            for arg in args:
                # 精确匹配
                if arg in deny_args:
                    return False, ""
                # = 结尾做前缀匹配（--output= 匹配 --output=file.txt）
                if any(arg.startswith(d) for d in deny_args if d.endswith("=")):
                    return False, ""
                # 前缀匹配（-o 匹配 -ofile.txt）
                if any(arg.startswith(p) and len(arg) > len(p) for p in deny_prefixes):
                    return False, ""
            return True, rule.get("reason", f"条件安全: {cmd}")

        # 3. git 特殊处理：非危险 / 非网络子命令视为安全
        if cmd == "git":
            subcmd = _extract_subcommand(cmd, args)
            dangerous_subcmds = {"clean"}
            network_subcmds = {"clone", "fetch", "pull", "push"}
            if subcmd is None or (
                subcmd not in dangerous_subcmds and subcmd not in network_subcmds
            ):
                return True, f"安全 git 操作: git {subcmd or ''}"
            return False, ""

        # 4. sed 特殊处理：无 -i 时为只读
        if cmd == "sed":
            if not any(a == "-i" or a.startswith("-i") for a in args):
                return True, "sed 只读模式"
            return False, ""

        return False, ""

    def _is_safe(self, parts: List[str], full_cmd: str) -> Tuple[bool, str]:
        """安全命令检测（含 shell wrapper 递归，所有子命令须安全）"""
        normalized = ["bash" if p == "zsh" else p for p in parts]
        ok, reason = self._is_safe_command(normalized)
        if ok:
            return True, reason
        # shell wrapper 递归：bash -c "cmd1 && cmd2" 所有子命令都安全才算安全
        all_commands = self._extract_shell_commands(normalized)
        if all_commands:
            for cmd in all_commands:
                m, _ = self._is_safe_command(cmd)
                if not m:
                    return False, ""
            return True, "shell 中所有命令都是安全的"
        return False, ""

    # --- 额外权限 ---

    @staticmethod
    def _convert_grant(grant: Optional[dict]) -> Optional[dict]:
        """将 rules.py 的 grant 格式转为 additional_permissions 格式"""
        if not grant:
            return None
        result = {}
        if grant.get("network"):
            result["network"] = {"enabled": True}
        if grant.get("write_paths"):
            result.setdefault("file_system", {})["write"] = grant["write_paths"]
        return result or None

    def _get_additional_permissions(self, parts: List[str]) -> Optional[dict]:
        """从 PERMISSION_RULES 查找匹配的额外权限（优先匹配更具体的规则）"""
        if not parts:
            return None
        cmd = PurePath(parts[0]).name
        args = parts[1:]

        for rule in PERMISSION_RULES:
            if rule.get("command") != cmd:
                continue
            # 子命令匹配（跳过取值 flag 的值）
            if "subcommands" in rule:
                subcmd = _extract_subcommand(cmd, args)
                if subcmd not in rule["subcommands"]:
                    continue
            # args_contain 匹配（参数须包含指定值）
            if "args_contain" in rule:
                if not any(pat in args for pat in rule["args_contain"]):
                    continue
            return self._convert_grant(rule.get("grant"))
        return None

    # --- 主入口 ---

    def classify(self, command: str) -> Dict[str, Any]:
        """分类命令，返回四层分类结果 + 基础策略 + 额外权限。"""
        parts = self._parse_command(command)

        ok, reason = self._is_destructive(parts, command)
        if ok:
            return {
                "decision": "destructive",
                "reason": reason,
                "command": command,
                "additional_permissions": None,
            }

        ok, reason = self._is_dangerous(parts, command)
        if ok:
            return {
                "decision": "dangerous",
                "reason": reason,
                "command": command,
                "additional_permissions": None,  # dangerous 禁止自动补权限
            }

        ok, reason = self._is_safe(parts, command)
        if ok:
            return {
                "decision": "safe",
                "reason": reason,
                "command": command,
                "additional_permissions": None,  # safe 不需要补权限
            }

        # default: 唯一允许自动补权限的类别
        return {
            "decision": "default",
            "reason": "未匹配已知分类，使用默认沙箱策略",
            "command": command,
            "additional_permissions": self._get_additional_permissions(parts),
        }


def main():
    import argparse

    parser = argparse.ArgumentParser(description="命令安全分类器（四层分类）")
    parser.add_argument("command", help="要分类的命令")
    parser.add_argument("--json", action="store_true", help="输出 JSON 格式")
    args = parser.parse_args()

    result = CommandClassifier().classify(args.command)

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"命令: {args.command}")
        print(f"分类: {result['decision']}")
        print(f"原因: {result['reason']}")
        if result["additional_permissions"]:
            print(
                f"额外权限: {json.dumps(result['additional_permissions'], ensure_ascii=False)}"
            )


if __name__ == "__main__":
    main()
