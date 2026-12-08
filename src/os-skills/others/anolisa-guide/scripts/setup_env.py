#!/usr/bin/env python3
"""
setup_env.py - 创建独立的 Python 虚拟环境并安装依赖

环境位置: ~/.cache/anolisa/.venv/
安装依赖: requests, beautifulsoup4, markdownify

使用方式:
    python3 setup_env.py                    # 创建虚拟环境
    python3 setup_env.py --check            # 检查环境状态
    python3 setup_env.py --force            # 强制重建

SKILL.md 指导:
    在执行 check_docs.py 前，AI 应先调用此脚本确保环境就绪
"""

import subprocess
import sys
import shutil
from pathlib import Path


# 用户缓存目录
USER_CACHE_DIR = Path.home() / ".cache" / "anolisa"

# 文档缓存目录
CACHE_DIR = USER_CACHE_DIR / "skills" / "anolisa-guide" / "reference"

# 虚拟环境目录
VENV_DIR = USER_CACHE_DIR / ".venv"

# 需要安装的依赖
DEPENDENCIES = ["requests", "beautifulsoup4", "markdownify"]

# 子进程超时配置（秒）
VENV_CREATE_TIMEOUT = 60
PIP_INSTALL_TIMEOUT = 120


def _remove_venv_path(path: Path) -> bool:
    """安全删除虚拟环境路径（不跟随符号链接）"""
    try:
        if path.is_symlink():
            path.unlink()
            return True
        if not path.exists():
            return True
        if not path.is_dir():
            path.unlink()
        else:
            shutil.rmtree(path)
        return True
    except OSError as e:
        print(f"[失败] 无法清理虚拟环境路径 {path}: {e}", file=sys.stderr)
        return False


def check_venv() -> bool:
    """检查虚拟环境是否存在且依赖已安装"""
    try:
        if not VENV_DIR.is_dir():
            return False

        venv_python = get_venv_python()
        if not venv_python.is_file():
            return False
    except OSError:
        return False

    # 尝试导入依赖
    try:
        result = subprocess.run(
            [str(venv_python), "-c",
             "import requests, bs4, markdownify"],
            capture_output=True,
            timeout=5
        )
        return result.returncode == 0
    except Exception:
        return False


def create_venv() -> bool:
    """创建虚拟环境"""
    try:
        if VENV_DIR.is_symlink() or (VENV_DIR.exists() and not VENV_DIR.is_dir()):
            print(f"[失败] 虚拟环境路径不是有效目录: {VENV_DIR}", file=sys.stderr)
            return False
        VENV_DIR.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(f"[失败] 无法准备虚拟环境目录 {VENV_DIR.parent}: {e}", file=sys.stderr)
        return False

    try:
        result = subprocess.run(
            [sys.executable, "-m", "venv", str(VENV_DIR)],
            capture_output=True,
            text=True,
            timeout=VENV_CREATE_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        print(
            f"[失败] 创建虚拟环境超时（>{VENV_CREATE_TIMEOUT}秒）",
            file=sys.stderr,
        )
        return False
    except OSError as e:
        print(f"[失败] 启动虚拟环境创建进程失败: {e}", file=sys.stderr)
        return False

    if result.returncode != 0:
        detail = (result.stderr or "").strip() or (result.stdout or "").strip()
        print(
            f"[失败] {detail or f'创建虚拟环境返回非零退出码 {result.returncode}'}",
            file=sys.stderr,
        )
        return False

    return True


def install_dependencies() -> bool:
    """安装依赖"""
    venv_python = get_venv_python()

    try:
        python_ready = venv_python.is_file()
    except OSError as e:
        print(f"[失败] 无法检查虚拟环境 Python {venv_python}: {e}", file=sys.stderr)
        return False

    if not python_ready:
        print(f"[失败] 虚拟环境 Python 不存在: {venv_python}", file=sys.stderr)
        return False

    try:
        result = subprocess.run(
            [
                str(venv_python),
                "-m",
                "pip",
                "install",
                "--quiet",
                "--disable-pip-version-check",
                *DEPENDENCIES,
            ],
            capture_output=True,
            text=True,
            timeout=PIP_INSTALL_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        print(
            f"[失败] 安装依赖超时（>{PIP_INSTALL_TIMEOUT}秒）",
            file=sys.stderr,
        )
        return False
    except OSError as e:
        print(f"[失败] 启动 pip 安装进程失败: {e}", file=sys.stderr)
        return False

    if result.returncode != 0:
        detail = (result.stderr or "").strip() or (result.stdout or "").strip()
        print(
            f"[失败] {detail or f'pip 安装返回非零退出码 {result.returncode}'}",
            file=sys.stderr,
        )
        return False

    return True


def get_venv_python() -> Path:
    """获取虚拟环境的 Python 路径"""
    return VENV_DIR / "bin" / "python"


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="创建虚拟环境")
    parser.add_argument("--check", action="store_true", help="仅检查状态")
    parser.add_argument("--force", action="store_true", help="强制重建")

    args = parser.parse_args(argv)

    # 仅检查
    if args.check:
        if check_venv():
            print(str(get_venv_python()))
            return 0
        print("NOT_READY")
        return 1

    # 强制重建
    if args.force and not _remove_venv_path(VENV_DIR):
        return 1

    # 检查是否已就绪
    if check_venv():
        print(f"[跳过] 虚拟环境已就绪: {get_venv_python()}")
        return 0

    try:
        existed_before = VENV_DIR.is_symlink() or VENV_DIR.exists()
    except OSError as e:
        print(f"[失败] 无法检查虚拟环境路径 {VENV_DIR}: {e}", file=sys.stderr)
        return 1

    # 创建虚拟环境
    print(f"[创建] {VENV_DIR}")
    if not create_venv():
        print("[失败] 创建虚拟环境失败", file=sys.stderr)
        if not existed_before:
            _remove_venv_path(VENV_DIR)
        return 1

    # 安装依赖
    print(f"[安装] {', '.join(DEPENDENCIES)}")
    if not install_dependencies():
        print("[失败] 安装依赖失败", file=sys.stderr)
        if not existed_before:
            _remove_venv_path(VENV_DIR)
        return 1

    # 输出 Python 路径供后续使用
    print(f"[完成] {get_venv_python()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
