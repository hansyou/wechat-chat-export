#!/usr/bin/env bash
# 用 uv 在 skill 目录内管理 Python 环境（pyproject.toml + uv.lock）。
# 策略：系统已有 uv 就直接用；没有则把 uv 下载到 skill 目录 .tools/，
# 不修改系统环境（不动 PATH、不装系统包），除非用户另行说明。
# 用法: setup.sh [--with-tests]
set -euo pipefail

with_tests=0
for arg in "$@"; do
    case "$arg" in
        --with-tests|-WithTests) with_tests=1 ;;
        *) echo "未知参数: $arg" >&2; exit 2 ;;
    esac
done

task_skill_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
task_environment="$task_skill_root/.venv"
check='import sys, sqlite3; assert sys.version_info >= (3, 11), "Python 3.11+ required"; assert hasattr(sqlite3.Connection, "deserialize"), "sqlite3.deserialize required"'

find_uv() {
    if command -v uv >/dev/null 2>&1; then
        command -v uv
        return
    fi
    local local_uv="$task_skill_root/.tools/uv"
    if [ ! -x "$local_uv" ]; then
        mkdir -p "$task_skill_root/.tools"
        echo "系统未检测到 uv，下载到 $task_skill_root/.tools（不改动系统环境）……" >&2
        curl -fsSL https://astral.sh/uv/install.sh \
            | env UV_INSTALL_DIR="$task_skill_root/.tools" sh >/dev/null
    fi
    echo "$local_uv"
}

uv_bin="$(find_uv)"

# 现存环境的解释器不满足要求时交给 uv 重建
if [ ! -x "$task_environment/bin/python" ] \
        || ! "$task_environment/bin/python" -c "$check" 2>/dev/null; then
    rm -rf "$task_environment"
fi

if [ "$with_tests" -eq 1 ]; then
    "$uv_bin" sync --project "$task_skill_root"
else
    "$uv_bin" sync --project "$task_skill_root" --no-dev
fi

"$task_environment/bin/python" -c "$check"

if [ "$with_tests" -eq 1 ]; then
    (cd "$task_skill_root" && "$task_environment/bin/python" -m pytest tests -q)
fi

echo "环境就绪: $task_environment/bin/python"
