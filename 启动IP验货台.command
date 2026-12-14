#!/bin/bash
set -e
cd "$(dirname "$0")"

if ! .venv/bin/python -c 'import fastapi, uvicorn, httpx, bs4, playwright, openpyxl' 2>/dev/null; then
  echo "正在准备 ipgo 的 Python 环境…"
  if command -v uv >/dev/null 2>&1; then
    auditor_uv="$(command -v uv)"
  elif [ -x "$HOME/.local/bin/uv" ]; then
    auditor_uv="$HOME/.local/bin/uv"
  else
    auditor_uv=""
  fi
  if [ -n "$auditor_uv" ]; then
    [ -x .venv/bin/python ] || "$auditor_uv" venv .venv
    "$auditor_uv" pip install --python .venv/bin/python fastapi uvicorn httpx beautifulsoup4 playwright openpyxl
  else
    [ -x .venv/bin/python ] || python3 -m venv .venv
    .venv/bin/python -m pip install fastapi uvicorn httpx beautifulsoup4 playwright openpyxl
  fi
  if [ ! -x '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' ] &&
      ! .venv/bin/python -m playwright install chromium --only-shell; then
    echo "Chromium 安装未完成，仍可查询公开页面和补录 Ping0。"
  fi
fi

exec .venv/bin/python matrix_ip_auditor.py --open
