#!/usr/bin/env bash
set -euo pipefail

APP_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_ROOT="${EXPERIMENTAL_OSINT_DIR:-${APP_ROOT}/.experimental-tools}"
BOT_VENV="${VIRTUAL_ENV:-${APP_ROOT}/.venv}"
cd "$APP_ROOT"

# Install the existing bot environment exactly as before.
if [[ ! -x "${BOT_VENV}/bin/python" ]]; then
    python3 -m venv "$BOT_VENV"
fi
BOT_PYTHON="${BOT_VENV}/bin/python"
"$BOT_PYTHON" -m pip install --disable-pip-version-check -r requirements.txt

install_tool() {
    local name="$1"
    local package_spec="$2"
    local venv_path="${TOOLS_ROOT}/${name}"
    echo "Installing ${package_spec} into isolated environment ${venv_path}"
    "$BOT_PYTHON" -m venv "$venv_path"
    "${venv_path}/bin/python" -m pip install --disable-pip-version-check --no-cache-dir "$package_spec"
    "${venv_path}/bin/${name}" --help >/dev/null
}

install_tool sherlock "sherlock-project==0.16.2"
install_tool maigret "maigret==0.6.7"
install_tool holehe "holehe==1.61"
install_tool ghunt "ghunt==2.3.4"
install_tool h8mail "h8mail==2.5.6"

echo "All five optional tools are installed in isolated environments. Commands remain disabled until ENABLE_EXPERIMENTAL_OSINT_TESTS=1 is set."
