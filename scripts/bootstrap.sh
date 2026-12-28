#!/usr/bin/env bash
# Palisade bootstrap for macOS and Linux.
# Finds Python 3.11 or newer (or downloads the pinned, hash-checked runtime the installers
# bundle), creates a virtualenv with hash-locked packages, downloads the pinned model
# server and models, then starts the stack. Re-running is safe; verified downloads are
# skipped.
#
#   bash scripts/bootstrap.sh                 set up, install, and start
#   bash scripts/bootstrap.sh --setup-only    set up the Python environment and stop
#   bash scripts/bootstrap.sh --tier large    extra arguments go to `palisade install`
set -euo pipefail
shopt -s inherit_errexit   # a failure inside $(...) must stop the script too
cd "$(dirname "$0")/.."

MIN_MAJOR=3 MIN_MINOR=11
SETUP_ONLY=0
if [ "${1:-}" = "--setup-only" ]; then SETUP_ONLY=1; shift; fi

new_enough() {   # new_enough PYTHON: true when it runs and is 3.11 or newer
  "$1" -c "import sys; sys.exit(0 if sys.version_info >= ($MIN_MAJOR, $MIN_MINOR) else 1)" 2>/dev/null
}

sha256_of() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# The installers' runtime, from packaging/inputs.yaml, so source and installed copies
# share one pinned and hash-checked Python.
pinned_runtime() {
  local key os arch base name want got dest=.runtime
  os="$(uname -s)"; arch="$(uname -m)"
  case "$os/$arch" in
    Darwin/arm64)  key=macos-arm64 ;;
    Darwin/x86_64) key=macos-x64 ;;
    Linux/x86_64)  key=linux-x64 ;;
    *) echo "No pinned Python runtime for $os/$arch. Install Python $MIN_MAJOR.$MIN_MINOR or newer and run again." >&2
       exit 1 ;;
  esac
  if [ -x "$dest/python/bin/python3" ] && new_enough "$dest/python/bin/python3"; then
    echo "$dest/python/bin/python3"; return
  fi
  base="$(awk -F'base_url: ' '/^  base_url: /{print $2; exit}' packaging/inputs.yaml)"
  name="$(awk -v k="    $key:" '$0==k{f=1;next} f&&/name:/{print $2; exit}' packaging/inputs.yaml)"
  want="$(awk -v k="    $key:" '$0==k{f=1;next} f&&/sha256:/{print $2; exit}' packaging/inputs.yaml)"
  if [ -z "$base" ] || [ -z "$name" ] || [ -z "${want:-}" ]; then
    echo "packaging/inputs.yaml has no Python runtime entry for $key" >&2; exit 1
  fi
  echo "downloading the pinned Python runtime ($name)" >&2
  mkdir -p "$dest"
  curl --proto '=https' --tlsv1.2 -fL --retry 3 -o "$dest/$name.part" "$base/$name" >&2
  got="$(sha256_of "$dest/$name.part")"
  if [ "$got" != "$want" ]; then
    mv "$dest/$name.part" "$dest/$name.rejected"
    echo "The Python runtime does not match the hash in packaging/inputs.yaml." >&2
    echo "  expected $want" >&2
    echo "  got      $got" >&2
    echo "Kept as $dest/$name.rejected for inspection. Nothing was installed." >&2
    exit 1
  fi
  rm -rf "$dest/python"
  tar -xzf "$dest/$name.part" -C "$dest" >&2
  rm -f "$dest/$name.part"
  echo "$dest/python/bin/python3"
}

PY=""
for c in "${PYTHON:-}" python3.14 python3.13 python3.12 python3.11 python3.15 python3; do
  if [ -n "$c" ] && command -v "$c" >/dev/null && new_enough "$c"; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
  echo "No Python $MIN_MAJOR.$MIN_MINOR or newer found on PATH (Apple's Command Line Tools ship 3.9)."
  PY="$(pinned_runtime)"
  if [ ! -x "$PY" ] || ! new_enough "$PY"; then
    echo "The pinned Python runtime could not be set up." >&2; exit 1
  fi
fi
echo "using $("$PY" -c 'import sys; print(sys.executable, sys.version.split()[0])')"

# A virtualenv made by an older Python cannot run Palisade 1.1. Keep it aside, untouched.
if [ -d .venv ] && ! new_enough .venv/bin/python; then
  old=".venv.old-$(date +%Y%m%d%H%M%S)"
  echo "the existing .venv uses an older Python; moving it to $old"
  mv .venv "$old"
fi
if [ ! -d .venv ]; then
  echo "creating virtualenv"
  "$PY" -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
# Exact versions with verified hashes; pip refuses any package that does not match.
python -m pip install --quiet --disable-pip-version-check --require-hashes -r requirements.lock

if [ "$SETUP_ONLY" = 1 ]; then
  echo "Python environment ready. Activate it with: source .venv/bin/activate"
  exit 0
fi
python -m palisade doctor || true
python -m palisade install "$@"
exec python -m palisade run
