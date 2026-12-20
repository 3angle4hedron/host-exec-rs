#!/bin/sh
# Install host-exec: build the Rust bridge binary, install ~/.local/bin/host-exec,
# install the Lobotomy plugin (source: plugin/) and skill, write + enable the
# systemd --user service `host-exec.service` on 127.0.0.1:8786. Safe to run again.
#
# PREFIX overrides ~/.local; LOBOTOMY_PLUGIN_HOME overrides ~/.lobotomy; XDG_CONFIG_HOME
# overrides ~/.config; HOST_EXEC_SKILLS_DIR overrides ~/.agents/skills/engineering.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix=${PREFIX:-$HOME/.local}
lobotomy_home=${LOBOTOMY_PLUGIN_HOME:-$HOME/.lobotomy}
skills_dir=${HOST_EXEC_SKILLS_DIR:-$HOME/.agents/skills/engineering}
unit_dir=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
port=${HOST_EXEC_PORT:-8786}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$here/Cargo.toml" | head -n 1)

prebuilt() {
  [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || {
    echo "no prebuilt binary for $(uname -sm): install Rust (rustup.rs) and run again" >&2
    exit 1
  }
  command -v curl >/dev/null || { echo "missing: curl (or install Rust to build instead)" >&2; exit 1; }
  url="https://github.com/Lobotomy-Labs/host-exec-rs/releases/download/v$version"
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  curl -fsSL -o "$dir/host-exec-x86_64-linux" "$url/host-exec-v$version-x86_64-linux"
  curl -fsSL -o "$dir/SHA256SUMS.txt" "$url/SHA256SUMS.txt"
  (cd "$dir" && grep ' host-exec-v.*-x86_64-linux$' SHA256SUMS.txt | sha256sum -c -) >/dev/null || {
    echo "checksum mismatch: not installing" >&2
    exit 1
  }
  chmod 755 "$dir/host-exec-x86_64-linux"
  bin="$dir/host-exec-x86_64-linux"
}

if command -v cargo >/dev/null 2>&1; then
  if cargo build --release --locked --manifest-path "$here/Cargo.toml" --bin host-exec; then
    bin="$here/target/release/host-exec"
  elif [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] && command -v curl >/dev/null; then
    echo "the build failed: using the prebuilt binary of this version instead" >&2
    prebuilt
  else
    exit 1
  fi
else
  prebuilt
fi

echo "== install binary"
mkdir -p "$prefix/bin"
cp "$bin" "$prefix/bin/host-exec.new"
chmod 755 "$prefix/bin/host-exec.new"
mv -f "$prefix/bin/host-exec.new" "$prefix/bin/host-exec"
echo "   $prefix/bin/host-exec ($version)"

echo "== install Lobotomy plugin"
plugin_dst="$lobotomy_home/plugins/host-exec"
mkdir -p "$plugin_dst/dashboard"
cp "$here/plugin/plugin.yaml" "$plugin_dst/"
cp "$here/plugin/__init__.py" "$plugin_dst/"
cp "$here/plugin/host_exec.py" "$plugin_dst/"
cp "$here/plugin/dashboard/plugin_api.py" "$plugin_dst/dashboard/"
cp "$here/plugin/dashboard/manifest.json" "$plugin_dst/dashboard/"
echo "   $plugin_dst"

echo "== install skill"
mkdir -p "$skills_dir/host-exec"
cp "$here/skills/host-exec/SKILL.md" "$skills_dir/host-exec/SKILL.md"
echo "   $skills_dir/host-exec/SKILL.md"

if command -v lobotomy >/dev/null 2>&1; then
  lobotomy plugins enable host-exec >/dev/null 2>&1 || true
fi

echo "== systemd --user service"
mkdir -p "$unit_dir"
if [ "$prefix" = "$HOME/.local" ]; then
  exec_start="%h/.local/bin/host-exec serve --port $port"
else
  exec_start="$prefix/bin/host-exec serve --port $port"
fi
cat > "$unit_dir/host-exec.service" <<EOF
[Unit]
Description=host-exec bridge (token-gated loopback host commands on :$port)
After=network-online.target

[Service]
Type=simple
ExecStart=$exec_start
Restart=on-failure
RestartSec=2
NoNewPrivileges=true

[Install]
WantedBy=default.target
EOF
echo "   $unit_dir/host-exec.service"

if command -v systemctl >/dev/null 2>&1; then
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  systemctl --user enable host-exec.service >/dev/null 2>&1 || true
  systemctl --user restart host-exec.service >/dev/null 2>&1 || true
  if command -v curl >/dev/null 2>&1; then
    i=0
    while [ "$i" -lt 10 ]; do
      if curl -fsS "http://127.0.0.1:$port/health" >/dev/null 2>&1; then
        break
      fi
      i=$((i + 1))
      sleep 0.3
    done
    if curl -fsS "http://127.0.0.1:$port/health" >/dev/null 2>&1; then
      echo "   bridge healthy on http://127.0.0.1:$port/health"
    else
      echo "   bridge not responding yet: systemctl --user status host-exec.service" >&2
    fi
  fi
else
  echo "   systemctl not found: start $prefix/bin/host-exec serve --port $port manually" >&2
fi

echo
echo "host-exec installed."
echo "  Token (0600): ~/.config/lobotomy-hubs/host-exec.token (created on first serve)"
echo "  Allow file:   ~/.config/lobotomy-hubs/host-exec.allow (default deny, 7 commands)"
echo "  Health:       http://127.0.0.1:$port/health"
echo
echo "Next: ensure operator Lobotomy profiles stay on terminal.backend local; the docker"
echo "sandbox is for untrusted code only and reaches the host through host-exec call."
