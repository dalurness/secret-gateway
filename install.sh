#!/bin/bash
set -euo pipefail

# secretgate install script
# Creates a dedicated system user, sets up directories, and installs systemd unit.

BINARY_PATH="${1:-./secretgate}"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/secretgate"
USER="secretgate"
GROUP="secretgate"

if [ "$(id -u)" -ne 0 ]; then
    echo "This script must be run as root" >&2
    exit 1
fi

if [ ! -f "$BINARY_PATH" ]; then
    echo "Binary not found: $BINARY_PATH" >&2
    echo "Usage: $0 [path-to-secretgate-binary]" >&2
    exit 1
fi

echo "Installing secretgate..."

# Create system user
if ! id "$USER" &>/dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$USER"
    echo "Created system user: $USER"
fi

# Install binary
install -m 0755 "$BINARY_PATH" "$INSTALL_DIR/secretgate"
echo "Installed binary to $INSTALL_DIR/secretgate"

# Create config directory
mkdir -p "$CONFIG_DIR"
chown "$USER:$GROUP" "$CONFIG_DIR"
chmod 0700 "$CONFIG_DIR"

# Create default config if it doesn't exist
if [ ! -f "$CONFIG_DIR/config.toml" ]; then
    cat > "$CONFIG_DIR/config.toml" <<'EOF'
[server]
proxy_addr  = "127.0.0.1:8080"
admin_addr  = "127.0.0.1:8081"
admin_token = ""
log_level   = "warn"

[[stores]]
name     = "secrets"
backend  = "local"
path     = "/etc/secretgate/secrets.enc"
key_path = "/etc/secretgate/key"
EOF
    chown "$USER:$GROUP" "$CONFIG_DIR/config.toml"
    chmod 0600 "$CONFIG_DIR/config.toml"
    echo "Created default config at $CONFIG_DIR/config.toml"
fi

# Generate encryption key if it doesn't exist
if [ ! -f "$CONFIG_DIR/key" ]; then
    "$INSTALL_DIR/secretgate" --config "$CONFIG_DIR/config.toml" version >/dev/null
    # Key will be auto-generated on first use, but ensure directory is ready
    echo "Key will be auto-generated on first secret write."
fi

# Install systemd unit
cat > /etc/systemd/system/secretgate.service <<EOF
[Unit]
Description=Agent Secret Gateway
After=network.target

[Service]
Type=simple
User=$USER
Group=$GROUP
ExecStart=$INSTALL_DIR/secretgate serve --config $CONFIG_DIR/config.toml
Restart=on-failure
RestartSec=5s

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$CONFIG_DIR
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
echo "Installed systemd unit: secretgate.service"

echo ""
echo "Installation complete!"
echo ""
echo "Next steps:"
echo "  1. Edit $CONFIG_DIR/config.toml (set admin_token, etc.)"
echo "  2. Start: systemctl start secretgate"
echo "  3. Enable on boot: systemctl enable secretgate"
echo "  4. Set a secret: secretgate set MY_KEY my-value --config $CONFIG_DIR/config.toml"
