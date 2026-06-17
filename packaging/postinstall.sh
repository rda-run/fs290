#!/bin/bash
# postinstall.sh — Enables and optionally starts the fs290 service.
set -e

# Create data directory.
mkdir -p /var/lib/fs290
chown fs290:fs290 /var/lib/fs290

# Reload systemd and enable the service.
systemctl daemon-reload
systemctl enable fs290.service

echo "FS290 installed. Edit /etc/fs290.yaml then run: systemctl start fs290"
