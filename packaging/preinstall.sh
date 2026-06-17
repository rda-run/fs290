#!/bin/bash
# preinstall.sh — Creates the fs290 system user and group if they do not exist.
set -e

if ! getent group fs290 > /dev/null 2>&1; then
    groupadd --system fs290
fi

if ! getent passwd fs290 > /dev/null 2>&1; then
    useradd --system \
            --gid fs290 \
            --no-create-home \
            --shell /sbin/nologin \
            --comment "FS290 S3 Manager" \
            fs290
fi
