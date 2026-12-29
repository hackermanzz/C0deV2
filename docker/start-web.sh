#!/bin/sh
set -eu
# The key signs the session cookies. A different key separates each browser from its saved projects,
# so keep the last key and use it when none is supplied.
key_file="${CODEVISOR_KEY_FILE:-/var/lib/codevisor-web/secret-key}"
if [ -z "${SECRET_KEY:-}" ]; then
    if [ -s "$key_file" ]; then
        SECRET_KEY="$(cat "$key_file")"
    else
        SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
    fi
fi
if [ "${#SECRET_KEY}" -lt 32 ]; then
    printf '%s\n' 'The session key must have at least 32 characters. Correct CODEVISOR_SECRET_KEY, or unset it.' >&2
    exit 2
fi
umask 077
printf '%s\n' "$SECRET_KEY" > "$key_file.pending"
mv "$key_file.pending" "$key_file"
export SECRET_KEY
exec gunicorn --bind 0.0.0.0:5000 --workers 2 --threads 2 \
    --worker-tmp-dir /tmp --timeout 90 --access-logfile - codevisor.web.app:app
