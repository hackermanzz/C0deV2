#!/bin/sh
set -eu
: "${SECRET_KEY:?Set a stable CODEVISOR_SECRET_KEY.}"
if [ "${#SECRET_KEY}" -lt 32 ]; then
    printf '%s\n' 'Set CODEVISOR_SECRET_KEY to a stable, random value of at least 32 characters.' >&2
    exit 2
fi
exec gunicorn --bind 0.0.0.0:5000 --workers 2 --threads 2 \
    --worker-tmp-dir /tmp --timeout 90 --access-logfile - codevisor.web.app:app
