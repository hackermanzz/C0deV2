#!/bin/sh
set -eu
redis-server --bind 127.0.0.1 --daemonize yes --save '' --appendonly no --dir /tmp --logfile /tmp/codevisor-redis.log
rq worker-pool high medium low -n 3 &
exec python -m codevisor.web.app
