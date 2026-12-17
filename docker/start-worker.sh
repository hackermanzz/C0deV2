#!/bin/sh
set -eu
exec rq worker --url "${REDIS_URL:?Set the Redis connection URL.}" high medium low
