#!/bin/sh
set -eu
engine=${0##*/}
case "$engine" in
    dot|neato) exec /usr/bin/timeout --kill-after=5s 120s "/usr/bin/$engine" "$@" ;;
    *) exit 2 ;;
esac
