#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive
snapshot=20261209T000000Z
sed -i \
    -e "s|URIs: http://deb.debian.org/debian$|URIs: https://snapshot.debian.org/archive/debian/$snapshot/|" \
    -e "s|URIs: http://deb.debian.org/debian-security$|URIs: https://snapshot.debian.org/archive/debian-security/$snapshot/|" \
    -e '/^Check-Valid-Until: no$/d' \
    -e '/^URIs:/a Check-Valid-Until: no' /etc/apt/sources.list.d/debian.sources
apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update

case "${1:-all}" in
    build)
        apt-get install -y --no-install-recommends ca-certificates git build-essential autoconf php8.2-cli php8.2-dev
        ;;
    worker)
        apt-get install -y --no-install-recommends php8.2-cli graphviz
        rm -rf /var/lib/apt/lists/*
        exit 0
        ;;
    redis)
        apt-get install -y --no-install-recommends redis-server
        rm -rf /var/lib/apt/lists/*
        exit 0
        ;;
    model)
        apt-get install -y --no-install-recommends libgomp1
        rm -rf /var/lib/apt/lists/*
        exit 0
        ;;
    all)
        apt-get install -y --no-install-recommends ca-certificates git build-essential autoconf php8.2-cli php8.2-dev graphviz redis-server
        ;;
    *) printf '%s\n' 'Unknown native tool installation target.' >&2; exit 2 ;;
esac

git init -q /tmp/vld
git -C /tmp/vld fetch --depth 1 https://github.com/derickr/vld.git 2fdbd878ff83c7181910e7789d4a6ffcb68fb254
git -C /tmp/vld checkout -q FETCH_HEAD
cd /tmp/vld
phpize
./configure
make -j2
make install
echo 'extension=vld.so' > /etc/php/8.2/cli/conf.d/30-vld.ini
php --ri vld > /dev/null
cd /
rm -rf /tmp/vld /var/lib/apt/lists/*
