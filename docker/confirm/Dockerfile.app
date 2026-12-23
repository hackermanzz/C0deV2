ARG PHP=8.2
FROM php:${PHP}-apache
# Image for standalone PHP applications. Build time is the only time it has network access.
# mbstring is built into the official images. The build packages are removed again.
# The images have no php.ini. output_buffering=4096 is the value of both sample files that PHP supplies.
# PHP 7.4 images are Debian bullseye, whose packages are now only on archive.debian.org.
RUN set -eu; \
    saved="$(apt-mark showmanual)"; \
    if grep -q '^VERSION_CODENAME=bullseye$' /etc/os-release; then \
        printf 'deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n' \
            > /etc/apt/sources.list; \
        printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/99cvm-archive; \
    fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends libfreetype-dev libjpeg-dev libpng-dev; \
    docker-php-ext-configure gd --with-freetype --with-jpeg; \
    docker-php-ext-install -j"$(nproc)" gd mysqli pdo_mysql; \
    apt-mark auto '.*' > /dev/null; \
    apt-mark manual $saved; \
    ldd "$(php -r 'echo ini_get("extension_dir");')"/*.so \
        | awk '/=>/ { so = $(NF-1); if (index(so, "/usr/local/") == 1) { next }; gsub("^/(usr/)?", "", so); printf "*%s\n", so }' \
        | sort -u | xargs -r dpkg-query --search | cut -d: -f1 | sort -u | xargs -r apt-mark manual > /dev/null; \
    apt-get purge -y --auto-remove -o APT::AutoRemove::RecommendsImportant=false; \
    rm -rf /var/lib/apt/lists/*; \
    a2enmod rewrite; \
    printf 'mysqli.default_socket=/run/mysqld/mysqld.sock\npdo_mysql.default_socket=/run/mysqld/mysqld.sock\nmemory_limit=512M\noutput_buffering=4096\n' \
        > /usr/local/etc/php/conf.d/zz-cvm.ini; \
    php -r 'foreach (["gd", "mbstring", "mysqli", "pdo_mysql"] as $name) { extension_loaded($name) || exit(1); }'
# Records each PHP fatal error for the test, also when the page hides errors. Only the first line of the message is
# kept, because the stack trace can show passwords.
COPY <<'EOF' /usr/local/share/cvm/fatal.php
<?php
register_shutdown_function(static function () {
    $error = error_get_last();
    if ($error !== null && $error['type'] & (E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR | E_RECOVERABLE_ERROR)) {
        error_log(strtok($error['message'], "\n") . " in {$error['file']}:{$error['line']}\n", 3, '/tmp/cvm-php-errors.log');
    }
});
EOF
RUN printf 'auto_prepend_file=/usr/local/share/cvm/fatal.php\n' >> /usr/local/etc/php/conf.d/zz-cvm.ini
