"""Version resolution and image preparation for dynamic confirmation (stdlib only).

Builds and pulls happen here, before any sandbox exists: the sandbox itself has no network.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile

from codevisor.sandbox.confirm_protocol import PHP_CHOICES

SANDBOX_DIR = os.path.dirname(os.path.abspath(__file__))
DOCKER_DIR = os.path.join(os.path.dirname(os.path.dirname(SANDBOX_DIR)), "docker", "confirm")
WP_DOCKERFILE = os.path.join(DOCKER_DIR, "Dockerfile.wp")
RUNNER_DOCKERFILE = os.path.join(DOCKER_DIR, "Dockerfile.runner")
APP_DOCKERFILE = os.path.join(DOCKER_DIR, "Dockerfile.app")
NEWEST_LINE = "7.2"
RECOMMENDED_PHP = "8.3"
MARIADB_IMAGE = "mariadb:11.4"


def _runner_tag():
    """The runner image is tagged by its script's and Dockerfile's content, so a changed runner is rebuilt."""
    digest = hashlib.sha256()
    try:
        for path in (os.path.join(SANDBOX_DIR, "confirm_runner.py"), RUNNER_DOCKERFILE):
            with open(path, "rb") as handle:
                digest.update(handle.read())
    except OSError:
        return "codevisor-confirm-runner:local"
    return "codevisor-confirm-runner:" + digest.hexdigest()[:12]


RUNNER_TAG = _runner_tag()
WP_TAG = "codevisor-confirm-wp:%s-php%s"

PHP_VERSIONS = ("5.6", "7.0", "7.1", "7.2", "7.3", "7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5", "8.6")
# make.wordpress.org compatibility table (Dec 2026): line -> (lowest, highest) supported PHP.
PHP_RANGES = {
    "7.2": ("7.4", "8.6"), "7.1": ("7.4", "8.5"), "7.0": ("7.4", "8.5"), "6.9": ("7.2", "8.5"),
    "6.8": ("7.2", "8.4"), "6.7": ("7.2", "8.4"), "6.6": ("7.2", "8.3"), "6.5": ("7.0", "8.3"),
    "6.4": ("7.0", "8.3"), "6.3": ("7.0", "8.2"), "6.2": ("5.6", "8.2"), "6.1": ("5.6", "8.2"),
    "6.0": ("5.6", "8.1"), "5.9": ("5.6", "8.1"), "5.8": ("5.6", "8.0"), "5.7": ("5.6", "8.0"),
    "5.6": ("5.6", "8.0"),
}


def _key(version):
    return tuple(int(part) for part in version.split("."))


LINES = tuple(sorted(PHP_RANGES, key=_key))


def parse_line(text):
    """major.minor from a header value such as `6.8.1`, `6.8` or `6.8-beta`; None when absent or unreadable."""
    match = re.match(r"\s*(\d{1,2})\.(\d{1,2})", text or "")
    return "%s.%s" % (int(match.group(1)), int(match.group(2))) if match else None


def php_for(line, requires_php=None):
    """PHP version for a WordPress line under the owner's rule, or None when none fits."""
    low, high = PHP_RANGES[line]
    supported = [version for version in PHP_VERSIONS if _key(low) <= _key(version) <= _key(high)]
    required = parse_line(requires_php)
    allowed = [version for version in supported if required is None or _key(version) >= _key(required)]
    if not allowed:
        return None
    if RECOMMENDED_PHP in allowed:
        return RECOMMENDED_PHP
    if RECOMMENDED_PHP not in supported:
        return allowed[-1]
    return allowed[0]


def candidates(headers, php=None):
    """(wp_line, php) pairs in preference order. Empty list: unsupported.

    With `php` (one of PHP_CHOICES) every pair uses that version: the plugin's WordPress range, newest first from
    its target, then newer lines. The plugin's Requires PHP is not applied to a version someone chose. Older PHP
    means an older WordPress: the official images stopped publishing 7.4 after WordPress 6.1 and 8.0 after 6.4.
    """
    tested = parse_line(headers.get("tested_up_to"))
    minimum = parse_line(headers.get("requires_wp"))
    target = tested or NEWEST_LINE
    floor = minimum or LINES[0]
    if _key(floor) > _key(NEWEST_LINE):
        return []
    # The highest supported line not newer than the target, clamped upwards to the plugin's minimum.
    chosen = [line for line in LINES if _key(line) <= _key(target)]
    start = chosen[-1] if chosen else LINES[0]
    if _key(start) < _key(floor):
        start = next(line for line in LINES if _key(line) >= _key(floor))
    if php is not None:
        if php not in PHP_CHOICES:
            return []
        fitting = [line for line in LINES if _key(line) >= _key(floor) and php_fits(line, php)]
        older = [line for line in reversed(fitting) if _key(line) <= _key(start)]
        newer = [line for line in fitting if _key(line) > _key(start)]
        return [(line, php) for line in older + newer]
    result, requires_php = [], headers.get("requires_php")
    for line in reversed([line for line in LINES if _key(floor) <= _key(line) <= _key(start)]):
        preferred = php_for(line, requires_php)
        if preferred is None:
            continue
        low, high = PHP_RANGES[line]
        others = [version for version in PHP_VERSIONS if _key(low) <= _key(version) <= _key(high)
                  and (parse_line(requires_php) is None or _key(version) >= _key(parse_line(requires_php)))
                  and version != preferred]
        others.sort(key=lambda version: (abs(PHP_VERSIONS.index(version) - PHP_VERSIONS.index(preferred)),
                                         -PHP_VERSIONS.index(version)))
        result.append((line, preferred))
        result.extend((line, version) for version in others[:2])
    return result[:12]


def php_fits(line, php):
    low, high = PHP_RANGES[line]
    return _key(low) <= _key(php) <= _key(high)


def wp_tag(line, php):
    return WP_TAG % (line, php)


class BuildError(Exception):
    """An image could not be prepared. `missing` is True when the official tag does not exist."""

    def __init__(self, message, missing=False):
        super().__init__(message)
        self.missing = missing


def run_docker(args, *, timeout=1800, data=None):
    process = subprocess.run(["docker", *args], input=data, capture_output=True, timeout=timeout)
    return process.returncode, process.stdout.decode("utf-8", "replace"), process.stderr.decode("utf-8", "replace")


def image_id(tag, runner=run_docker):
    code, out, _ = runner(["image", "inspect", "--format", "{{.Id}}", tag], timeout=60)
    return out.strip() if code == 0 and out.strip() else None


def repo_digests(tag, runner=run_docker):
    code, out, _ = runner(["image", "inspect", "--format", "{{json .RepoDigests}}", tag], timeout=60)
    try:
        return json.loads(out) if code == 0 else []
    except ValueError:
        return []


def build_wp_image(line, php, runner=run_docker, rebuild=False):
    """Derived WordPress image for one (line, php). Cached by tag unless rebuild."""
    return _build(wp_tag(line, php), WP_DOCKERFILE, ("wordpress:cli-php%s" % php,
                  "wordpress:%s-php%s-apache" % (line, php)), ("WP_LINE=" + line, "PHP=" + php),
                  "WordPress image build failed for %s/php%s" % (line, php), runner, rebuild)


def app_tag(php):
    """The image of a standalone application is tagged by its Dockerfile's content, so a change is rebuilt."""
    with open(APP_DOCKERFILE, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()[:12]
    return "codevisor-confirm-app:php%s-%s" % (php, digest)


def build_app_image(php, runner=run_docker, rebuild=False):
    """Apache and PHP image for standalone applications. Cached by tag unless rebuild."""
    return _build(app_tag(php), APP_DOCKERFILE, ("php:%s-apache" % php,), ("PHP=" + php,),
                  "Application image build failed for PHP %s" % php, runner, rebuild)


def _build(tag, dockerfile, bases, build_args, failure, runner, rebuild):
    if not rebuild and image_id(tag, runner):
        return tag
    # The daemon pulls the bases itself. `build --pull` would make this network-less CLI fetch registry tokens.
    code, err = 0, ""
    for base in bases:
        code, _, err = runner(["pull", "--quiet", base], timeout=1800)
        if code != 0:
            break
    if code == 0:
        args = [part for item in build_args for part in ("--build-arg", item)]
        with tempfile.TemporaryDirectory(prefix="codevisor-confirm-ctx-") as empty:
            code, _, err = runner(["build", "-f", dockerfile, "-t", tag, *args, empty], timeout=1800)
    if code != 0:
        missing = bool(re.search(r"not found|manifest unknown|no such manifest|pull access denied", err, re.I))
        raise BuildError("%s: %s" % (failure, err.strip()[-300:]), missing=missing)
    return tag


def build_runner_image(runner=run_docker, rebuild=False):
    if not rebuild and image_id(RUNNER_TAG, runner):
        return RUNNER_TAG
    # Only the runner script is sent, never the project folder (it holds the evidence of earlier runs).
    with tempfile.TemporaryDirectory(prefix="codevisor-confirm-ctx-") as context:
        script = os.path.join(context, "confirm_runner.py")
        shutil.copyfile(os.path.join(SANDBOX_DIR, "confirm_runner.py"), script)
        # COPY keeps the file's mode. The sandbox service runs with umask 077, so without this the runner user
        # could not read its own script and every run would fail its readiness check.
        os.chmod(script, 0o644)
        code, _, err = runner(["build", "-f", RUNNER_DOCKERFILE, "-t", RUNNER_TAG, context], timeout=900)
    if code != 0:
        raise BuildError("Runner image build failed: " + err.strip()[-300:])
    return RUNNER_TAG


def _plain_version(value):
    """'1:11.4.14+maria~ubu2404' -> '11.4.14' (the image reports its Debian package version)."""
    match = re.search(r"\d+\.\d+\.\d+", value or "")
    return match.group(0) if match else value


def pull_mariadb(runner=run_docker, rebuild=False):
    if rebuild or not image_id(MARIADB_IMAGE, runner):
        code, _, err = runner(["pull", MARIADB_IMAGE], timeout=900)
        if code != 0:
            raise BuildError("Could not pull %s: %s" % (MARIADB_IMAGE, err.strip()[-300:]))
    return MARIADB_IMAGE


def image_env(tag, name, runner=run_docker):
    code, out, _ = runner(["image", "inspect", "--format", "{{json .Config.Env}}", tag], timeout=60)
    try:
        for item in json.loads(out) if code == 0 else []:
            if item.startswith(name + "="):
                return item.split("=", 1)[1][:64]
    except ValueError:
        pass
    return None


def core_version(tag, runner=run_docker):
    code, out, _ = runner(["run", "--rm", "--network", "none", "--entrypoint", "cat", tag,
                           "/usr/local/share/cvm-core-version"], timeout=120)
    return out.strip()[:32] if code == 0 else None


def prepare(headers, php=None, runner=run_docker, rebuild=False, log=lambda line: None):
    """Build or reuse every image a run needs. Raises BuildError with missing=True when no candidate exists.

    `php` pins the PHP version (one of PHP_CHOICES). Returns the environment record for environment.json.
    """
    pairs = candidates(headers, php)
    if not pairs:
        if php is not None:
            raise BuildError("No WordPress version the plugin supports runs on PHP %s" % php, missing=True)
        raise BuildError("No WordPress line satisfies the plugin's Requires at least", missing=True)
    if php is not None and not rebuild:
        # Official images for older PHP stop at some WordPress line, and each newer line costs a failed pull:
        # once one image for this PHP is built, reuse it.
        cached = [pair for pair in pairs if image_id(wp_tag(*pair), runner)]
        pairs = cached[:1] + [pair for pair in pairs if pair not in cached[:1]]
    tag, chosen, last = None, None, None
    for pair in pairs:
        try:
            tag = build_wp_image(*pair, runner, rebuild)
            chosen = pair
            break
        except BuildError as error:
            log(str(error))
            last = error
            if not error.missing:
                raise
    if tag is None:
        raise BuildError("No official WordPress image matched: %s" % last, missing=True)
    mariadb = pull_mariadb(runner, rebuild)
    runner_tag = build_runner_image(runner, rebuild)
    return {
        "wordpress": core_version(tag, runner), "php": image_env(tag, "PHP_VERSION", runner),
        "mariadb": _plain_version(image_env(mariadb, "MARIADB_VERSION", runner)) or mariadb,
        "wp_line": chosen[0], "php_line": chosen[1], "candidates": ["%s/php%s" % pair for pair in pairs],
        "images": {
            "wordpress": {"tag": tag, "id": image_id(tag, runner)},
            "mariadb": {"tag": mariadb, "id": image_id(mariadb, runner), "repo_digests": repo_digests(mariadb, runner)},
            "runner": {"tag": runner_tag, "id": image_id(runner_tag, runner)}},
    }


def prepare_app(php, runner=run_docker, rebuild=False, log=lambda line: None):
    """Build or reuse every image a standalone application needs. `php` is one of PHP_CHOICES."""
    tag = build_app_image(php, runner, rebuild)
    log("application image %s" % tag)
    mariadb = pull_mariadb(runner, rebuild)
    runner_tag = build_runner_image(runner, rebuild)
    return {
        "php": image_env(tag, "PHP_VERSION", runner),
        "mariadb": _plain_version(image_env(mariadb, "MARIADB_VERSION", runner)) or mariadb,
        "php_line": php,
        "images": {
            "app": {"tag": tag, "id": image_id(tag, runner)},
            "mariadb": {"tag": mariadb, "id": image_id(mariadb, runner), "repo_digests": repo_digests(mariadb, runner)},
            "runner": {"tag": runner_tag, "id": image_id(runner_tag, runner)}},
    }
