"""Safe, compile-only extraction of PHP opcodes through the VLD extension."""

import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path


VLD_TIMEOUT_SECONDS = 30
VLD_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
_OUTPUT_CHUNK_BYTES = 64 * 1024


class VldError(RuntimeError):
    """Raised when PHP/VLD cannot produce a usable opcode dump."""


class VldCompileError(VldError):
    """PHP itself rejected this one file (parse or fatal compile error)."""

    def __init__(self, message, detail):
        super().__init__(message)
        self.detail = detail


def _run_bounded(args):
    """Capture a child process's combined output without unbounded memory use."""
    process = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
    )
    captured = bytearray()
    exceeded_limit = threading.Event()
    reader_errors = []

    def drain_output():
        try:
            while True:
                chunk = process.stdout.read(_OUTPUT_CHUNK_BYTES)
                if not chunk:
                    break
                remaining = VLD_MAX_OUTPUT_BYTES - len(captured)
                if len(chunk) > remaining:
                    if remaining > 0:
                        captured.extend(chunk[:remaining])
                    exceeded_limit.set()
                    process.kill()
                elif not exceeded_limit.is_set():
                    captured.extend(chunk)
        except OSError as exc:
            reader_errors.append(exc)

    reader = threading.Thread(target=drain_output, name="php-vld-output-reader", daemon=True)
    reader.start()
    try:
        return_code = process.wait(timeout=VLD_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        process.wait()
        reader.join()
        raise VldError(
            f"PHP/VLD compilation timed out after {VLD_TIMEOUT_SECONDS}s"
        ) from exc
    finally:
        if process.poll() is not None:
            reader.join()
            process.stdout.close()

    if reader_errors:
        raise VldError(f"Could not read PHP/VLD output: {reader_errors[0]}")
    if exceeded_limit.is_set():
        raise VldError(
            f"PHP/VLD output exceeded the {VLD_MAX_OUTPUT_BYTES}-byte limit"
        )
    return subprocess.CompletedProcess(
        args, return_code, bytes(captured).decode("utf-8", errors="replace")
    )


def generate_vld(file_name):
    """Compile a PHP source file with VLD and atomically write its opcode dump.

    Lint mode is the primary execution guard: PHP's ``-l`` option compiles but
    never runs the source. ``vld.execute=0`` provides an additional guard when
    VLD is active. Without VLD, lint mode emits no opcode dump and this fails
    closed rather than running the source.
    """
    source = Path(file_name).absolute()
    if source.suffix.lower() != ".php":
        raise VldError(f"VLD input must be a .php file: {source}")
    if not source.is_file():
        raise VldError(f"PHP source file does not exist: {source}")

    php = shutil.which(os.environ.get("PHP_BINARY", "php"))
    if not php:
        raise VldError("PHP CLI was not found on PATH")

    output = source.with_suffix(".txt")
    temporary = None
    try:
        try:
            result = _run_bounded(
                [php, "-l", "-d", "vld.active=1", "-d", "vld.execute=0", str(source)]
            )
        except OSError as exc:
            raise VldError(f"Could not start PHP CLI: {exc}") from exc

        dump = result.stdout or ""
        if result.returncode != 0:
            message = f"PHP/VLD exited with status {result.returncode}: {dump[-2000:].strip()}"
            compile_error = re.search(r"^(?:PHP )?(?:Parse|Fatal) error:.*$", dump, re.MULTILINE)
            if compile_error:
                raise VldCompileError(message, compile_error.group(0).strip())
            raise VldError(message)
        if "Finding entry points" not in dump or "filename:" not in dump:
            raise VldError(
                "PHP/VLD produced no recognized opcode dump; verify the VLD extension "
                f"is installed and enabled. Output: {dump[-2000:].strip()}"
            )

        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=output.parent,
            prefix=f".{output.name}.", suffix=".tmp", delete=False
        ) as artifact:
            temporary = Path(artifact.name)
            artifact.write(dump)
            artifact.flush()
            os.fsync(artifact.fileno())
        os.replace(temporary, output)
        temporary = None
        return str(output)
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
