"""Utilities for the Linux recovery and revision measurements."""

from contextlib import contextmanager
import hashlib
import io
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import time
import zipfile

from redis import Redis
from redis.exceptions import ConnectionError
from rq.job import Job

from tests.http_support import request_headers


def eventually(check, description, *, timeout=90, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(interval)
    raise AssertionError(f"Timed out waiting for {description}")


@contextmanager
def process(command, log_path):
    with log_path.open("w+") as log:
        child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield child
        except Exception:
            log.seek(0, os.SEEK_END)
            log.seek(max(0, log.tell() - 8000))
            print(log.read())
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


@contextmanager
def disposable_queue():
    previous_dir = Path.cwd()
    previous_redis_url = os.environ.get("REDIS_URL")
    with tempfile.TemporaryDirectory(prefix="codevisor-evidence-") as directory:
        root = Path(directory)
        try:
            os.chdir(root)
            with socket.socket() as reserved:
                reserved.bind(("127.0.0.1", 0))
                port = reserved.getsockname()[1]
            os.environ["REDIS_URL"] = f"redis://127.0.0.1:{port}/0"
            connection = Redis.from_url(os.environ["REDIS_URL"])
            with process(
                ["redis-server", "--bind", "127.0.0.1", "--port", str(port),
                 "--save", "", "--appendonly", "no", "--dir", str(root)],
                root / "redis.log",
            ) as redis_process:
                def ready():
                    if redis_process.poll() is not None:
                        raise AssertionError("Disposable Redis exited during startup")
                    try:
                        return connection.ping() and connection.info("server")["process_id"] == redis_process.pid
                    except ConnectionError:
                        return False

                eventually(ready, "disposable loopback Redis", timeout=10)
                # Import after REDIS_URL and cwd are set. Each script uses one queue.
                from codevisor.web.app import app, project_root

                app.config.update(TESTING=True)
                yield connection, app.test_client(), project_root().resolve()
        finally:
            os.chdir(previous_dir)
            if previous_redis_url is None:
                os.environ.pop("REDIS_URL", None)
            else:
                os.environ["REDIS_URL"] = previous_redis_url


def zip_bytes(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            member = zipfile.ZipInfo(name)
            member.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(member, content)
    return output.getvalue()


def submit(browser, archive, *, prior=None, filename="fixture.zip"):
    route = "/upload" if prior is None else f"/resubmit/{prior}"
    response = browser.post(
        route, data={"file": (io.BytesIO(archive), filename)},
        content_type="multipart/form-data",
        headers=request_headers(browser),
    )
    assert response.status_code == 202, (response.status_code, response.get_data(as_text=True))
    return response.get_data(as_text=True).strip('"')


def status(browser, job_id):
    return browser.get(f"/status/{job_id}")


def result(browser, job_id, *, expected=201, interval=0.05, sample=None):
    def check():
        if sample:
            sample()
        response = status(browser, job_id)
        if response.status_code == 202:
            return None
        assert response.status_code == expected, (
            response.status_code, response.get_data(as_text=True)
        )
        return response

    return eventually(check, f"job {job_id} to return HTTP {expected}", interval=interval)


def workspace(connection, job_id, project_root):
    path = Path(Job.fetch(job_id, connection=connection).args[0]).resolve().parent
    assert path.parent == project_root, path
    return path


def read_revision(browser, name, sources):
    base = f"/uploads/user_upload/{name}"
    assert browser.get(f"/view_graph/{name}/-1").status_code == 200
    manifest = browser.get(f"{base}/analysis.json")
    graph = browser.get(f"{base}/graphs/All.svg")
    try:
        assert manifest.status_code == graph.status_code == 200
        assert graph.mimetype == "image/svg+xml" and b"<svg" in graph.data
        assert {item["path"]: item["sha256"] for item in manifest.get_json()["sources"]} == {
            f"source/{path}": hashlib.sha256(content).hexdigest()
            for path, content in sources.items()
        }
        return manifest.data, graph.data
    finally:
        manifest.close()
        graph.close()


def file_bytes(root):
    """Sum logical regular-file bytes, counting an inode shared by hard links once."""
    seen = set()
    total = 0
    for directory, _, files in os.walk(root):
        for name in files:
            try:
                entry = (Path(directory) / name).lstat()
            except FileNotFoundError:
                continue
            inode = (entry.st_dev, entry.st_ino)
            if stat.S_ISREG(entry.st_mode) and inode not in seen:
                seen.add(inode)
                total += entry.st_size
    return total
