"""Real Redis/RQ/Flask smoke check; run in an isolated project image:

docker run --rm --network none -e PYTHONPATH=/app --entrypoint python \
  codevisor-m0:verify /app/tests/smoke_queue.py
"""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from threading import Event, Thread
from unittest.mock import patch
import zipfile

from tests.http_support import request_headers


GOOD = {
    "src/index.php": b"<?php\nfunction smoke_entry() { return smoke_helper(); }\n",
    "src/helper.php": b"<?php\nfunction smoke_helper() { return 'ok'; }\n",
}
BAD = {"src/broken.php": b"<?php function broken( {"}
INPUT = {"src/request.php": b"<?php\n$display = $_SERVER['HTTP_X_WORKBENCH_LABEL'];\n"}


def make_zip(files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return data.getvalue()


def upload(client, filename, files, route="/upload", provider=None, render_mode="classic"):
    data = {"file": (io.BytesIO(make_zip(files)), filename)}
    data["render_mode"] = render_mode
    if provider is not None:
        data["review_provider"] = provider
    response = client.post(
        route,
        data=data,
        content_type="multipart/form-data",
        headers=request_headers(client),
    )
    assert response.status_code == 202, (response.status_code, response.get_data(as_text=True))
    return response.get_data(as_text=True).strip('"')


def wait_for_result(client, job_id, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/status/{job_id}")
        if response.status_code == 202:
            time.sleep(0.2)
            continue
        assert response.status_code == 201, (response.status_code, response.get_data(as_text=True))
        return response.get_json()
    raise AssertionError(f"RQ job {job_id} did not finish within {timeout}s")


def stop(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def verify_provider_selection(client, stranger, path):
    from codevisor.review.review_broker import ReviewBroker

    anchor = json.dumps({"record_1": {"focus": "entry_boundary", "check": "anchor", "followup": "trace_use"}})
    syntax = json.dumps({"record_1": {"focus": "entry_boundary", "check": "syntax", "followup": "trace_use"}})
    def codex(request, **kwargs):
        return [{"id": "codex-smoke", "label": "Smoke"}] if request == "status" else json.loads(anchor)
    anthropic = {"content": [{"type": "text", "text": syntax}]}
    with (
        ReviewBroker(str(path)) as broker,
        patch.dict(os.environ, {"CODEVISOR_CLOUD_SOCKET": str(path),
                                "ANTHROPIC_API_KEY": "fixture-claude", "CODEVISOR_CLAUDE_MODEL": "claude-smoke"}),
        patch("codevisor.review.review_broker.send_request", side_effect=codex) as link,
        patch("codevisor.review.review_broker._post", side_effect=[anthropic, ValueError("simulated provider outage")]) as post,
    ):
        runner = Thread(target=broker.serve_forever, daemon=True)
        runner.start()
        try:
            picker = client.get("/").data
            assert b'<option value="codex:codex-smoke">' in picker and b'<option value="claude:claude-smoke">' in picker
            route = "/upload"
            for provider, label, check in (("codex", b"Codex (ChatGPT)", "anchor"), ("claude", b"Claude", "syntax")):
                job = upload(client, "request.zip", INPUT, route, f"{provider}:{provider}-smoke")
                result = wait_for_result(client, job)
                name = result["new"]
                assert (result["review_leads"], result["review_inputs"], result["ai_inputs_reviewed"]) == (0, 1, 1), result
                report = json.loads((Path("uploads/user_upload") / name / ".review-leads.json").read_bytes())
                assert report["model"]["provider"] == provider and report["model"]["state"] == "complete"
                marker, = report["inputs"]["items"]
                assert (marker["model_review"]["check"], marker["model_review"]["result"]) == (check, "verified")

                input_map = f"/explore/{name}/inputs"
                page = client.get(input_map)
                assert page.status_code == 200 and label + b" reviewed 1 of 1 input marker." in page.data
                assert result["ai_inputs_flagged"] == 1
                assert marker["compiled_read"] == {"name": "$_SERVER", "matched": True}
                assert b"VLD recorded a read of" in client.get(input_map + "?focus=flagged").data
                assert b"AI flagged for review" in page.data and b"source/src/request.php:2" in page.data
                source_url = input_map + f"/{marker['id']}"
                source = client.get(source_url)
                assert source.status_code == 200 and b"HTTP_X_WORKBENCH_LABEL" in source.data
                assert stranger.get(source_url).status_code == 403
                route = f"/resubmit/{name}"

            failed = wait_for_result(client, upload(client, "request.zip", INPUT, route, "claude:claude-smoke"))
            assert (failed["review_inputs"], failed["ai_inputs_reviewed"]) == (1, 0), failed
            page = client.get(f"/explore/{failed['new']}/inputs")
            assert b"Claude review was unavailable" in page.data and b"source/src/request.php:2" in page.data

            assert [(args[0], args[2]["model"]) for args, _ in post.call_args_list] == [
                ("api.anthropic.com", "claude-smoke"),
                ("api.anthropic.com", "claude-smoke"),
            ]
            for outcome in ("complete", "unavailable"):
                started, release = Event(), Event()

                def slow_provider(request, **kwargs):
                    if request == "status":
                        return [{"id": "codex-smoke", "label": "Smoke"}]
                    started.set()
                    if not release.wait(20) or outcome == "unavailable":
                        raise ValueError("simulated outage")
                    return json.loads(anchor)

                link.side_effect = slow_provider
                job = upload(client, "compact.zip", INPUT, provider="codex:codex-smoke", render_mode="studio")
                try:
                    assert started.wait(30), "Review job never reached the test broker"
                    published = wait_for_result(client, job, timeout=3)
                    url = "/studio/" + published["new"]
                    assert published["ai_inputs_reviewed"] == 0
                    assert client.get(url + "/model").json["state"] == "pending"
                    assert b"HTTP_X_WORKBENCH_LABEL" in client.get(url).data
                    assert stranger.get(url).status_code == stranger.get(url + "/model").status_code == 403
                finally:
                    release.set()
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and client.get(url + "/model").json["state"] == "pending":
                    time.sleep(.1)
                assert client.get(url + "/model").json["state"] == outcome
                page = client.get(url).data
                assert b"HTTP_X_WORKBENCH_LABEL" in page
                assert (b"AI flagged for review" in page) == (outcome == "complete")
            print("progressive Studio smoke passed: pending, private static source, completion and outage")
        finally:
            broker.shutdown()
            runner.join()


def main():
    old_cwd = Path.cwd()
    old_redis_url = os.environ.get("REDIS_URL")
    redis_process = worker_process = None
    with tempfile.TemporaryDirectory(prefix="codevisor-queue-") as temp:
        root = Path(temp)
        os.chdir(root)
        os.environ["REDIS_URL"] = "redis://127.0.0.1:16379/0"
        redis_log = (root / "redis.log").open("w+")
        worker_log = (root / "worker.log").open("w+")
        try:
            redis_process = subprocess.Popen(
                ["redis-server", "--bind", "127.0.0.1", "--port", "16379",
                 "--save", "", "--appendonly", "no", "--dir", str(root)],
                stdout=redis_log, stderr=subprocess.STDOUT,
            )

            import redis
            connection = redis.Redis.from_url(os.environ["REDIS_URL"])
            deadline = time.monotonic() + 10
            while True:
                try:
                    connection.ping()
                    break
                except redis.RedisError:
                    if redis_process.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError("disposable Redis service failed to start")
                    time.sleep(0.1)

            cloud_socket = root / "review.sock"
            worker_process = subprocess.Popen(
                ["rq", "worker", "high", "medium", "low", "--url", os.environ["REDIS_URL"]],
                env={**os.environ, "CODEVISOR_CLOUD_SOCKET": str(cloud_socket)},
                stdout=worker_log, stderr=subprocess.STDOUT,
            )
            from codevisor.web import app as flask_app
            flask_app.app.config.update(TESTING=True)
            browser = flask_app.app.test_client()
            stranger = flask_app.app.test_client()

            first_job = upload(browser, "bundle.zip", GOOD)
            first = wait_for_result(browser, first_job)
            first_name = first["new"]
            project = Path("uploads/user_upload") / first_name
            manifest_path = project / "analysis.json"
            manifest_bytes = manifest_path.read_bytes()
            manifest = json.loads(manifest_bytes)
            assert manifest["schema"] == 1
            assert {source["path"]: source["sha256"] for source in manifest["sources"]} == {
                f"source/{name}": hashlib.sha256(content).hexdigest()
                for name, content in GOOD.items()
            }
            assert (project / "graphs" / "All.svg").is_file()
            assert browser.get(f"/view_graph/{first_name}/-1").status_code == 200
            graph = browser.get(f"/uploads/user_upload/{first_name}/graphs/All.svg")
            assert graph.status_code == 200 and b"<svg" in graph.data, (
                graph.status_code, graph.data[:400].decode("utf-8", errors="replace")
            )

            # Reproduce an older published revision with saved instructions and no explorer.
            (project / ".explorer.sqlite").unlink()
            (project / ".review-leads.json").unlink()
            explorer = f"/explore/{first_name}"
            assert b"Prepare Explore index" in browser.get(explorer).data
            assert browser.post(explorer + "/prepare", headers=request_headers(browser)).status_code == 303
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline and not (project / ".explorer.sqlite").is_file():
                time.sleep(0.2)
            assert (project / ".explorer.sqlite").is_file(), "RQ did not prepare the explorer"
            assert b"Explore relationships" in browser.get(explorer).data
            assert manifest_path.read_bytes() == manifest_bytes

            stranger_headers = request_headers(stranger)
            assert stranger.get(f"/status/{first_job}").status_code == 403
            assert stranger.get(f"/uploads/user_upload/{first_name}/analysis.json").status_code == 403
            assert stranger.post(f"/delete_file/{first_name}", headers=stranger_headers).status_code == 403

            second_job = upload(browser, "bundle.zip", GOOD, f"/resubmit/{first_name}")
            second = wait_for_result(browser, second_job)
            second_name = second["new"]
            assert second_name != first_name
            assert manifest_path.read_bytes() == manifest_bytes
            assert (project / ".owner").is_file()

            bad_job = upload(browser, "bundle.zip", BAD)
            failed = browser.get(f"/status/{bad_job}")
            deadline = time.monotonic() + 90
            while failed.status_code == 202 and time.monotonic() < deadline:
                time.sleep(0.2)
                failed = browser.get(f"/status/{bad_job}")
            assert failed.status_code == 404, (failed.status_code, failed.get_data(as_text=True))
            with browser:
                browser.get("/")
                visible = set(flask_app.visible_projects())
            assert visible == {first_name, second_name}, visible
            verify_provider_selection(browser, stranger, cloud_socket)
            print("queue smoke passed: Redis/RQ, graph, manifest, owner isolation, resubmit, failed upload")
            print("provider smoke passed: selected Codex upload, selected Claude resubmit, source checks, provider outage")
        finally:
            stop(worker_process)
            stop(redis_process)
            redis_log.close()
            worker_log.close()
            os.chdir(old_cwd)
            if old_redis_url is None:
                os.environ.pop("REDIS_URL", None)
            else:
                os.environ["REDIS_URL"] = old_redis_url


if __name__ == "__main__":
    main()
