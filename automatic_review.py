"""Review bounded flow and input facts and verify selected input evidence."""

from http.client import HTTPConnection, HTTPException
import json
import os
import socket
from connector_protocol import (ACCOUNTS as CONNECTOR_ACCOUNTS, OPERATIONS as CONNECTOR_OPERATIONS,
                                validate_status)
from input_inventory import verify_inputs
from review_protocol import (CLAUDE_CODE_PROVIDERS, CLAUDE_CODE_TIMEOUT, CODEX_TIMEOUT, CONTROL_OPERATIONS, CONTROL_SHAPES, FOLLOWUPS, MAX_BYTES,
                             MAX_FACTS, MODEL_TIMEOUT, OPERATIONS, PROVIDERS,
                             REVIEW_GUIDANCE, SYSTEM, parse_reviews, response_schema, validate_facts)

MAX_LEADS = 8
MAX_INPUTS = 8
MODEL_NAME = "codevisor-review"


class UnixModelConnection(HTTPConnection):
    def __init__(self, path, timeout=MODEL_TIMEOUT):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def _unix_json(path, endpoint, data=None, timeout=MODEL_TIMEOUT, expected_model=None):
    connection = UnixModelConnection(path, timeout)
    try:
        if data is None:
            connection.request("GET", endpoint)
        else:
            headers = {"Content-Type": "application/json"}
            if expected_model:
                headers["X-Codevisor-Model"] = expected_model
            connection.request("POST", endpoint, json.dumps(data), headers)
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError("Model service returned a non-success response")
            content = response.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise ValueError("Model response exceeded the supported size")
        return json.loads(content)
    finally:
        connection.close()


def provider_options():
    options = {"local": "Local" if os.getenv("CODEVISOR_REVIEW_SOCKET") else None, "off": "Static"}
    path = os.getenv("CODEVISOR_CLOUD_SOCKET")
    if path:
        try:
            available = _unix_json(path, "/providers", timeout=1)
        except (OSError, HTTPException, ValueError):
            available = {}
    else:
        available = {}
    for name in ("codex", "claude", *CLAUDE_CODE_PROVIDERS):
        model = available.get(name) if isinstance(available, dict) else None
        options[name] = model if isinstance(model, str) else None
    return [{"id": key, "label": label, "model": options[key]} for key, label in PROVIDERS.items()]


def connector_report():
    """The workstation connector's account states, or {"connector": False} when it is not attached."""
    path = os.getenv("CODEVISOR_CLOUD_SOCKET")
    if not path:
        return {"connector": False}
    try:
        return validate_status(_unix_json(path, "/connector", timeout=2))
    except (OSError, HTTPException, ValueError, RecursionError):
        return {"connector": False}


def connector_command(op, account):
    """Ask the connector to connect or disconnect one account. True when it was queued."""
    path = os.getenv("CODEVISOR_CLOUD_SOCKET")
    if not path or op not in CONNECTOR_OPERATIONS or account not in CONNECTOR_ACCOUNTS:
        return False
    connection = UnixModelConnection(path, timeout=3)
    try:
        connection.request("POST", f"/connector/{op}/{account}", b"", {"Content-Length": "0"})
        with connection.getresponse() as response:
            return response.status == 202 and json.loads(response.read(256)) == {"accepted": True}
    except (OSError, HTTPException, ValueError, RecursionError):
        return False
    finally:
        connection.close()


def _request_model(path, facts):
    data = _unix_json(path, "/v1/chat/completions", {
        "model": MODEL_NAME,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": json.dumps(facts, separators=(",", ":"))},
        ],
        "temperature": 0,
        "max_tokens": 900,
        "stream": False,
        "response_format": {"type": "json_object", "schema": response_schema(facts)},
    })
    return json.loads(data["choices"][0]["message"]["content"])


def _input_batch(inputs):
    first = {}
    for entry in inputs:
        first.setdefault(entry["category"], entry)
    selected = list(first.values())
    if "headers" in first and len(selected) > MAX_INPUTS:
        selected.sort(key=lambda item: item["category"] != "headers")
    selected_ids = {item["id"] for item in selected}
    selected.extend(item for item in inputs if item["id"] not in selected_ids)
    return selected[:MAX_INPUTS]


def apply_automatic_review(items, inputs=(), folder=None, provider="local", *, expected_model=None, controls=()):
    """Publish provider choices and locally executed evidence checks against saved files."""
    socket_env = "CODEVISOR_REVIEW_SOCKET" if provider == "local" else "CODEVISOR_CLOUD_SOCKET"
    model_socket = os.getenv(socket_env)
    status = {"provider": provider, "state": "disabled", "reviewed": 0, "requested": 0,
              "input_reviewed": 0, "input_requested": 0}
    if provider not in PROVIDERS or provider == "off" or (provider == "local" and not model_socket):
        return status
    if not items and not inputs and not controls:
        return {**status, "state": "no_evidence"}
    batch = items[:MAX_LEADS]
    entry_batch = _input_batch(inputs)
    status.update(requested=len(batch), input_requested=len(entry_batch))
    if not model_socket:
        return {**status, "state": "unavailable"}

    facts = []
    for lead_id, item in enumerate(batch, 1):
        operations = [step["label"] for step in item["steps"][1:-1] if step["label"] in OPERATIONS]
        facts.append({"id": lead_id, "kind": "flow", "source": "request input", "operations": operations,
                      "sink": "ECHO", "cross_file": item.get("cross_file", False)})
    entry_ids = dict(enumerate(entry_batch, len(batch) + 1))
    for index, item in entry_ids.items():
        facts.append({"id": index, "kind": "input", "category": item["category"], "rule": item["rule"]})
        if "handling" in item:
            facts[-1]["handling"] = item["handling"]["kind"]
    # Review a bounded sample of distinct call shapes. No function spelling is sent.
    groups = {}
    for control in sorted(controls, key=lambda c: c.get("origin") != "custom"):
        if control.get("origin") in CONTROL_SHAPES and control["kind"] in CONTROL_OPERATIONS:
            groups.setdefault((control["origin"], control["kind"]), []).append(control)
    control_ids = {}
    for (origin, kind), matches in list(groups.items())[:min(4, MAX_FACTS - len(facts))]:
        index = len(facts) + 1
        control_ids[index] = matches
        facts.append(dict(id=index, kind="control", shape=CONTROL_SHAPES[origin], operation=CONTROL_OPERATIONS[kind]))
    status.update(control_groups=len(groups), control_reviewed=0)
    if not validate_facts(facts):
        return {**status, "state": "unavailable"}
    try:
        payload = (_request_model(model_socket, facts) if provider == "local"
                   else _unix_json(model_socket, f"/review/{provider}", facts, expected_model=expected_model,
                                   timeout=CODEX_TIMEOUT if provider == "codex" else CLAUDE_CODE_TIMEOUT if provider in CLAUDE_CODE_PROVIDERS else MODEL_TIMEOUT))
        reviews = parse_reviews(payload, facts)
    except (OSError, HTTPException, ValueError, TypeError, KeyError, IndexError, RecursionError):
        return {**status, "state": "unavailable"}

    for index, (focus, check, followup) in reviews.items():
        if index in control_ids:
            for control in control_ids[index]:
                control["model_category"] = dict(origin=focus, kind=check,
                    agrees=(focus, check) == (control["origin"], control["kind"]))
            status["control_reviewed"] += 1
        elif index in entry_ids:
            entry = entry_ids[index]
            entry["model_review"] = {"focus": focus, "guidance": REVIEW_GUIDANCE[focus], "check": check}
            if followup:
                entry["model_review"].update(followup=followup, guidance=FOLLOWUPS[followup])
            status["input_reviewed"] += 1
        else:
            batch[index - 1]["ai_guidance"] = REVIEW_GUIDANCE[focus]
            status["reviewed"] += 1
    verify_inputs(folder, entry_batch)
    status["state"] = "complete" if len(reviews) == len(items) + len(inputs) + len(groups) else "partial"
    return status
