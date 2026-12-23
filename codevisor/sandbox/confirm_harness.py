"""Host-side test harness for one confirmation spec (stdlib only, duck-typed sandbox).

`run_test(sandbox, spec, finding, run_id)` expands the spec's placeholders with per-run values, creates
the fixtures and sessions, sends a control request and the marker request through the sandbox's runner,
and lets confirm_oracles decide. Values never enter PHP source: every wp_eval receives them as a JSON
payload on stdin and the PHP below is constant.
"""

import base64
import itertools
import json
import os
import re
import secrets
import urllib.parse
import subprocess

from codevisor.sandbox import confirm_oracles
from codevisor.sandbox import confirm_protocol
from codevisor.sandbox.schema_check import tokens_of

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MU_PLUGIN_DIR = os.path.join(PROJECT_ROOT, "docker", "confirm", "mu-plugins")

SCRATCH_DIR = "/tmp/cvm-scratch"
PROBE_LOG = "/tmp/cvm-probe.log"
PHP_ERROR_LOG = "/tmp/cvm-php-errors.log"
LISTENER_URL = "http://cvm-listener:8080/"
EVIDENCE_BODY_CAP = 256 * 1024
EVIDENCE_LOG_CAP = 1024 * 1024
RESULT_TAG = "@@CVM@@"

PHP_SCRATCH = r"""
$p = json_decode(stream_get_contents(STDIN), true);
if (!is_dir($p['dir'])) { mkdir($p['dir'], 0777, true); }
chmod($p['dir'], 0777);
foreach ($p['files'] as $f) { file_put_contents($f['path'], $f['content']); chmod($f['path'], 0644); }
echo "@@CVM@@" . json_encode(['ok' => true]);
"""

PHP_FIXTURES = r"""
$p = json_decode(stream_get_contents(STDIN), true);
kses_remove_filters();
$coerce = function ($v, $t) {
    if ($t === 'int') { return (int) $v; }
    if ($t === 'bool') { return $v === 'true'; }
    if ($t === 'json') { return json_decode($v, true); }
    return $v;
};
$out = array();
foreach ($p['fixtures'] as $f) {
    $row = array('kind' => $f['kind']);
    if ($f['kind'] === 'create_post' || $f['kind'] === 'create_protected_post') {
        $post = array('post_title' => 'cvm fixture', 'post_content' => $f['value'], 'post_type' => 'post',
                      'post_status' => $f['kind'] === 'create_post' ? $f['status'] : 'publish',
                      'post_author' => (int) $p['author']);
        if ($f['kind'] === 'create_protected_post') { $post['post_password'] = $f['password']; }
        $row['id'] = wp_insert_post(wp_slash($post), true);
        if (is_wp_error($row['id'])) { $row['id'] = null; } else { $row['path'] = wp_make_link_relative(get_permalink($row['id'])); }
    } elseif ($f['kind'] === 'set_option') {
        update_option($f['name'], $coerce($f['value'], $f['value_type']));
        $row['name'] = $f['name'];
    } elseif ($f['kind'] === 'update_option_key') {
        $cur = get_option($f['name']);
        if (!is_array($cur)) { $cur = array(); }
        $cur[$f['key']] = $coerce($f['value'], $f['value_type']);
        update_option($f['name'], $cur);
        $row['name'] = $f['name'];
        $row['key'] = $f['key'];
    }
    $out[] = $row;
}
echo "@@CVM@@" . json_encode($out);
"""

PHP_SESSIONS = r"""
$p = json_decode(stream_get_contents(STDIN), true);
$out = array();
foreach ($p['sessions'] as $s) {
    $uid = (int) $s['user'];
    $cookies = array();
    if ($uid > 0) {
        $exp = time() + DAY_IN_SECONDS;
        $token = WP_Session_Tokens::get_instance($uid)->create($exp);
        $cookies[AUTH_COOKIE] = wp_generate_auth_cookie($uid, $exp, 'auth', $token);
        $cookies[LOGGED_IN_COOKIE] = wp_generate_auth_cookie($uid, $exp, 'logged_in', $token);
        $_COOKIE[LOGGED_IN_COOKIE] = $cookies[LOGGED_IN_COOKIE];
    } else {
        unset($_COOKIE[LOGGED_IN_COOKIE]);
    }
    wp_set_current_user($uid);
    $nonces = array();
    foreach ($s['actions'] as $action) { $nonces[$action] = wp_create_nonce($action); }
    $out[$s['role']] = array('cookies' => $cookies, 'nonces' => $nonces);
}
echo "@@CVM@@" . json_encode($out);
"""

# Absent state is null: a missing option, array key or post. post_count counts one post type, either in one
# status or in every live status (not trash, auto-draft or inherit), so trashing a post lowers the live count.
PHP_OBSERVE = r"""
$p = json_decode(stream_get_contents(STDIN), true);
global $wpdb;
if ($p['type'] === 'option') {
    $missing = new stdClass();
    $v = get_option($p['name'], $missing);
    if ($v === $missing) { $v = null; }
} elseif ($p['type'] === 'option_key') {
    $opt = get_option($p['name']);
    $v = (is_array($opt) && array_key_exists($p['key'], $opt)) ? $opt[$p['key']] : null;
} elseif ($p['type'] === 'post') {
    $post = get_post((int) $p['id']);
    $v = $post ? array('status' => $post->post_status, 'type' => $post->post_type, 'author' => (int) $post->post_author,
                       'title' => $post->post_title, 'content_sha1' => sha1($post->post_content)) : null;
} elseif ($p['key'] !== null) {
    $v = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = %s AND post_status = %s",
                                             $p['name'], $p['key']));
} else {
    $v = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = %s AND post_status NOT IN ('trash', 'auto-draft', 'inherit')",
                                             $p['name']));
}
echo "@@CVM@@" . json_encode(array('v' => $v));
"""


SCRIPT_NAMES = {"fixtures": PHP_FIXTURES, "sessions": PHP_SESSIONS, "observe": PHP_OBSERVE, "scratch": PHP_SCRATCH}


class HarnessFailure(Exception):
    """Raised inside a run for an outcome that is already a (result, reason)."""

    def __init__(self, result, reason, detail):
        super().__init__(detail)
        self.result, self.reason, self.detail = result, reason, detail


def _eval_json(sandbox, php, payload):
    output = sandbox.wp_eval(php, payload)
    index = (output or "").rfind(RESULT_TAG)
    if index < 0:
        raise HarnessFailure("harness_error", "sandbox_failed", "wp eval gave no result: %s" % (output or "")[:200])
    try:
        return json.loads(output[index + len(RESULT_TAG):].strip().splitlines()[0])
    except (ValueError, IndexError):
        raise HarnessFailure("harness_error", "invalid_response", "wp eval result was not JSON")


def new_token():
    return "cvm" + secrets.token_hex(8)


def build_values(token, files=True):
    """Placeholder expansion for one token. File paths use their own random names, never the token."""
    values = {
        "MARKER": token,
        "MARKER_TAG": "<cvm-%s></cvm-%s>" % (token[3:], token[3:]),
        "MARKER_SQL": "%s'/*%s*/" % (token, token),
        "MARKER_URL": LISTENER_URL + token,
        "MARKER_SERIALIZED": 'O:%d:"Cvm_%s":0:{}' % (len(token) + 4, token),
    }
    values["MARKER_FILE"] = "%s/r%s.txt" % (SCRATCH_DIR, secrets.token_hex(6))
    values["MARKER_WRITE"] = "%s/w%s.out" % (SCRATCH_DIR, secrets.token_hex(6))
    return values


def expand(text, values):
    if not isinstance(text, str):
        return text
    return confirm_protocol.PLACEHOLDER.sub(lambda match: values.get(match.group(1), match.group(0)), text)


def shortcode_markup(tag, attributes):
    """[tag name="value"] with values escaped so they cannot close the quote or the shortcode."""
    parts = [tag]
    for name, value in attributes:
        safe = str(value).replace('"', "&quot;").replace("[", "&#91;").replace("]", "&#93;")
        safe = re.sub(r"[\r\n]+", " ", safe)
        parts.append('%s="%s"' % (re.sub(r"[^A-Za-z0-9_-]", "", name), safe))
    return "[" + " ".join(parts) + "]"


def build_request(sandbox, spec, values, session, label, shortcode_post=None):
    """One request dict for the runner. `session` is {cookies, nonces} for the acting role."""
    template, method = spec["template"], spec["method"]
    groups = {"body": {}, "query": {}, "json": {}, "attribute": []}
    for param in spec["params"]:
        value = expand(param["value"], values)
        if param["location"] == "attribute":
            groups["attribute"].append((param["name"], value))
        else:
            groups[param["location"]][param["name"]] = value
    nonce = spec.get("nonce")
    headers = {}
    if nonce:
        nonce_value = session["nonces"].get(nonce["action"], "")
        place = "query" if method == "GET" or template == "shortcode_render" else "body"
        if template == "rest_route" and groups["json"]:
            place = "json"
        groups[place][nonce["param"]] = nonce_value
    if template in ("wp_ajax", "admin_post"):
        path = "/wp-admin/admin-ajax.php" if template == "wp_ajax" else "/wp-admin/admin-post.php"
        merged = dict(groups["body"], **groups["json"])
        merged["action"] = spec["action"]
        if method == "GET":
            return _request(label, method, path, dict(groups["query"], **merged), None, None, headers, session)
        return _request(label, method, path, groups["query"], merged, None, headers, session)
    if template == "rest_route":
        if session["cookies"]:
            headers["X-WP-Nonce"] = session["nonces"].get("wp_rest", "")
        path, query = _rest_target(sandbox, spec["route"])
        query.update(groups["query"])
        if method == "GET":
            query.update(groups["body"])
            query.update(groups["json"])
            return _request(label, method, path, query, None, None, headers, session)
        if groups["json"]:
            return _request(label, method, path, query, None, dict(groups["body"], **groups["json"]), headers,
                            session)
        return _request(label, method, path, query, groups["body"] or None, None, headers, session)
    # Request the canonical permalink: WordPress answers ?p=<id> with a redirect once pretty permalinks are on.
    post_id, permalink = shortcode_post if isinstance(shortcode_post, tuple) else (shortcode_post, None)
    path, query = "/", {"p": str(post_id)}
    if isinstance(permalink, str) and permalink.startswith("/"):
        parts = urllib.parse.urlsplit(permalink)
        path, query = parts.path or "/", dict(urllib.parse.parse_qsl(parts.query))
    query.update(groups["query"])
    query.update(groups["body"])
    return _request(label, "GET", path, query, None, None, headers, session)


def _rest_target(sandbox, route):
    if getattr(sandbox, "pretty_permalinks", False):
        return "/wp-json" + route, {}
    return "/index.php", {"rest_route": route}


def _request(label, method, path, query, body, json_body, headers, session):
    return {"label": label, "method": method, "path": path, "query": dict(query or {}), "body": body,
            "json": json_body, "headers": headers, "cookies": dict(session["cookies"])}


def redact(request):
    shown = dict(request)
    shown["cookies"] = {name: "<redacted>" for name in request.get("cookies") or {}}
    return shown


def _truncate_response(response):
    shown = dict(response)
    body = shown.get("body") or ""
    if len(body.encode("utf-8", "replace")) > EVIDENCE_BODY_CAP:
        shown["body"] = body.encode("utf-8", "replace")[:EVIDENCE_BODY_CAP].decode("utf-8", "ignore")
        shown["body_truncated"] = True
    return shown


def _describe(response, marker):
    if response is None:
        return "not sent"
    if response.get("error"):
        return "transport error: %s" % response["error"][:120]
    body = response.get("body") or ""
    return "HTTP %s, %d characters, marker %s" % (response.get("status"), len(body),
                                                  "present" if marker[3:] in body else "absent")  # also in MARKER_TAG


class Run:
    def __init__(self, sandbox, spec, finding, run_id):
        self.sandbox, self.spec, self.finding, self.run_id = sandbox, spec, finding, run_id
        self.marker = new_token()
        self.control_token = new_token()
        while self.control_token == self.marker:
            self.control_token = new_token()
        self.marker_values = build_values(self.marker)
        self.control_values = build_values(self.control_token)
        self.evidence = {}
        self.observations = []
        self.sent = 0
        self.fixture_rows = []
        self.sessions = {}
        self.shortcode_post = None
        self.control_post = None
        self.post_id = None
        self.steps = []
        self.exchanges = []
        self.oracle_summary = None
        self.shots = []
        self.marker_fatal = None

    def eval(self, name, purpose, payload, shown=None):
        """Run one fixed harness script with its JSON payload and record both for the transcript."""
        step = {"script": name, "purpose": purpose, "payload": payload}
        self.steps.append(step)
        result = _eval_json(self.sandbox, SCRIPT_NAMES[name], payload)
        step["result"] = shown(result) if shown else result
        return result

    def transcript(self):
        """Everything the run used, bounded for Studio: the plan, values, scripts, steps, requests and decision."""
        used = []
        for step in self.steps:
            if step["script"] not in used:
                used.append(step["script"])
        document = {"spec": self.spec, "values": {key: str(value) for key, value in self.marker_values.items()},
                    "fixtures": [dict(row) for row in self.fixture_rows],
                    "scripts": {name: SCRIPT_NAMES[name].strip() for name in used},
                    "steps": json.loads(json.dumps(self.steps, default=str)),
                    "requests": [dict(item) for item in self.exchanges]}
        if self.shots:
            document["screenshots"] = [dict(item) for item in self.shots]
        if self.oracle_summary is not None:
            document["oracle"] = json.loads(json.dumps(self.oracle_summary, default=str))
        # The setup log (added by the helper) needs room too; response bodies shrink until the rest fits.
        limit = confirm_protocol.TRANSCRIPT_LIMIT - 64 * 1024
        shown = document
        for cap in (confirm_protocol.TRANSCRIPT_BODY_LIMIT, 4096, 1024, 0):
            shown = json.loads(json.dumps(document, default=str))
            for item in shown["requests"]:
                item["response"]["body"] = item["response"]["body"][:cap]
                item["response"]["body_shown"] = len(item["response"]["body"])
            if len(json.dumps(shown, separators=(",", ":"))) <= limit:
                return shown
        shown["steps"] = [dict(step, payload="(omitted: too large)", result="(omitted: too large)")
                          for step in shown["steps"]]
        return shown

    def observe(self, label, text):
        if len(self.observations) < confirm_protocol.MAX_OBSERVATIONS:
            self.observations.append({"label": label[:80], "text": text[:400]})

    def uses(self, name):
        return ("{{%s}}" % name) in json.dumps(self.spec)

    # --- setup ---------------------------------------------------------------------------

    def prepare_files(self):
        files = []
        if self.uses("MARKER_FILE"):
            for token, values in ((self.marker, self.marker_values), (self.control_token, self.control_values)):
                files.append({"path": values["MARKER_FILE"], "content": "CVM-FILE %s\n" % token})
        if self.uses("MARKER_FILE") or self.uses("MARKER_WRITE") or self.spec["oracle"]["kind"] == "file_write":
            self.eval("scratch", "Create the scratch folder and the marker files", {"dir": SCRATCH_DIR, "files": files})

    def create_fixtures(self):
        items = []
        for fixture in self.spec["fixtures"]:
            item = dict(fixture, value=expand(fixture["value"], self.marker_values))
            if fixture["kind"] == "create_protected_post":
                item["password"] = "pw" + secrets.token_hex(6)
            items.append(item)
        if self.spec["template"] == "shortcode_render":
            # One post per value set: the control request renders a post built from the control values.
            for values in (self.control_values, self.marker_values):
                attributes = [(p["name"], expand(p["value"], values))
                              for p in self.spec["params"] if p["location"] == "attribute"]
                items.append({"kind": "create_post", "name": None, "key": None, "status": "publish",
                              "value_type": "string",
                              "value": shortcode_markup(self.spec["shortcode"], attributes)})
        if not items:
            return
        author = int((getattr(self.sandbox, "users", None) or {}).get("administrator") or 0)
        rows = self.eval("fixtures", "Create the test plan's fixtures", {"fixtures": items, "author": author})
        for item, row in zip(items, rows):
            row = dict(row)
            if item.get("password"):
                row["password"] = item["password"]
            self.fixture_rows.append(row)
        index = confirm_protocol.observed_post(self.spec)
        if index is not None:
            post_id = self.fixture_rows[index].get("id") if index < len(self.fixture_rows) else None
            if not post_id:
                raise HarnessFailure("harness_error", "sandbox_failed", "The post fixture was not created.")
            self.post_id = int(post_id)
            for values in (self.marker_values, self.control_values):
                values["POST_ID"] = str(self.post_id)
        if self.spec["template"] == "shortcode_render":
            self.control_post = (rows[-2].get("id"), rows[-2].get("path"))
            self.shortcode_post = (rows[-1].get("id"), rows[-1].get("path"))
            if not self.shortcode_post[0] or not self.control_post[0]:
                raise HarnessFailure("harness_error", "sandbox_failed", "The shortcode post was not created.")

    def create_sessions(self):
        spec = self.spec
        roles = [spec["role"]]
        if spec["oracle"]["kind"] == "differential_content":
            roles.append(spec["oracle"]["compare_role"])
        roles += [shot["role"] for shot in spec["screenshots"] if shot["role"] not in roles]
        roles = list(dict.fromkeys(roles))
        send_nonce = spec.get("nonce") and self.finding.get("class") != "csrf"
        sessions = []
        for role in roles:
            actions = []
            if send_nonce:
                actions.append(spec["nonce"]["action"])
            if spec["template"] == "rest_route" and role != "anonymous":
                actions.append("wp_rest")
            user = 0 if role == "anonymous" else self.sandbox.users[role]
            sessions.append({"role": role, "user": user, "actions": actions})
        self.sessions = self.eval(
            "sessions", "Log in each role used by the test and create its nonces", {"sessions": sessions},
            shown=lambda out: {role: {"cookies": "<redacted>", "nonces": (value or {}).get("nonces") or {}}
                               for role, value in (out or {}).items()} if isinstance(out, dict) else out)
        for role in roles:
            entry = self.sessions.setdefault(role, {})
            for key in ("cookies", "nonces"):
                entry[key] = dict(entry.get(key) or {})  # PHP encodes an empty map as []

    def effective_spec(self):
        if self.finding.get("class") == "csrf" and self.spec.get("nonce"):
            return dict(self.spec, nonce=None)
        return self.spec

    # --- requests ------------------------------------------------------------------------

    def send(self, label, values, role, title, spec=None):
        return self.exchange(label, role, title, build_request(
            self.sandbox, spec or self.effective_spec(), values, self.sessions[role], label,
            self.control_post if values is self.control_values else self.shortcode_post))

    def exchange(self, label, role, title, request):
        responses = self.sandbox.http([request])
        if not isinstance(responses, list) or len(responses) != 1 or not isinstance(responses[0], dict):
            raise HarnessFailure("harness_error", "invalid_response", "The runner returned an unexpected reply.")
        response = responses[0]
        self.sent += 1
        body = str(response.get("body") or "")
        self.exchanges.append({
            "label": label, "title": title, "role": role, "request": redact(request),
            "response": {"status": response.get("status"), "headers": dict(response.get("headers") or {}),
                         "body": body, "body_length": len(body), "body_truncated": bool(response.get("body_truncated")),
                         "elapsed_ms": response.get("elapsed_ms"), "error": response.get("error")}})
        self.evidence["requests/%02d-%s.json" % (self.sent, label)] = json.dumps(
            {"request": redact(request), "response": _truncate_response(response)}, indent=2, default=str)
        self.observe("%s (%s)" % (title, role), _describe(response, self.marker))
        return response

    def php_errors(self):
        """The probe mu-plugin's log of PHP fatals: one message per fatal, ending ' in <file>:<line>'."""
        return (self.sandbox.read_file(PHP_ERROR_LOG) or b"").decode("utf-8", "replace")

    def marker_request(self):
        logged = len(self.php_errors())
        response = self.send("marker", self.marker_values, self.spec["role"], "Marker request")
        if response.get("error"):
            reason = "timeout" if "timeout" in response["error"].lower() else "sandbox_failed"
            raise HarnessFailure("harness_error", reason, "The marker request failed: %s" % response["error"][:200])
        fatal = self.php_errors()[logged:].strip()
        if fatal:
            self.marker_fatal = " ".join(fatal.splitlines()[0].split())[:300]
            self.observe("PHP fatal error", self.marker_fatal)
        return response

    def control_request(self):
        return self.send("control", self.control_values, self.spec["role"], "Control request")

    def baseline_request(self, overrides):
        """The plugin's ordinary use of the same request: params overridden or omitted, control values."""
        spec = self.effective_spec()
        changes = {item["name"]: item["value"] for item in overrides}
        params = [dict(param, value=changes[param["name"]]) if param["name"] in changes else param
                  for param in spec["params"] if not (param["name"] in changes and changes[param["name"]] is None)]
        response = self.send("baseline", self.control_values, spec["role"], "Baseline request",
                             dict(spec, params=params))
        if response.get("error"):
            reason = "timeout" if "timeout" in response["error"].lower() else "sandbox_failed"
            raise HarnessFailure("harness_error", reason, "The baseline request failed: %s" % response["error"][:200])
        return response

    # --- screenshots ---------------------------------------------------------------------
    # Pictures for the reader; they never feed the oracle, and a failed one is recorded, not raised.

    def capture(self, label, role, when, item, shown_path):
        number = len(self.shots) + 1
        entry = {"label": label, "role": role, "when": when, "path": shown_path, "status": None, "file": None,
                 "error": None}
        self.shots.append(entry)
        try:
            reply = self.sandbox.screenshot(dict(item, label=label, markers=[self.marker]))
            if not isinstance(reply, dict):
                raise ValueError("unexpected reply")
            entry["status"] = reply.get("status")
            entry["path"] = str(reply.get("path") or shown_path)[:300]
            if reply.get("png") is None:
                raise ValueError(str(reply.get("error") or "no image")[:200])
            data = base64.b64decode(reply["png"], validate=True)
            slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40] or "page"
            entry["file"] = "screenshots/%02d-%s.png" % (number, slug)
            self.evidence[entry["file"]] = data
        except Exception as error:  # A sandbox or rendering failure costs the picture, never the result.
            entry["error"] = str(error)[:200] or type(error).__name__

    def capture_pages(self, when):
        """The spec's pages for this moment, fetched as each page's role with this run's values."""
        for shot in self.spec["screenshots"]:
            if shot["when"] != when:
                continue
            target = urllib.parse.urlsplit(expand(shot["path"], self.marker_values))
            request = _request(shot["label"], "GET", target.path or "/", dict(urllib.parse.parse_qsl(target.query)),
                               None, None, {}, self.sessions[shot["role"]])
            shown = target.path + ("?" + target.query if target.query else "")
            self.capture(shot["label"], shot["role"], when, {"request": request}, shown)

    def capture_responses(self, obs):
        """The marker (and compare) response the oracle judged, rendered when it is a web page."""
        for key, title, role in (("marker_response", "Marker response", self.spec["role"]),
                                 ("compare", "Compare response", (self.spec["oracle"].get("compare_role")))):
            response = obs.get(key)
            if not isinstance(response, dict) or response.get("error") or "text/html" not in str(
                    (response.get("headers") or {}).get("content-type", "")).lower():
                continue
            label = key.split("_")[0]
            request = next((item["request"] for item in reversed(self.exchanges) if item["label"] == label), {})
            self.capture(title, role, "after", {"html": str(response.get("body") or "")},
                         str(request.get("path") or "/"))

    def describe_observation(self):
        observe = self.spec["oracle"]["observe"]
        kind = observe["type"]
        if kind == "post_count":
            what = "Number of %s posts %s" % (observe["name"], "with status %s" % observe["key"] if observe["key"]
                                              else "in live statuses")
        elif kind == "post":
            what = "Fixture post #%s" % self.post_id
        elif kind == "option_key":
            what = "Option %s[%s]" % (observe["name"], observe["key"])
        elif kind == "option":
            what = "Option %s" % observe["name"]
        else:
            what = "File %s" % expand(observe.get("name") or "{{MARKER_WRITE}}", self.marker_values)
        return "%s, expected to be %s" % (what, observe["expect"])

    def observe_state(self):
        observe = self.spec["oracle"]["observe"]
        if observe["type"] == "file":
            path = expand(observe.get("name") or "{{MARKER_WRITE}}", self.marker_values)
            data = self.sandbox.read_file(path)
            return None if data is None else data.decode("utf-8", "replace")
        payload = {"type": observe["type"], "name": observe.get("name"), "key": observe.get("key"),
                   "id": self.post_id}
        return self.eval("observe", "Read the watched state", payload)["v"]

    # --- main ----------------------------------------------------------------------------

    def execute(self):
        spec, kind = self.spec, self.spec["oracle"]["kind"]
        self.evidence["spec.json"] = json.dumps(spec, indent=2)
        self.prepare_files()
        self.create_fixtures()
        self.evidence["fixtures.json"] = json.dumps(
            {"marker": self.marker, "control_token": self.control_token, "values": self.marker_values,
             "control_values": self.control_values, "fixtures": self.fixture_rows,
             "users": dict(getattr(self.sandbox, "users", {}) or {})}, indent=2)
        if self.fixture_rows:
            self.observe("Fixtures", "; ".join("%s%s" % (row["kind"], " #%s" % row["id"] if row.get("id") else
                                                        " " + str(row.get("name", ""))) for row in self.fixture_rows))
        self.create_sessions()
        # Before any request and before the watched state is read, so a page view cannot move the baseline.
        self.capture_pages("before")
        obs = {"marker": self.marker, "control_token": self.control_token, "values": self.marker_values}
        if kind == "state_change":
            # Only the claimed change on the watched state counts, and not when the plugin's ordinary use (the
            # baseline, sent first) already makes it. A replay with other marker values would make the same
            # change as the marker request, so no separate control is sent.
            obs["expect"] = spec["oracle"]["observe"]["expect"]
            obs["observed"] = self.describe_observation()
            self.observe("Watched", obs["observed"])
            obs["before"] = self.observe_state()
            baseline = spec["oracle"].get("baseline")
            if baseline is not None:
                obs["baseline_response"] = self.baseline_request(baseline)
                obs["baseline_after"] = self.observe_state()
            obs["marker_response"] = self.marker_request()
            obs["after"] = self.observe_state()
        else:
            # Without a placeholder in the request the control would be the marker request again, so it could
            # not tell the two apart; the marker then lives only in fixture content and the compare role checks it.
            if confirm_protocol.PLACEHOLDER.search(json.dumps(spec["params"])):
                obs["control"] = self.control_request()
            else:
                self.observe("Control request", "Skipped: the request carries no marker, only the fixture content does.")
            if kind == "file_write" and self.sandbox.read_file(self.marker_values["MARKER_WRITE"]) is not None:
                raise HarnessFailure("harness_error", "sandbox_failed", "The marker path existed before the request.")
            if kind == "query_log":
                self.sandbox.mark_query_log()
            obs["marker_response"] = self.marker_request()
            if kind == "differential_content":
                compare_role = spec["oracle"]["compare_role"]
                obs["compare"] = self.send("compare", self.marker_values, compare_role, "Compare request")
            elif kind == "query_log":
                obs["query_log"] = self.sandbox.query_log() or ""
                self.evidence["logs/query.log"] = obs["query_log"][:EVIDENCE_LOG_CAP]
            elif kind == "listener":
                obs["hits"] = self.sandbox.listener_hits() or []
                self.evidence["logs/listener-hits.json"] = json.dumps(obs["hits"][:200], indent=2)[:EVIDENCE_LOG_CAP]
            elif kind == "file_write":
                obs["write_exists"] = self.sandbox.read_file(self.marker_values["MARKER_WRITE"]) is not None
            elif kind == "unserialize":
                data = self.sandbox.read_file(PROBE_LOG)
                obs["probe_log"] = (data or b"").decode("utf-8", "replace")
        decision = confirm_oracles.decide(kind, obs)
        if decision[0] != "confirmed" and self.marker_fatal:
            # Silence after a crash says nothing about the finding: the code under test may never have run.
            decision = ("not_testable", "plugin_crashed",
                        "The marker request stopped with a PHP fatal error: %s" % self.marker_fatal)
        self.oracle_summary = confirm_oracles.summarize(kind, obs, decision)
        self.evidence["oracle.json"] = json.dumps(self.oracle_summary, indent=2, default=str)
        self.observe("Oracle %s" % kind, decision[2])
        self.collect_logs()
        # After the decision, so nothing captured here can change it.
        self.capture_responses(obs)
        self.capture_pages("after")
        return decision

    def collect_logs(self):
        for name, path in (("logs/probe.log", PROBE_LOG), ("logs/php-errors.log", PHP_ERROR_LOG)):
            try:
                data = self.sandbox.read_file(path)
            except Exception:
                data = None
            if data:
                self.evidence[name] = data[:EVIDENCE_LOG_CAP].decode("utf-8", "replace")


# The marker in the place where the neutral value stood. It ends the string, adds a comment with the token and starts
# the string again. The database joins the strings, so the statement keeps its meaning.
PAGE_VALUES = {"'": "%s'/*%s*/'", '"': '%s"/*%s*/"', "": "%s/*%s*/"}
MISSING = (1146, 1054)  # no such table, no such column
# Results that a missing table or column can cause.
REPAIRABLE = ("statement_refused", "condition_unmet", "page_crashed")
MAX_REPAIRS = 8


def statement_shape(sql):
    """The statement without its values and spaces, to compare a logged statement with one from the code."""
    shape = []
    for token in tokens_of(sql):
        text = "?" if token.kind == "string" or token.kind == "word" and token.text[0].isdigit() else token.text.lower()
        if text != "?" or shape[-1:] != ["?"]:
            shape.append(text)
    return shape


FIRST_NEW_VALUE = 21


class PageRun(Run):
    """One test of a page of a standalone application, without login. `path` is the page's URL path. `check` has the
    SQL statements of the application (protocol: schema_check), or is None."""

    def __init__(self, sandbox, spec, finding, run_id, path, check):
        super().__init__(sandbox, spec, finding, run_id)
        self.path, self.check = path, check
        self.additions = []
        self.small_numbers = itertools.count(FIRST_NEW_VALUE)

    def schema_use(self):
        # The marker of these tests is not stored, or its stored type cannot block the flaw.
        return {"database": "repaired" if self.additions else "supplied", "additions": self.additions,
                "guessed_type": False}

    def new_values(self):
        """New tokens and numbers for each attempt. The numbers match no row, and each is used once."""
        self.marker, self.control_token = new_token(), new_token()
        first = secrets.randbelow(8 * 10 ** 8) + 10 ** 8
        self.control_values, self.marker_values = [
            {**{key: build_values(token)[key] for key in ("MARKER", "MARKER_TAG")}, "MARKER_VALUE": str(number),
             "NEW_VALUE": str(next(self.small_numbers))}
            for token, number in ((self.control_token, first), (self.marker, first + 1))]

    def send(self, label, values, role, title, spec=None):
        fields = {"query": {}, "body": {}}
        for param in self.spec["params"]:
            fields[param["location"]][param["name"]] = expand(param["value"], values)
        body = fields["body"] if self.spec["method"] == "POST" else None
        title += " after schema repair" if self.additions else ""
        return self.exchange(label, role, title, _request(label, self.spec["method"], self.path, fields["query"], body,
                                                          None, {}, {"cookies": {}}))

    def recorded(self, name, send, value):
        """Send one request, and read which statements the database got and which it refused."""
        if self.check is None and self.spec["oracle"]["kind"] != "query_accepted":
            return send(), {"value": value, "statements": []}
        self.sandbox.mark_sql()
        response = send()
        log, errors = self.sandbox.sql_record()
        self.evidence["logs/%02d-%s-query.log" % (self.sent, name)] = log[:EVIDENCE_LOG_CAP]
        self.evidence["logs/%02d-%s-sql-errors.log" % (self.sent, name)] = errors[:EVIDENCE_LOG_CAP]
        return response, {"value": value, "statements": confirm_oracles.read_statements(log, errors)}

    def attempt(self):
        """A neutral request, the marker request and the decision. Returns (observations, decision)."""
        self.new_values()
        self.marker_fatal = None
        kind = self.spec["oracle"]["kind"]
        obs = {"marker": self.marker, "control_token": self.control_token, "values": self.marker_values,
               "statement": self.spec["oracle"]["statement"]}
        neutral, number = self.control_values["MARKER_VALUE"], self.marker_values["MARKER_VALUE"]
        obs["control"], obs["neutral"] = self.recorded("neutral", self.control_request, neutral)
        if kind == "query_accepted":
            seen = next(iter(confirm_oracles.page_statements(obs, "neutral")), {"sql": ""})
            form = PAGE_VALUES.get(confirm_oracles.value_place(seen["sql"], neutral), PAGE_VALUES["'"])
            self.marker_values["MARKER_VALUE"] = form % (number, self.marker)
        obs["marker_response"], obs["attack"] = self.recorded("marker", self.marker_request, number)
        return obs, self.judge(kind, obs)

    def judge(self, kind, obs):
        decision = confirm_oracles.decide(kind, obs)
        status = obs["marker_response"].get("status") or 0
        if decision[0] == "confirmed" or decision[1] in ("statement_refused", "control_matched"):
            return decision
        if self.marker_fatal or status >= 500:
            return ("not_testable", "page_crashed", "The marker request stopped with a PHP fatal error: %s"
                    % self.marker_fatal if self.marker_fatal else "The page answered HTTP %s." % status)
        if kind == "html_marker" and self.marker[3:] not in (obs["marker_response"].get("body") or "") \
                and (self.spec["conditions"] or not 200 <= status < 300):
            decision = ("not_testable", "condition_unmet", "The page answered HTTP %s and did not show the value, so the "
                        "code possibly did not run." % status)
        if decision[1] == "condition_unmet" and self.spec["conditions"]:
            condition = self.spec["conditions"][-1]
            decision = (*decision[:2], "%s The test does not control this condition: `%s` (%s line %d)." % (
                decision[2], condition["text"][:160], condition["path"][-120:], condition["line"]))
        return decision

    def missing_statements(self, obs):
        """The statements that the finding needs and that the database refused, because a table or column is missing.

        They are the finding's own statement when the page sent it. When not, they are the statements that failed
        before it, because the page stopped there or took another branch."""
        sent = obs["neutral"]["statements"] + obs["attack"]["statements"]
        own = []
        if obs["statement"]:
            own = confirm_oracles.page_statements(obs, "neutral") + confirm_oracles.page_statements(obs, "attack")
        shapes = [statement_shape(item["sql"]) for item in own or sent if item["error"]
                  and item["error"]["code"] in MISSING]
        return [item for item in self.check["statements"] if item["sql"] is not None
                and statement_shape(item["sql"]) in shapes]

    def execute(self):
        self.evidence["spec.json"] = json.dumps(self.spec, indent=2)
        kind = self.spec["oracle"]["kind"]
        obs, decision = self.attempt()
        for _ in range(MAX_REPAIRS):
            # The supplied database first. Only what this finding needs is added, and only when it is missing.
            needed = self.missing_statements(obs) if decision[1] in REPAIRABLE and self.check else []
            added = self.sandbox.add_missing(self.check, needed) if needed else []
            if not added:
                break
            self.observe("Supplied database" if not self.additions else "Database after repair", decision[2])
            self.additions += added
            self.observe("Added to the database", ", ".join(
                "table %s" % item["table"] if item["column"] is None else "column %s.%s" % (item["table"], item["column"])
                for item in added))
            obs, decision = self.attempt()
        self.oracle_summary = confirm_oracles.summarize(kind, obs, decision)
        self.evidence["oracle.json"] = json.dumps(self.oracle_summary, indent=2, default=str)
        self.observe("Oracle %s" % kind, decision[2])
        self.collect_logs()
        self.capture_responses(obs)
        return decision


def run_page_test(sandbox, spec, finding, run_id, path, check):
    """Like run_test, for a page. The outcome also has `schema`, the database that the result applies to."""
    outcome, run = _guarded(lambda: PageRun(sandbox, spec, finding, run_id, path, check), spec, finding)
    return dict(outcome, schema=run.schema_use()) if run is not None and outcome["result"] != "harness_error" else outcome


def _outcome(result, reason, detail, run):
    transcript = None
    if run is not None:
        try:
            transcript = run.transcript()
        except (TypeError, ValueError, KeyError):
            transcript = None
    evidence = dict(run.evidence) if run else {}
    if transcript is not None:
        evidence["transcript.json"] = json.dumps(transcript, indent=2)
    return {"result": result, "reason": reason, "detail": str(detail)[:confirm_protocol.LIMITS["detail"]],
            "observations": run.observations[:confirm_protocol.MAX_OBSERVATIONS] if run else [],
            "evidence": evidence, "transcript": transcript}


def run_test(sandbox, spec, finding, run_id):
    return _guarded(lambda: Run(sandbox, spec, finding, run_id), spec, finding)[0]


def _guarded(make_run, spec, finding):
    """Validate and execute one run. Returns (outcome, run or None) and never raises."""
    run = None
    try:
        problem = confirm_protocol.validate_spec(spec, finding)
        run = make_run()
        if problem:
            return _outcome("not_testable", "spec_rejected", problem, run), run
        result, reason, detail = run.execute()
        return _outcome(result, reason, detail, run), run
    except HarnessFailure as failure:
        return _outcome(failure.result, failure.reason, failure.detail, run), run
    except subprocess.TimeoutExpired:
        return _outcome("harness_error", "timeout", "A sandbox command timed out.", run), run
    except Exception as error:
        return _outcome("harness_error", "sandbox_failed", "%s: %s" % (type(error).__name__, str(error)[:300]), run), run
