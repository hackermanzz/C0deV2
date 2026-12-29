"""Shared vocabulary for the tool-free model review protocol."""

from codevisor.review.triage_protocol import MODEL_ID

# claude_code uses the host's signed-in Claude Code through the broker (no API key).
CLAUDE_CODE_PROVIDER = "claude_code"
CLAUDE_CODE_LABEL = "Claude (Claude Code)"
# Older revisions and queued jobs name this provider. The broker serves it from the same Claude account.
CLAUDE_CODE_OPUS_PROVIDER = "claude_code_opus"
CLAUDE_CODE_OPUS_LABEL = "Claude Opus (Claude Code)"
CLAUDE_CODE_PROVIDERS = (CLAUDE_CODE_PROVIDER, CLAUDE_CODE_OPUS_PROVIDER)
PROVIDERS = {"local": "Local model", "codex": "Codex (ChatGPT)", "claude": "Claude",
             CLAUDE_CODE_PROVIDER: CLAUDE_CODE_LABEL, CLAUDE_CODE_OPUS_PROVIDER: CLAUDE_CODE_OPUS_LABEL,
             "off": "Static analysis only"}
MAX_MODELS = 40
CATEGORIES = {
    "query": "Query parameters", "form": "Form data", "cookies": "Cookies",
    "request": "Combined request", "headers": "HTTP headers", "body": "Raw request body",
    "files": "File uploads", "server": "Server and request metadata", "process": "Process input",
    "framework": "WordPress entry registrations",
}
INPUT_RULES = {
    "request_global", "server_header", "header_function", "input_filter", "rest_route",
    "console_input", "input_stream", "wordpress_action", "filtered_header", "environment_header", "environment",
}
OPERATIONS = {
    "ASSIGN", "CONCAT", "ADD", "SUB", "MUL", "QM_ASSIGN", "FETCH_DIM_R",
    "SEND_VAR", "SEND_VAR_EX", "RECV", "RETURN", "DO_FCALL", "DO_UCALL", "DO_FCALL_BY_NAME",
}
REVIEW_GUIDANCE = {
    "output_context": "Check where the value is displayed and apply encoding for that output context.",
    "input_constraints": "Check the accepted input type and shape, then verify encoding at output.",
    "more_context": "Inspect surrounding code to establish where the value originates and how it is used.",
    "entry_boundary": "Inspect the entry condition and validate and authorize values at the application boundary.",
}
MAX_FACTS = 16
FOLLOWUPS = {
    "trace_use": "Follow the value to its first use and check for validation on every path.",
    "check_type": "Confirm the expected type and allowed values before use.",
    "check_failure": "Check that rejected or missing values stop processing or use a safe fallback.",
    "check_filter": "Inspect the filter and its options, then confirm the code uses the returned value.",
    "check_output": "Compare the encoding with the final output context and check for later decoding.",
}
HANDLING_CHECKS = {
    "unseen": ("trace_use", "check_type"),
    "default_raw": ("check_type", "trace_use"),
    "unknown_filter": ("check_filter", "trace_use"),
    "validation": ("check_failure", "check_type"),
    "sanitization": ("check_filter", "trace_use"),
    "encoding": ("check_output", "trace_use"),
}
CONTROL_SHAPES = {"builtin": "php_name", "custom": "project_return", "framework": "framework_name",
                  "unknown": "uncertain"}
CONTROL_OPERATIONS = {"validation": "predicate", "sanitization": "filter_transform", "encoding": "escape",
                      "default_raw": "raw", "unknown_filter": "unspecified"}
MAX_BYTES = 24_576
MODEL_TIMEOUT = 45
CODEX_TIMEOUT = 90
CLAUDE_CODE_TIMEOUT = 120
SYSTEM = (
    "Review bounded PHP evidence for defensive source understanding. Records have integer IDs. "
    "For flow records choose output_context, input_constraints, or more_context and check none. "
    "For input records choose entry_boundary or more_context and choose check anchor or syntax. "
    "When handling is supplied, assess the preliminary sanitization evidence and select a followup. "
    "Prioritize default_raw and unseen for boundary review. Unseen means no recognized nearby check. "
    "A possible control does not establish safety. Choose the most useful next check for each input. "
    "For control records classify focus as builtin for php_name, custom for a project_return wrapper, "
    "framework for framework_name, or unknown. Classify check as validation for a predicate, sanitization "
    "for a filter_transform, encoding for escape, default_raw for raw, or unknown_filter when uncertain. "
    "An anchor check verifies saved source bytes. A syntax check additionally reparses the source evidence. "
    "Return a JSON object with one key for each ID, such as record_1 for ID 1. "
    "Each record must contain focus and check."
)
REVIEW_CHOICES = {
    "flow": (("output_context", "input_constraints", "more_context"), ("none",)),
    "input": (("entry_boundary", "more_context"), ("anchor", "syntax")),
}


def valid_models(value):
    """The models an account can use, first one is the default: [{"id", "label"}]."""
    return (isinstance(value, list) and 1 <= len(value) <= MAX_MODELS
            and all(isinstance(item, dict) and item.keys() == {"id", "label"}
                    and isinstance(item["id"], str) and MODEL_ID.fullmatch(item["id"])
                    and isinstance(item["label"], str) and 1 <= len(item["label"]) <= 60 and item["label"].isprintable()
                    for item in value)
            and len({item["id"] for item in value}) == len(value))


def _choices(fact):
    if fact["kind"] != "control":
        return REVIEW_CHOICES[fact["kind"]]
    # A reviewer can withhold agreement, but cannot invent a different provenance.
    origins = tuple(key for key, value in CONTROL_SHAPES.items() if value == fact["shape"] or key == "unknown")
    roles = tuple(key for key, value in CONTROL_OPERATIONS.items()
                  if value == fact["operation"] or key == "unknown_filter")
    return origins, roles


def response_schema(facts):
    properties = {}
    for fact in facts:
        focuses, checks = _choices(fact)
        properties[f"record_{fact['id']}"] = {
            "type": "object", "additionalProperties": False, "required": ["focus", "check"],
            "properties": {"focus": {"type": "string", "enum": list(focuses)},
                           "check": {"type": "string", "enum": list(checks)}},
        }
        if "handling" in fact:
            record = properties[f"record_{fact['id']}"]
            record["required"].append("followup")
            record["properties"]["followup"] = {"type": "string", "enum": list(HANDLING_CHECKS[fact["handling"]])}
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def _valid_fact(fact):
    if not isinstance(fact, dict) or type(fact.get("id")) is not int or not 1 <= fact["id"] <= MAX_FACTS:
        return False
    if set(fact) == {"id", "kind", "shape", "operation"} and fact["kind"] == "control":
        return fact["shape"] in CONTROL_SHAPES.values() and fact["operation"] in CONTROL_OPERATIONS.values()
    if set(fact) - {"handling"} == {"id", "kind", "category", "rule"} and fact["kind"] == "input":
        return (isinstance(fact["category"], str) and fact["category"] in CATEGORIES
                and ("handling" not in fact or isinstance(fact["handling"], str) and fact["handling"] in HANDLING_CHECKS)
                and isinstance(fact["rule"], str) and fact["rule"] in INPUT_RULES)
    if set(fact) == {"id", "kind", "source", "operations", "sink", "cross_file"} and fact["kind"] == "flow":
        operations = fact["operations"]
        return (fact["source"] == "request input" and fact["sink"] == "ECHO" and type(fact["cross_file"]) is bool
                and isinstance(operations, list) and len(operations) <= 24
                and all(isinstance(op, str) and op in OPERATIONS for op in operations))
    return False


def validate_facts(facts):
    return (isinstance(facts, list) and 0 < len(facts) <= MAX_FACTS and all(_valid_fact(fact) for fact in facts)
            and len({fact["id"] for fact in facts}) == len(facts))


def parse_reviews(payload, facts):
    known = {f"record_{fact['id']}": fact for fact in facts}
    if not isinstance(payload, dict) or payload.keys() != known.keys():
        raise ValueError("Malformed model response")
    reviews = {}
    for key, fact in known.items():
        item = payload[key]
        fields = {"focus", "check", "followup"} if "handling" in fact else {"focus", "check"}
        if not isinstance(item, dict) or set(item) != fields:
            raise ValueError("Malformed model review")
        focus, check = item["focus"], item["check"]
        focuses, checks = _choices(fact)
        if focus not in focuses or check not in checks:
            raise ValueError("Unexpected model focus or check")
        if "handling" in fact and item["followup"] not in HANDLING_CHECKS[fact["handling"]]:
            raise ValueError("Unexpected input followup")
        reviews[fact["id"]] = focus, check, item.get("followup")
    return reviews
