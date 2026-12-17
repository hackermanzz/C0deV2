"""Fixed vocabulary between Studio's Connect buttons and the workstation connector.

Only these words cross the boundary: an account name, an operation and a state.
No command text, path, URL or credential is ever exchanged.
"""

ACCOUNTS = ("codex", "claude")
OPERATIONS = ("connect", "disconnect")
# off: not chosen · starting: checking the CLI sign-in · signing_in: the provider's sign-in window is open
# signed_out: sign-in was not completed · needs_cli: the CLI is not installed · on: serving its models
STATES = ("off", "starting", "signing_in", "signed_out", "needs_cli", "on")
# Review provider ids each account serves once connected.
ACCOUNT_PROVIDERS = {"codex": ("codex",), "claude": ("claude_code", "claude_code_opus")}
MAX_MESSAGE = 1024


def validate_command(message):
    """True for "status" or {"op": connect|disconnect, "account": <account>} with nothing else."""
    if message == "status":
        return True
    return (isinstance(message, dict) and message.keys() == {"op", "account"}
            and message["op"] in OPERATIONS and message["account"] in ACCOUNTS)


def validate_report(report):
    """Return a copy of a host report {account: state} or raise ValueError."""
    if not isinstance(report, dict) or report.keys() != set(ACCOUNTS):
        raise ValueError("Invalid connector report")
    if not all(isinstance(state, str) and state in STATES for state in report.values()):
        raise ValueError("Invalid connector state")
    return {account: report[account] for account in ACCOUNTS}


def validate_status(reply):
    """Normalise a link status reply to {"connector": False} or {"connector": True, "accounts": {...}}."""
    if isinstance(reply, dict) and reply.get("connector") is True and reply.keys() == {"connector", "accounts"}:
        try:
            return {"connector": True, "accounts": validate_report(reply["accounts"])}
        except ValueError:
            pass
    return {"connector": False}
