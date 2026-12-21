"""Fixed vocabulary between Studio's Connect buttons and the Docker accounts service.

Only these words cross the boundary: an account name, an operation and, for Claude, its one-time sign-in code.
No command text, path or URL is ever exchanged.
"""

import re

ACCOUNTS = ("codex", "claude")
OPERATIONS = ("connect", "disconnect")
# Review provider ids each account serves once connected.
ACCOUNT_PROVIDERS = {"codex": ("codex",), "claude": ("claude_code", "claude_code_opus")}


def valid_return_code(value):
    """Single-line Claude Code authorization response, only for the Docker login socket."""
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.~-]{8,512}(?:#[A-Za-z0-9_.~-]{1,256})?", value) is not None
