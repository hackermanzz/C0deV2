"""Get the same request token that a browser receives on the upload page."""

import re


def request_headers(client):
    with client.get("/") as page:
        assert page.status_code == 200, page.status_code
        token = re.search(rb'<meta name="codevisor-request-token" content="([0-9a-f]{64})">', page.data)
        assert token, "The upload page did not provide a request token"
        return {"X-Codevisor-Request-Token": token[1].decode("ascii")}
