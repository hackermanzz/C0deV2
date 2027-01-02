"""Steps that a browser does: get the request token, and open each file row of a findings list."""

import re


def request_headers(client):
    with client.get("/") as page:
        assert page.status_code == 200, page.status_code
        token = re.search(rb'<meta name="codevisor-request-token" content="([0-9a-f]{64})">', page.data)
        assert token, "The upload page did not provide a request token"
        return {"X-Codevisor-Request-Token": token[1].decode("ascii")}


def open_files(load, url):
    """The findings page after a click on each closed file row. ``load`` returns the parsed page of a URL."""
    page = load(url)
    while rows := page.xpath("//a[@class='file-link'][@aria-expanded='false']/@href"):
        page = load(rows[0])
    return page
