#!/usr/bin/env python3
"""Starter script of CodeVisor for a bug that no CodeVisor test confirmed. It needs Python 3 only.

Use it only on systems that you are authorised to test.

    python poc.py --target http://host/folder/

This script proves nothing by itself. Set REQUEST, put your test value into a field, and write the check in main().
CodeVisor filled in what it read from the code. Compare it with the code before you rely on it.
"""

import argparse
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request

FINDING = None

REQUEST = None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Show a redirect instead of following it."""

    def redirect_request(self, *args):
        return None


# Cookies stay between requests, so you can send a login first.
OPENER = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def send(target, method, path, query=None, body=None, cookies=None):
    """Send one request. Returns (status, headers, text)."""
    url = target.rstrip("/") + "/" + urllib.parse.quote(path, safe="/%")
    if query:
        url += "?" + urllib.parse.urlencode(query)
    data = urllib.parse.urlencode(body or {}).encode() if method != "GET" else None
    request = urllib.request.Request(url, data=data, method=method)
    if cookies:
        request.add_header("Cookie", urllib.parse.urlencode(cookies).replace("&", "; "))
    try:
        response = OPENER.open(request, timeout=20)
    except urllib.error.HTTPError as error:  # a 3xx, 4xx or 5xx answer
        response = error
    with response:
        return response.status, response.headers, response.read(2 * 1024 * 1024).decode("utf-8", "replace")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="address of the application, with its folder")
    options, _ = parser.parse_known_args()  # CodeVisor also gives --yes
    print("Test:", FINDING["title"])

    status, headers, text = send(options.target, **REQUEST)
    print("HTTP", status)
    print(headers)
    print(text[:4000])

    # Write your check here, for example:
    # print("Vulnerable" if "cvm-test" in text else "Not observed")


if __name__ == "__main__":
    main()
