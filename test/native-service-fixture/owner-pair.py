"""Exercise pairing on the disposable native host using its real peer UIDs."""

import http.client
import json
import re
import sys

from woltspace.owner_startup import request_code


def request(method, path, payload=None, *, bearer=None, site="same-origin"):
    port = 882
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        headers = {"Origin": f"http://127.0.0.1:{port}", "Sec-Fetch-Site": site}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer}"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read(8192)
    finally:
        connection.close()


def owner():
    status, html = request("GET", "/")
    assert status == 200 and b"<h1>Folder sharing</h1>" in html
    code = request_code()
    assert isinstance(code, str) and re.fullmatch("[0-9a-f]{32}", code)
    assert request("POST", "/pair", {"code": code}, site="cross-site")[0] == 403
    status, raw = request("POST", "/pair", {"code": code})
    assert status == 200
    reply = json.loads(raw)
    bearer = reply.get("token")
    assert reply.get("result") == "ok" and isinstance(bearer, str)
    assert request("POST", "/pair", {"code": code})[0] == 403
    assert request("POST", "/pair-end", {}, bearer=bearer)[0] == 200
    assert request("POST", "/pair-end", {}, bearer=bearer)[0] == 403
    print("PASS owner pairing, origin check, code consumption and sign-out")


if __name__ == "__main__":
    if sys.argv[1:] == ["owner"]:
        owner()
    elif sys.argv[1:] == ["other"]:
        assert request_code() is None
        print("PASS another account cannot issue an owner pairing code")
    else:
        sys.exit(1)
