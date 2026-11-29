#!/usr/bin/python3 -I
# SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
# SPDX-License-Identifier: Apache-2.0
"""The lab NetBird control plane's REST API, for tests/mesh/lab.sh. Runs on a lab VM, which
reaches the control plane at 10.0.2.2 (the issuer's address).

  nbapi.py <port> setup <email> <password>                 create the owner (once)
  nbapi.py <port> call <email> <password> <METHOD> <path> [<json>]   one API call as the owner; prints the JSON

The owner signs in through the embedded identity provider with the authorization code flow
(PKCE) as the CLI client does, without a browser: the login form is posted directly.
"""
from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import json
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

REDIRECT = "http://localhost:53000/"


def request(base: str, method: str, path: str, body=None, token: str | None = None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, method=method, headers=headers,
                                 data=json.dumps(body).encode() if body is not None else None)
    raw = urllib.request.urlopen(req).read()
    return json.loads(raw) if raw.strip() else None


class StopAtRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        if newurl.startswith(REDIRECT):
            raise urllib.error.HTTPError(newurl, code, "redirected to the CLI address", hdrs, fp)
        return super().redirect_request(req, fp, code, msg, hdrs, newurl)


def token(base: str, email: str, password: str) -> str:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), StopAtRedirect)
    q = urllib.parse.urlencode({"client_id": "netbird-cli", "redirect_uri": REDIRECT, "response_type": "code",
                                "scope": "openid profile email offline_access", "code_challenge": challenge,
                                "code_challenge_method": "S256", "state": "lab"})
    page = op.open(f"{base}/oauth2/auth?{q}")
    form_url, html = page.geturl(), page.read().decode()
    m = re.search(r'<form[^>]*action="([^"]+)"', html)
    action = urllib.parse.urljoin(form_url, m.group(1).replace("&amp;", "&")) if m else form_url
    try:
        op.open(action, urllib.parse.urlencode({"login": email, "password": password}).encode())
    except urllib.error.HTTPError as e:
        if not e.filename.startswith(REDIRECT):
            raise
        code = urllib.parse.parse_qs(urllib.parse.urlparse(e.filename).query)["code"][0]
    else:
        sys.exit("the login did not redirect to the CLI address")
    t = json.load(urllib.request.urlopen(urllib.request.Request(f"{base}/oauth2/token", data=urllib.parse.urlencode({
        "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": "netbird-cli",
        "code_verifier": verifier}).encode())))
    return t["access_token"]


def main() -> None:
    base = f"http://10.0.2.2:{sys.argv[1]}"
    verb, email, password = sys.argv[2], sys.argv[3], sys.argv[4]
    if verb == "setup":
        request(base, "POST", "/api/setup", {"email": email, "password": password, "name": "lab owner"})
        return
    method, path = sys.argv[5], sys.argv[6]
    body = json.loads(sys.argv[7]) if len(sys.argv) > 7 and sys.argv[7] else None
    print(json.dumps(request(base, method, path, body, token(base, email, password))))


if __name__ == "__main__":
    main()
