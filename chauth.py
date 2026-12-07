"""ClickHouse credentials for the netsight workers (stdlib only).

    import chauth; chauth.install(CH_URL)

Reads CH_USER / CH_PASSWORD from the environment (the pod gets the password from the
netsight-clickhouse-auth Secret) and adds them as X-ClickHouse-User / X-ClickHouse-Key headers to every
urllib request whose URL starts with CH_URL, and to no other request (Loki, cytr.io, blocklists, ...).
Headers rather than URL parameters, so the password never shows up in a logged URL.
With neither variable set, nothing changes (a local ClickHouse without passwords).
"""
import os
import urllib.request


class _ClickHouseAuth(urllib.request.BaseHandler):
    handler_order = 100

    def __init__(self, prefix, user, password):
        self.prefix, self.user, self.password = prefix.rstrip("/"), user, password

    def http_request(self, req):
        if req.full_url.startswith(self.prefix + "/") or req.full_url == self.prefix:
            if self.user:
                req.add_unredirected_header("X-ClickHouse-User", self.user)
            if self.password:
                req.add_unredirected_header("X-ClickHouse-Key", self.password)
        return req

    https_request = http_request


def install(ch_url):
    user, password = os.environ.get("CH_USER", ""), os.environ.get("CH_PASSWORD", "")
    if user or password:
        urllib.request.install_opener(urllib.request.build_opener(_ClickHouseAuth(ch_url, user, password)))
