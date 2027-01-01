"""ClickHouse access for the netsight workers (stdlib only).

    import chauth
    CLICKHOUSE = chauth.opener(CH_URL)
    CLICKHOUSE.open(request, timeout=60)

Reads CH_USER / CH_PASSWORD from the environment (the pod gets the password from the
netsight-clickhouse-auth Secret) and adds them as X-ClickHouse-User / X-ClickHouse-Key headers to this
opener's requests to CH_URL. Nothing is installed globally: urllib.request.urlopen and download.py (Loki,
cytr.io, blocklists, ...) don't know about them.
Headers rather than URL parameters, so the password never shows up in a logged URL.
With neither variable set, nothing is added (a local ClickHouse without passwords).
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


def opener(ch_url):
    return urllib.request.build_opener(
        _ClickHouseAuth(ch_url, os.environ.get("CH_USER", ""), os.environ.get("CH_PASSWORD", "")))
