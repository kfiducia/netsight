"""Requests to sites outside the cluster (the ASN table, blocklists, cytr.io), stdlib only.

    import download
    data = download.read(url_or_request, max_bytes=16 << 20, timeout=30, total=120)

Like urllib.request.urlopen(...).read(), except that
- redirects are followed to public http(s) addresses only. The URL you configure may be anywhere, such as a
  list on your own web server; if that server redirects, configure the final URL;
- the answer may be at most max_bytes long and has to arrive within `total` seconds (`timeout` is for each wait).
"""
import http.client
import ipaddress
import socket
import time
import urllib.error
import urllib.request

# Not for a download either, whatever is_global says: old site-local, IPv4 inside IPv6 (compatible, translated, NAT64, 6to4).
_NOT_PUBLIC = [ipaddress.ip_network(n) for n in ("fec0::/10", "::/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16")]


def _is_public(addr):
    ip = ipaddress.ip_address(addr.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast and not any(ip in n for n in _NOT_PUBLIC if n.version == ip.version)


def _connect_public(address, timeout=None, source_address=None, **_):
    """socket.create_connection, for a host whose addresses are all public. Connects to the addresses it
    checked rather than looking the name up again."""
    host, port = address
    addrs = list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    for addr in addrs:
        if not _is_public(addr):
            raise OSError(f"redirected to {host}, which is not a public address; configure the final URL")
    err = OSError(f"no address for {host}")
    for addr in addrs:
        try:
            return socket.create_connection((addr, port), timeout, source_address)
        except OSError as e:
            err = e
    raise err


def _connection(cls, req):
    """cls for do_open(); a redirected request connects through _connect_public. (Through a proxy, the
    connection goes to the proxy, and the proxy decides what it can reach.)"""
    def make(*args, **kwargs):
        conn = cls(*args, **kwargs)
        if getattr(req, "redirected", False) and not (req.has_proxy() or req._tunnel_host):
            conn._create_connection = _connect_public
        return conn
    return make


class _HTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_connection(http.client.HTTPConnection, req), req)


class _HTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_connection(http.client.HTTPSConnection, req), req, context=self._context)


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            if new.type not in ("http", "https"):
                raise urllib.error.HTTPError(req.full_url, code, f"redirected to a {new.type} URL", headers, fp)
            new.redirected = True
        return new


_opener = urllib.request.build_opener(_HTTP, _HTTPS, _Redirects)


def read(req, max_bytes, timeout, total):
    """The whole answer. ValueError if it is longer than max_bytes or shorter than announced; TimeoutError after
    `total` seconds."""
    deadline = time.monotonic() + total
    data = bytearray()
    with _opener.open(req, timeout=timeout) as r:
        while chunk := r.read1(65536):   # read1: returns what has arrived, so the clock is checked often
            data += chunk
            if len(data) > max_bytes:
                raise ValueError(f"larger than {max_bytes} bytes")
            if time.monotonic() > deadline:
                raise TimeoutError(f"not complete after {total}s")
        length = r.headers.get("Content-Length")
    if length and length.isdigit() and int(length) != len(data):
        raise ValueError(f"truncated download ({len(data)} of {length} bytes)")
    return bytes(data)
