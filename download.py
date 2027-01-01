"""Requests to sites outside the cluster (the ASN table, blocklists, cytr.io), stdlib only.

    import download
    with download.urlopen(url_or_request, timeout=60) as r: ...

Like urllib.request.urlopen, except that redirects are followed to public http(s) addresses only. The URL you
configure may be anywhere, such as a list on your own web server; if that server redirects, configure the
final URL.
"""
import http.client
import ipaddress
import socket
import urllib.error
import urllib.request


def _connect_public(address, timeout=None, source_address=None, **_):
    """socket.create_connection, for a host whose addresses are all public. Connects to the addresses it
    checked rather than looking the name up again."""
    host, port = address
    addrs = list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    for addr in addrs:
        ip = ipaddress.ip_address(addr.split("%")[0])
        if not (getattr(ip, "ipv4_mapped", None) or ip).is_global:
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


def urlopen(req, timeout):
    return _opener.open(req, timeout=timeout)
