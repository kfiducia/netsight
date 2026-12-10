"""Fill a scratch ClickHouse with two days of a made-up home network, for trying Netsight out and for the
README's screenshots. Every device and name here is invented. Remote services are placed in their real
operators' address blocks (not necessarily what their names resolve to today); the one "malicious"
host is in the documentation range 203.0.113.0/24, listed by a made-up "demo" feed.

The data goes in the way real data does: hostmap and DNS rows first, then flow records into flows_in,
so the schema's materialized views and dictionaries do the rest. With LABELS_FILE set, it also writes
the screenshots' traffic labels there (if the file doesn't exist yet) for the Investigator to read.

Steps: README, "Trying it with demo data". Run it once per fresh container: a second run adds the
flows again. Never point it at a real install: it writes into the netsight tables.
"""
import hashlib
import json
import os
import random
import time
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import dns_parsers  # noqa: E402  (the Zeek TLS/SSH/x509 lines go through the real parsers)

CH = os.environ.get("CH_URL", "http://localhost:8123")
HOURS = int(os.environ.get("DEMO_HOURS", "48"))
STEP = 300  # one batch of connections per device and service every 5 minutes
rng = random.Random(7)

# name, MAC, IPv4 (networks from example/site.toml)
DEVICES = {
    "macbook-air":    ("02:6e:73:00:00:01", "192.168.1.21"),
    "work-laptop":    ("02:6e:73:00:00:02", "192.168.1.22"),
    "pixel-8":        ("02:6e:73:00:00:03", "192.168.1.34"),
    "ipad":           ("02:6e:73:00:00:04", "192.168.1.40"),
    "nas":            ("02:6e:73:00:00:05", "192.168.1.10"),
    "living-room-tv": ("02:6e:73:00:00:06", "192.168.20.50"),
    "thermostat":     ("02:6e:73:00:00:07", "192.168.20.11"),
    "doorbell-cam":   ("02:6e:73:00:00:08", "192.168.20.12"),
    "robot-vacuum":   ("02:6e:73:00:00:09", "192.168.20.13"),
    "smart-plug-3":   ("02:6e:73:00:00:0a", "192.168.20.14"),
    "printer":        ("02:6e:73:00:00:0b", "192.168.20.15"),
    "guest-phone":    ("02:6e:73:00:00:0c", "192.168.30.101"),
}
ROUTER = {"192.168.1": "192.168.1.1", "192.168.20": "192.168.20.1", "192.168.30": "192.168.30.254"}

# key -> (DNS name, IPv4, prefix, ASN, AS name, country)
REMOTES = {
    "youtube":  ("rr3---sn-a5mekn6s.googlevideo.com", "142.250.72.14", "142.250.0.0/15", 15169, "Google LLC", "US"),
    "google":   ("www.google.com", "142.251.32.4", "", 15169, "Google LLC", "US"),
    "netflix":  ("ipv4-c012-ord001-ix.1.oca.nflxvideo.net", "198.38.108.12", "198.38.96.0/19", 2906,
                 "Netflix Streaming Services Inc.", "US"),
    "icloud":   ("p123-caldav.icloud.com", "17.248.160.5", "17.0.0.0/8", 714, "Apple Inc.", "US"),
    "github":   ("github.com", "140.82.112.4", "140.82.112.0/20", 36459, "GitHub, Inc.", "US"),
    "zoom":     ("zoom.us", "170.114.52.2", "170.114.0.0/16", 30103, "Zoom Video Communications, Inc.", "US"),
    "slack":    ("wss-primary.slack.com", "3.95.117.96", "3.80.0.0/12", 14618, "Amazon.com, Inc.", "US"),
    "spotify":  ("audio-ak.spotifycdn.com", "23.62.226.71", "23.62.224.0/20", 20940,
                 "Akamai International B.V.", "NL"),
    "cdnjs":    ("cdnjs.cloudflare.com", "104.17.24.14", "104.16.0.0/13", 13335, "Cloudflare, Inc.", "US"),
    "msft":     ("officecdn.microsoft.com", "13.107.246.40", "13.107.0.0/16", 8075, "Microsoft Corporation", "US"),
    "insta":    ("scontent.cdninstagram.com", "157.240.229.63", "157.240.0.0/16", 32934, "Facebook, Inc.", "US"),
    "nest":     ("home.nest.com", "34.107.221.82", "34.107.192.0/18", 396982, "Google LLC", "US"),
    "ring":     ("fw-clips.ring.com", "52.4.161.23", "52.0.0.0/11", 16509, "Amazon.com, Inc.", "US"),
    "vacuum":   ("mqtt-eu-3.roborock.com", "47.254.152.10", "47.254.128.0/18", 45102,
                 "Alibaba (US) Technology Co., Ltd.", "DE"),
    "tuya":     ("a1.tuyaus.com", "3.33.152.147", "3.33.128.0/17", 16509, "Amazon.com, Inc.", "US"),
    "hp":       ("h10141.www1.hp.com", "15.73.182.64", "15.0.0.0/8", 71, "Hewlett-Packard Company", "US"),
    "backblaze": ("s3.us-west-004.backblazeb2.com", "45.11.37.199", "45.11.36.0/22", 40401, "Backblaze Inc", "US"),
    "bad":      ("telemetry.cheap-plug.example", "203.0.113.66", "203.0.113.0/24", 64500,
                 "Example Hosting (documentation range)", ""),
}

# device -> [(remote, port, proto, mean bytes down, mean bytes up per 5 min, hours it is active)]
DAY = range(7, 23)
EVENING = range(18, 24)
WORK = range(9, 18)
ALWAYS = range(0, 24)
NIGHT = range(2, 5)
USE = {
    "macbook-air":    [("github", 443, "tcp", 3e6, 6e5, DAY), ("icloud", 443, "tcp", 4e6, 2e6, ALWAYS),
                       ("youtube", 443, "udp", 6e7, 1e6, EVENING), ("cdnjs", 443, "tcp", 2e6, 1e5, DAY),
                       ("google", 443, "udp", 2e6, 3e5, DAY), ("spotify", 443, "tcp", 9e6, 2e5, WORK)],
    "work-laptop":    [("zoom", 8801, "udp", 4e7, 3e7, range(10, 12)), ("slack", 443, "tcp", 2e6, 5e5, WORK),
                       ("msft", 443, "tcp", 2e7, 1e6, WORK), ("google", 443, "udp", 3e6, 4e5, WORK)],
    "pixel-8":        [("insta", 443, "udp", 3e7, 2e6, DAY), ("google", 443, "udp", 3e6, 5e5, ALWAYS),
                       ("spotify", 443, "tcp", 8e6, 2e5, range(7, 9)), ("youtube", 443, "udp", 4e7, 8e5, EVENING)],
    "ipad":           [("youtube", 443, "udp", 7e7, 1e6, range(16, 20)), ("icloud", 443, "tcp", 2e6, 1e6, ALWAYS)],
    "nas":            [("backblaze", 443, "tcp", 2e6, 1.2e8, NIGHT), ("github", 443, "tcp", 5e5, 5e4, ALWAYS)],
    "living-room-tv": [("netflix", 443, "tcp", 3e8, 3e6, range(19, 23)), ("youtube", 443, "udp", 1e8, 2e6, range(17, 19)),
                       ("google", 443, "tcp", 4e5, 2e5, ALWAYS)],
    "thermostat":     [("nest", 443, "tcp", 4e4, 3e4, ALWAYS)],
    "doorbell-cam":   [("ring", 443, "tcp", 2e5, 6e6, ALWAYS)],
    "robot-vacuum":   [("vacuum", 8883, "tcp", 6e4, 9e4, ALWAYS)],
    "smart-plug-3":   [("tuya", 8883, "tcp", 2e4, 2e4, ALWAYS), ("bad", 443, "tcp", 2e4, 4e5, ALWAYS)],
    "printer":        [("hp", 443, "tcp", 5e4, 2e4, ALWAYS)],
    "guest-phone":    [("insta", 443, "udp", 5e7, 3e6, range(19, 22)), ("google", 443, "udp", 4e6, 4e5, range(19, 22))],
}
# Inside the house: (from, to, port, mean bytes per 5 min, hours)
INTERNAL = [("macbook-air", "nas", 445, 8e7, range(20, 22)), ("living-room-tv", "nas", 32400, 1.5e8, range(19, 23)),
            ("ipad", "nas", 32400, 3e7, range(16, 18)), ("pixel-8", "printer", 631, 2e6, range(8, 9)),
            ("work-laptop", "printer", 23, 3e4, range(10, 11))]   # telnet: the Crypto dashboard's plaintext table
# Lookups that the DNS blocker answered with 0.0.0.0: (device, name)
BLOCKED = [("living-room-tv", "device-metrics-us.amazon.com"), ("living-room-tv", "ads.doubleclick.net"),
           ("pixel-8", "app-measurement.com"), ("guest-phone", "graph.facebook.com.ads.example"),
           ("smart-plug-3", "log.tuyaus.com")]
# Only in the last 24 hours, so the `new` hunt has something to find.
NEW_TODAY = {("smart-plug-3", "bad")}
# DNS past the router (the DNS tab's "servers that aren't yours"): (device, server, name, port).
# Port 53 is plain DNS (Zeek sees the name); 853 is DNS-over-TLS (flows only).
OTHER_DNS = [("robot-vacuum", "8.8.8.8", "api.vacuum-cloud.example", 53),        # hard-coded public resolver
             ("guest-phone", "172.31.200.1", "push.phone-vendor.example", 53),   # its previous network's DNS
             ("pixel-8", "1.1.1.1", "", 853)]                                    # private DNS (DoT)

# TLS handshakes (the Crypto dashboard), as Zeek ssl.log would log them: remote -> (version, cipher, curve,
# certificate). Browsers get post-quantum key exchange; a few IoT devices run old TLS stacks. Remotes not
# listed use TLS 1.3 with x25519. QUIC (udp) connections get no ssl.log line here.
TLS13 = ("TLSv13", "TLS_AES_128_GCM_SHA256")
PQ_CLIENTS = {"macbook-air", "pixel-8", "ipad", "work-laptop"}
TLS = {
    "nest":   ("TLSv12", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "secp256r1", "c-nest"),
    "ring":   ("TLSv12", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "secp256r1", "c-ring"),
    "hp":     ("TLSv10", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "secp256r1", "c-hp"),
    "tuya":   ("TLSv12", "TLS_RSA_WITH_AES_128_CBC_SHA", "", "c-tuya"),
    "vacuum": ("TLSv12", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "", "c-vacuum"),
}
# Certificates (TLS 1.2 and older only): id -> (subject CN, key type, bits, signature, days left)
CERTS = {"c-nest": ("home.nest.com", "ecdsa", 256, "ecdsa-with-SHA256", 200),
         "c-ring": ("fw-clips.ring.com", "rsa", 2048, "sha256WithRSAEncryption", 120),
         "c-hp": ("h10141.www1.hp.com", "rsa", 2048, "sha256WithRSAEncryption", 90),
         "c-tuya": ("a1.tuyaus.com", "rsa", 2048, "sha1WithRSAEncryption", 300),
         "c-vacuum": ("mqtt-eu-3.roborock.com", "rsa", 1024, "sha256WithRSAEncryption", 40),
         "c-printer": ("printer", "rsa", 1024, "sha1WithRSAEncryption", -400),
         "c-nas": ("nas", "rsa", 2048, "sha256WithRSAEncryption", 700)}
# Web UIs on the home network: (client, server, version, cipher, curve, certificate, hours)
LOCAL_TLS = [("macbook-air", "nas", "TLSv12", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "x25519", "c-nas", range(20, 22)),
             ("pixel-8", "printer", "TLSv10", "TLS_RSA_WITH_AES_128_CBC_SHA", "", "c-printer", range(8, 9))]
# SSH sessions: (client, server device or remote, client software, server software, kex, cipher, mac, host key)
# Other protocols the Crypto tab grades (netsight-crypto.zeek's logs): (log, client, server, port, fields, per hour)
OTHER = [("smb", "printer", "nas", 445, {"dialect": "SMB1", "encrypted": False, "signed": False}, 0.5),   # scan to folder
         ("ntlm", "printer", "nas", 445, {"success": True}, 0.5),
         ("smb", "living-room-tv", "nas", 445, {"dialect": "3.1.1", "encrypted": False, "signed": True}, 2),
         ("snmp", "nas", "printer", 161, {"version": "2c"}, 4)]                                              # printer monitoring
SSH = [("macbook-air", "nas", "SSH-2.0-OpenSSH_10.0", "SSH-2.0-OpenSSH_9.9", "mlkem768x25519-sha256",
        "chacha20-poly1305@openssh.com", "umac-128-etm@openssh.com", "ssh-ed25519"),
       ("work-laptop", "github", "SSH-2.0-OpenSSH_9.6", "SSH-2.0-babeld-demo", "curve25519-sha256",
        "aes128-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com", "ecdsa-sha2-nistp256"),
       ("macbook-air", "printer", "SSH-2.0-OpenSSH_10.0", "SSH-2.0-dropbear_2014.63", "diffie-hellman-group14-sha1",
        "aes128-cbc", "hmac-sha1", "ssh-rsa")]

# The Investigator's traffic labels in the screenshots (normally added in its Labels dialog).
LABELS = [{"id": f"demo{i}", "label": label, "match": match, "by": "demo", "updated": 0}
          for i, (label, match) in enumerate([("YouTube", {"host": "googlevideo.com"}),
                                              ("Netflix", {"domain": "nflxvideo.net"}),
                                              ("Offsite backup", {"domain": "backblazeb2.com"}),
                                              ("Doorbell clips", {"host": "fw-clips.ring.com"})], 1)]


def post(sql, rows=None):
    body = (sql + "\n" + "\n".join(json.dumps(r) for r in rows)) if rows is not None else sql
    req = urllib.request.Request(CH + "/?" + urllib.parse.urlencode({"date_time_input_format": "best_effort"}),
                                 data=body.encode(), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read().decode()
    except urllib.error.HTTPError as e:
        sys.exit(f"ClickHouse refused {sql.split(' FORMAT')[0]!r}:\n{e.read().decode(errors='replace')[:800]}\n"
                 "(Did site.sql and schema.sql load first?)")


def v6(ip):
    return "::ffff:" + ip


def fmt(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) + f".{rng.randrange(1000):03d}"


def cert_fp(cert):
    return hashlib.sha256(cert.encode()).hexdigest()


def jitter(mean):
    return max(64, int(rng.lognormvariate(0, 0.6) * mean))


def main():
    now = int(time.time()) // STEP * STEP
    start = now - HOURS * 3600
    tz = time.localtime().tm_gmtoff

    post("INSERT INTO netsight.asn_prefix FORMAT JSONEachRow",
         [{"prefix": r[2], "asn": r[3], "country": r[5], "as_name": r[4]} for r in REMOTES.values() if r[2]])
    post("INSERT INTO netsight.hostmap_raw FORMAT JSONEachRow",
         [{"ts": fmt(now)[:19], "ip": v6(ip), "mac": mac, "host": name} for name, (mac, ip) in DEVICES.items()])
    post("INSERT INTO netsight.intel FORMAT JSONEachRow", [
        {"indicator": "203.0.113.66", "kind": "ip", "listed": True, "verdict": "malicious", "reputation": 92,
         "feed_count": 2, "categories": ["botnet"], "feeds": ["demo", "demo2"], "max_confidence": 90,
         "snapshot": "demo", "checked": fmt(now)[:19]},
        {"indicator": "telemetry.cheap-plug.example", "kind": "domain", "listed": True, "verdict": "malicious",
         "reputation": 88, "feed_count": 1, "categories": ["malware"], "feeds": ["demo"], "max_confidence": 80,
         "snapshot": "demo", "checked": fmt(now)[:19]}])

    dns, flows, zeek, uid = [], [], {"ssl": [], "ssh": [], "x509": [], "smb": [], "ntlm": [], "snmp": []}, 0

    def tls(a, dev, sip, sport, sname, version, cipher, curve, cert):
        mac, ip = DEVICES[dev]
        zeek["ssl"].append({"ts": a, "uid": f"CT{len(zeek['ssl']):08d}", "id.orig_h": ip, "id.orig_p": rng.randrange(49152, 65535),
                            "id.resp_h": sip, "id.resp_p": sport, "version": version, "cipher": cipher, "curve": curve,
                            "server_name": sname, "resumed": False, "established": True, "ssl_history": "CsiI",
                            "cert_chain_fps": [cert_fp(cert)] if cert else [], "transport": "tcp",
                            "id.orig_h_mac": mac, "id.orig_h_host": dev})
    for t in range(start, now, STEP):
        hour = time.gmtime(t + tz).tm_hour
        day2 = t > now - 24 * 3600
        for dev, uses in USE.items():
            mac, ip = DEVICES[dev]
            router = ROUTER[ip.rsplit(".", 1)[0]]
            for key, port, proto, down, up, hours in uses:
                if (dev, key) in NEW_TODAY and not day2:
                    continue
                busy = hour in hours
                if not busy and rng.random() > 0.08:
                    continue
                name, rip = REMOTES[key][0], REMOTES[key][1]
                uid += 1
                dns.append({"ts": fmt(t + rng.randrange(5)), "uid": f"C{uid:09d}", "trans_id": uid % 65536,
                            "client_ip": v6(ip), "client_mac": mac, "client_host": dev, "server_ip": v6(router),
                            "proto": "udp", "query": name, "qtype": "A", "rcode": "NOERROR", "answers": [rip],
                            "rejected": False, "rtt": round(rng.uniform(0.002, 0.04), 4), "sensor": "demo"})
                scale = 1 if busy else 0.05
                for _ in range(rng.randint(1, 3)):
                    a = t + rng.randrange(STEP - 60)
                    lport = rng.randrange(49152, 65535)
                    d, u = jitter(down * scale / 2), jitter(up * scale / 2)
                    base = {"ts": fmt(a), "ts_end": fmt(a + rng.randrange(5, 60)), "proto": proto,
                            "in_if": 2, "out_if": 1, "sampler": "::"}
                    flows.append({**base, "src_ip": v6(ip), "dst_ip": v6(rip), "src_port": lport, "dst_port": port,
                                  "bytes": u, "packets": u // 900 + 1})
                    flows.append({**base, "src_ip": v6(rip), "dst_ip": v6(ip), "src_port": port, "dst_port": lport,
                                  "bytes": d, "packets": d // 1300 + 1, "in_if": 1, "out_if": 2})
                    if proto == "tcp" and port in (443, 8883):
                        v, c, k, cert = TLS.get(key) or (*TLS13, "X25519MLKEM768" if dev in PQ_CLIENTS else "x25519", "")
                        tls(a, dev, rip, port, name, v, c, k, cert)
        for src, dst, port, mean, hours in INTERNAL:
            if hour in hours:
                a = t + rng.randrange(STEP - 60)
                b = jitter(mean)
                flows.append({"ts": fmt(a), "ts_end": fmt(a + 240), "src_ip": v6(DEVICES[src][1]),
                              "dst_ip": v6(DEVICES[dst][1]), "src_port": rng.randrange(49152, 65535), "dst_port": port,
                              "proto": "tcp", "bytes": b, "packets": b // 1400 + 1, "in_if": 3, "out_if": 2,
                              "sampler": "::"})
        for client, server, v, c, k, cert, hours in LOCAL_TLS:
            if hour in hours:
                tls(t + rng.randrange(STEP), client, DEVICES[server][1], 443, "", v, c, k, cert)
        for log, client, server, port, fields, per_hour in OTHER:
            if rng.random() < per_hour * STEP / 3600:
                mac, ip = DEVICES[client]
                zeek[log].append({"ts": t + rng.randrange(STEP), "uid": f"CO{sum(map(len, zeek.values())):08d}",
                                  "id.orig_h": ip, "id.orig_p": rng.randrange(49152, 65535), "id.resp_h": DEVICES[server][1],
                                  "id.resp_p": port, "id.orig_h_mac": mac, "id.orig_h_host": client, **fields})
        for client, server, csw, ssw, kex, cipher, mac_alg, hostkey in SSH:
            if rng.random() < 0.04:
                mac, ip = DEVICES[client]
                sip = DEVICES[server][1] if server in DEVICES else REMOTES[server][1]
                zeek["ssh"].append({"ts": t + rng.randrange(STEP), "uid": f"CS{len(zeek['ssh']):08d}", "id.orig_h": ip,
                                    "id.orig_p": rng.randrange(49152, 65535), "id.resp_h": sip, "id.resp_p": 22,
                                    "version": 2, "client": csw, "server": ssw, "kex_alg": kex, "cipher_alg": cipher,
                                    "mac_alg": mac_alg, "host_key_alg": hostkey, "compression_alg": "none",
                                    "auth_success": True, "id.orig_h_mac": mac, "id.orig_h_host": client})
        for dev, name in BLOCKED:
            if rng.random() < 0.3:
                mac, ip = DEVICES[dev]
                uid += 1
                dns.append({"ts": fmt(t + rng.randrange(STEP)), "uid": f"C{uid:09d}", "trans_id": uid % 65536,
                            "client_ip": v6(ip), "client_mac": mac, "client_host": dev,
                            "server_ip": v6(ROUTER[ip.rsplit(".", 1)[0]]), "proto": "udp", "query": name,
                            "qtype": "A", "rcode": "NOERROR", "answers": ["0.0.0.0"], "rejected": False,
                            "rtt": 0.001, "sensor": "demo"})
        for dev, server, name, port in OTHER_DNS:
            if rng.random() < 0.25:
                mac, ip = DEVICES[dev]
                a, lport = t + rng.randrange(STEP - 60), rng.randrange(49152, 65535)
                if port == 53:
                    uid += 1
                    dns.append({"ts": fmt(a), "uid": f"C{uid:09d}", "trans_id": uid % 65536, "client_ip": v6(ip),
                                "client_mac": mac, "client_host": dev, "server_ip": v6(server), "proto": "udp",
                                "query": name, "qtype": "A", "rcode": "NOERROR", "answers": ["203.0.113.80"],
                                "rejected": False, "rtt": 0.001, "sensor": "demo"})
                proto, size = ("udp", 90) if port == 53 else ("tcp", 4200)
                base = {"ts": fmt(a), "ts_end": fmt(a + 2), "proto": proto, "sampler": "::"}
                flows.append({**base, "src_ip": v6(ip), "dst_ip": v6(server), "src_port": lport, "dst_port": port,
                              "bytes": size, "packets": 2, "in_if": 2, "out_if": 1})
                flows.append({**base, "src_ip": v6(server), "dst_ip": v6(ip), "src_port": port, "dst_port": lport,
                              "bytes": size * 2, "packets": 2, "in_if": 1, "out_if": 2})

    post("INSERT INTO netsight.dns_raw (ts, uid, trans_id, client_ip, client_mac, client_host, server_ip, proto, "
         "query, qtype, rcode, answers, rejected, rtt, sensor) FORMAT JSONEachRow", dns)
    post("SYSTEM RELOAD DICTIONARIES")
    for i in range(0, len(flows), 20000):
        post("INSERT INTO netsight.flows_in FORMAT JSONEachRow", flows[i:i + 20000])
    for cert, (cn, ktype, bits, sig, days) in CERTS.items():
        zeek["x509"].append({"ts": now - 3600, "fingerprint": cert_fp(cert),
                              "certificate.subject": f"CN={cn}", "certificate.issuer": f"CN={cn}" if cn in DEVICES
                              else "CN=Demo CA,O=Example", "certificate.key_alg": f"{ktype}Encryption",
                              "certificate.key_type": ktype, "certificate.key_length": bits, "certificate.sig_alg": sig,
                              "certificate.not_valid_before": now - 400 * 86400, "certificate.not_valid_after": now + days * 86400,
                              "basic_constraints.ca": False, "host_cert": True, "san.dns": [cn]})
    for kind, table, parser in (("ssl", "tls_raw", dns_parsers.ZeekSSL), ("ssh", "ssh_raw", dns_parsers.ZeekSSH),
                                ("x509", "x509_raw", dns_parsers.ZeekX509), ("smb", "proto_crypto_raw", dns_parsers.ZeekSMB),
                                ("ntlm", "proto_crypto_raw", dns_parsers.ZeekNTLM), ("snmp", "proto_crypto_raw", dns_parsers.ZeekSNMP)):
        p = parser("demo")
        post(f"INSERT INTO netsight.{table} FORMAT JSONEachRow", [r for z in zeek[kind] for r in p.feed(json.dumps(z))])
    labels = os.environ.get("LABELS_FILE")
    if labels and not os.path.exists(labels):
        with open(labels, "w") as fh:
            json.dump({"rules": LABELS}, fh, indent=1)
    print(f"{len(dns)} DNS lookups, {len(flows)} flow records, {len(zeek['ssl'])} TLS and {len(zeek['ssh'])} SSH "
          f"handshakes over {HOURS} h")


if __name__ == "__main__":
    main()
