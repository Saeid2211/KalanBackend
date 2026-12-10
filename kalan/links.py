"""Share-link parsing and sing-box outbound generation (mirror of the Android app's rules).

The core rejects a whole config if ONE outbound is malformed, so everything is validated here.
"""
import base64
import hashlib
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
REALITY_KEY = re.compile(r"^[A-Za-z0-9_-]{43}$")
SHORT_ID = re.compile(r"^([0-9a-fA-F]{2}){0,8}$")
FPS = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}
SS_METHODS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}
VMESS_SEC = {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://")


def b64(s):
    t = "".join(s.split()).replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    return base64.b64decode(t).decode("utf-8")


def link_id(link):
    return hashlib.sha1(link.strip().encode("utf-8")).hexdigest()[:16]


def _ss_parts(link):
    main = link[5:].partition("#")[0]
    head = main.split("?")[0].split("/")[0]
    if "@" in head:
        userinfo, _, hostport = head.rpartition("@")
        cred = unquote(userinfo)
        if ":" not in cred:
            cred = b64(cred)
    else:  # legacy: ss://BASE64(method:pass@host:port)
        dec = b64(head)
        userinfo, _, hostport = dec.rpartition("@")
        cred = userinfo
    host, _, port = hostport.rpartition(":")
    return host.strip("[]"), int(port), cred, ("plugin=" in main)


def parse(link):
    """Returns {'id','link','proto','host','port','name'} or None."""
    link = link.strip()
    try:
        if link.startswith("vmess://"):
            j = json.loads(b64(link[8:]))
            host, port, name, proto = str(j["add"]), int(j["port"]), j.get("ps") or "VMess", "VMess"
        elif link.startswith("ss://"):
            host, port, _cred, _plugin = _ss_parts(link)
            name, proto = unquote(urlsplit(link).fragment) or "Shadowsocks", "Shadowsocks"
        else:
            u = urlsplit(link)
            proto = {"vless": "VLESS", "trojan": "Trojan", "hysteria2": "Hysteria2", "hy2": "Hysteria2"}.get(u.scheme)
            if not proto:
                return None
            host, port, name = u.hostname, (443 if u.port is None else u.port), unquote(u.fragment) or proto
        if not host or not (1 <= port <= 65535):
            return None
        return {"id": link_id(link), "link": link, "proto": proto, "host": host, "port": port, "name": str(name)[:60]}
    except Exception:
        return None


def _tls(sni, insecure, fp, alpn, utls, pbk=None, sid=""):
    tls = {"enabled": True, "server_name": sni}
    if insecure:
        tls["insecure"] = True
    if alpn:
        items = [a.strip() for a in alpn.split(",") if a.strip()]
        if items:
            tls["alpn"] = items
    if utls:
        f = (fp or "").lower()
        tls["utls"] = {"enabled": True, "fingerprint": f if f in FPS else "chrome"}
    if pbk is not None:
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid}
    return tls


def _transport(ob, net, path, host, server):
    if net in (None, "", "tcp", "raw", "none"):
        return True
    if net == "ws":
        ob["transport"] = {"type": "ws", "path": path or "/", "headers": {"Host": host or server}}
    elif net == "grpc":
        ob["transport"] = {"type": "grpc", "service_name": path or ""}
    elif net == "httpupgrade":
        ob["transport"] = {"type": "httpupgrade", "path": path or "/", "host": host or server}
    else:
        return False
    return True


def outbound(link, tag):
    """sing-box outbound dict for the link, or None if unsupported/invalid."""
    p = parse(link)
    if not p:
        return None
    link = link.strip()
    ob = {"tag": tag, "server": p["host"], "server_port": p["port"], "domain_resolver": "local"}
    try:
        if p["proto"] == "VMess":
            j = json.loads(b64(link[8:]))
            if not UUID_RE.match(str(j["id"])):
                return None
            sec = j.get("scy") or "auto"
            ob.update({"type": "vmess", "uuid": j["id"], "alter_id": int(j.get("aid") or 0),
                       "security": sec if sec in VMESS_SEC else "auto"})
            if j.get("tls") == "tls":
                sni = j.get("sni") or j.get("host") or p["host"]
                ob["tls"] = _tls(sni, False, j.get("fp"), j.get("alpn"), True)
            if not _transport(ob, j.get("net"), j.get("path"), j.get("host"), p["host"]):
                return None
        elif p["proto"] == "Shadowsocks":
            _h, _p, cred, plugin = _ss_parts(link)
            method, _, password = cred.partition(":")
            if plugin or method not in SS_METHODS or not password:
                return None
            ob.update({"type": "shadowsocks", "method": method, "password": password})
        else:
            u = urlsplit(link)
            qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            secret = unquote(u.username or "")
            if u.password:
                secret += ":" + unquote(u.password)
            if not secret:
                return None
            sec = qs.get("security") or ("none" if p["proto"] == "VLESS" else "tls")
            sni = qs.get("sni") or qs.get("peer") or p["host"]
            insecure = any(qs.get(k) == "1" for k in ("insecure", "allowInsecure", "allow_insecure"))
            net = qs.get("type")
            if p["proto"] == "VLESS":
                if not UUID_RE.match(secret):
                    return None
                ob.update({"type": "vless", "uuid": secret})
                flow = (qs.get("flow") or "").strip()
                if flow:
                    if not flow.startswith("xtls-rprx-vision") or sec == "none" or net not in (None, "", "tcp", "raw"):
                        return None
                    ob["flow"] = "xtls-rprx-vision"
            elif p["proto"] == "Trojan":
                ob.update({"type": "trojan", "password": secret})
            else:
                ob.update({"type": "hysteria2", "password": secret})
            utls = p["proto"] != "Hysteria2"
            if sec == "reality":
                pbk, sid = qs.get("pbk", ""), qs.get("sid", "")
                if not REALITY_KEY.match(pbk) or not SHORT_ID.match(sid):
                    return None
                ob["tls"] = _tls(sni, False, qs.get("fp"), qs.get("alpn"), True, pbk, sid)
            elif sec != "none":
                ob["tls"] = _tls(sni, insecure, qs.get("fp"), qs.get("alpn"), utls)
            if p["proto"] == "Hysteria2":
                if qs.get("obfs") == "salamander":
                    ob["obfs"] = {"type": "salamander", "password": qs.get("obfs-password", "")}
            else:
                path = qs.get("serviceName") if net == "grpc" else qs.get("path")
                if not _transport(ob, net, path, qs.get("host"), p["host"]):
                    return None
    except Exception:
        return None
    return ob


def quality(proto, link):
    """Static traffic-type preference used as a small scoring bonus (harder to filter = higher)."""
    if proto == "VLESS" and "security=reality" in link:
        return 5.0
    if proto in ("VLESS", "Trojan") and ("security=tls" in link or proto == "Trojan"):
        return 3.0
    if proto == "Hysteria2":
        return 2.0
    if proto == "VMess":
        return 1.0
    return 0.0
