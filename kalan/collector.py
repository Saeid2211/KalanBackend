"""Fetches free-server subscriptions from many sources, with CDN mirrors and a last-good disk cache."""
import hashlib
import os
import re
import urllib.request

from . import links

UA = "Mozilla/5.0 (KalanBackend)"


def mirrors(url):
    out = [url]
    m = re.match(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.+)$", url) or \
        re.match(r"^https://github\.com/([^/]+)/([^/]+)/raw/(?:refs/heads/)?([^/]+)/(.+)$", url)
    if m:
        out.append("https://cdn.jsdelivr.net/gh/%s/%s@%s/%s" % m.groups())
    return out


def _download(url, timeout=25, limit=6_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit)


def extract(text):
    if "://" not in text:
        try:
            text = links.b64(text)
        except Exception:
            return []
    return [l.strip() for l in text.splitlines() if l.strip().startswith(links.SCHEMES)]


def fetch_source(url, cache_dir, log=print):
    cache = os.path.join(cache_dir, "src_" + hashlib.sha1(url.encode()).hexdigest()[:12] + ".txt")
    for u in mirrors(url):
        try:
            found = extract(_download(u).decode("utf-8", "replace"))
            if found:
                with open(cache, "w", encoding="utf-8") as f:
                    f.write("\n".join(found[:5000]))
                return found
        except Exception as e:  # network error, 404, ...
            log("fetch failed %s: %s" % (u, e))
    if os.path.exists(cache):
        log("using cached copy of %s" % url)
        with open(cache, "r", encoding="utf-8") as f:
            return [l for l in f.read().splitlines() if l.strip()]
    return []


def fetch_all(cfg, log=print):
    cache_dir = os.path.join(cfg["data_dir"], "cache")
    os.makedirs(cache_dir, exist_ok=True)
    seen = {}
    for url in list(cfg["repos"]) + list(cfg.get("extra_sources", [])):
        for l in fetch_source(url, cache_dir, log):
            p = links.parse(l)
            if p:
                seen[p["id"]] = p
    return list(seen.values())
