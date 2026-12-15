"""Fetch subscriptions independently with conditional HTTP requests and per-source state.

Each source has its own ETag, Last-Modified value, content hash and timestamps.
Sources are polled concurrently; a changed source does not wait for the other
sources to finish downloading.
"""
import concurrent.futures
import hashlib
import inspect
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

from . import links

UA = "Mozilla/5.0 (KalanBackend)"
_STATE_LOCK = threading.RLock()
_MAX_SOURCE_BYTES = 6_000_000


def mirrors(url):
    out = [url]
    match = re.match(
        r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.+)$",
        url,
    ) or re.match(
        r"^https://github\.com/([^/]+)/([^/]+)/raw/(?:refs/heads/)?([^/]+)/(.+)$",
        url,
    )
    if match:
        out.append("https://cdn.jsdelivr.net/gh/%s/%s@%s/%s" % match.groups())
    return out


def _source_key(url):
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _state_path(cache_dir):
    return os.path.join(cache_dir, "source_state.json")


def _load_state_unlocked(path):
    try:
        with open(path, "r", encoding="utf-8") as source:
            value = json.load(source)
        if isinstance(value, dict) and isinstance(value.get("sources"), dict):
            return value
    except (OSError, ValueError, TypeError):
        pass
    return {"version": 1, "sources": {}}


def _load_source_meta(path, key):
    with _STATE_LOCK:
        return dict(_load_state_unlocked(path)["sources"].get(key, {}))


def _save_source_meta(path, key, updates):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with _STATE_LOCK:
        state = _load_state_unlocked(path)
        current = dict(state["sources"].get(key, {}))
        current.update(updates)
        state["sources"][key] = current
        temporary = path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as target:
            json.dump(state, target, separators=(",", ":"), sort_keys=True)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
        return current


def _read_cache(path):
    try:
        with open(path, "r", encoding="utf-8") as source:
            return [line.strip() for line in source if line.strip()]
    except OSError:
        return []


def _download(url, timeout=25, limit=_MAX_SOURCE_BYTES, headers=None):
    request_headers = {"User-Agent": UA}
    request_headers.update(headers or {})
    request = urllib.request.Request(url, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(limit + 1)
            if len(body) > limit:
                raise ValueError("source exceeds %d bytes" % limit)
            return body, response.headers, False
    except urllib.error.HTTPError as error:
        # urllib raises HTTPError for 304 instead of returning a response object.
        if error.code == 304:
            return b"", error.headers, True
        raise


def extract(text):
    # Metadata headers sometimes contain ordinary https:// URLs. They must not
    # prevent decoding the base64 body of a subscription.
    lines = [line.strip().lstrip("\ufeff") for line in text.splitlines()]
    direct = [line for line in lines if line.startswith(links.SCHEMES)]
    if direct:
        return direct

    payload = "\n".join(
        line for line in lines
        if line and not line.startswith("#")
    )
    if not payload:
        return []
    try:
        decoded = links.b64(payload)
    except Exception:
        return []
    return [
        line.strip()
        for line in decoded.splitlines()
        if line.strip().startswith(links.SCHEMES)
    ]


def fetch_source(url, cache_dir, log=print, timeout=25):
    """Fetch one source; return its last successfully downloaded link set.

    Conditional validators are only sent to the exact endpoint that issued them.
    A mirror therefore cannot accidentally receive another host's ETag.
    """
    os.makedirs(cache_dir, exist_ok=True)
    key = _source_key(url)
    cache = os.path.join(cache_dir, "src_" + key[:16] + ".txt")
    state_file = _state_path(cache_dir)
    meta = _load_source_meta(state_file, key)
    cached_lines = _read_cache(cache)

    for endpoint in mirrors(url):
        request_headers = {}
        if os.path.isfile(cache) and meta.get("validator_url") == endpoint:
            if meta.get("etag"):
                request_headers["If-None-Match"] = meta["etag"]
            if meta.get("last_modified"):
                request_headers["If-Modified-Since"] = meta["last_modified"]

        try:
            body, response_headers, not_modified = _download(
                endpoint, timeout=timeout, headers=request_headers
            )
            now = int(time.time())

            if not_modified:
                if not os.path.isfile(cache):
                    # A 304 without a local body is unusable; try the next mirror.
                    continue
                updates = {
                    "checked_at": now,
                    "last_status": 304,
                    "validator_url": endpoint,
                }
                etag = response_headers.get("ETag")
                modified = response_headers.get("Last-Modified")
                if etag:
                    updates["etag"] = etag
                if modified:
                    updates["last_modified"] = modified
                _save_source_meta(state_file, key, updates)
                return cached_lines

            digest = hashlib.sha256(body).hexdigest()
            text = body.decode("utf-8", "replace")
            found = extract(text)[:5000]
            previous_digest = meta.get("content_sha256")
            changed = previous_digest != digest

            # A successful HTTP 200 with no valid links is a legitimate source update.
            # Saving an empty body lets removed links age out instead of resurrecting
            # them forever from a stale last-good cache.
            with open(cache, "w", encoding="utf-8") as target:
                target.write("\n".join(found))

            updates = {
                "checked_at": now,
                "last_success_at": now,
                "last_status": 200,
                "validator_url": endpoint,
                "content_sha256": digest,
                "link_count": len(found),
                "etag": response_headers.get("ETag"),
                "last_modified": response_headers.get("Last-Modified"),
            }
            if changed or "changed_at" not in meta:
                updates["changed_at"] = now
            _save_source_meta(state_file, key, updates)

            if changed:
                log("SOURCE_CHANGED %s links=%d" % (url, len(found)))
            else:
                log("source unchanged %s links=%d" % (url, len(found)))
            return found

        except Exception as error:  # network error, rate limit, 404, ...
            log("fetch failed %s: %s" % (endpoint, error))

    now = int(time.time())
    _save_source_meta(
        state_file, key,
        {"checked_at": now, "last_status": "error"},
    )
    if cached_lines:
        log("using last-good cached copy of %s" % url)
    return cached_lines


def fetch_all(cfg, log=print, on_source=None):
    """Poll sources concurrently and notify as each individual source completes.

    ``on_source(url, parsed_items, changed)`` runs on the coordinating thread as
    soon as that source's fetch finishes. Other source downloads continue in the
    source executor while the caller handles the completed source. This permits
    immediate incremental testing without launching competing sing-box processes.
    """
    cache_dir = os.path.join(cfg["data_dir"], "cache")
    os.makedirs(cache_dir, exist_ok=True)
    urls = list(dict.fromkeys(list(cfg["repos"]) + list(cfg.get("extra_sources", []))))
    if not urls:
        return []

    workers = max(1, min(int(cfg.get("source_parallel", 13)), len(urls)))
    state_file = _state_path(cache_dir)
    before_hashes = {
        url: _load_source_meta(state_file, _source_key(url)).get("content_sha256")
        for url in urls
    }
    results = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(
                fetch_source, url, cache_dir, log,
                int(cfg.get("source_timeout", 25)),
            ): url
            for url in urls
        }
        for future in concurrent.futures.as_completed(futures):
            url = futures[future]
            try:
                source_lines = future.result()
            except Exception as error:
                log("source worker failed %s: %s" % (url, error))
                source_lines = _read_cache(
                    os.path.join(cache_dir, "src_" + _source_key(url)[:16] + ".txt")
                )

            source_items = {}
            parsed_count = 0
            for line in source_lines:
                parsed = links.parse(line)
                if parsed:
                    parsed_count += 1
                    source_items[parsed["id"]] = parsed
            source_parsed = list(source_items.values())
            results[url] = source_parsed

            after_hash = _load_source_meta(state_file, _source_key(url)).get("content_sha256")
            changed = bool(after_hash and after_hash != before_hashes.get(url))
            if on_source is not None:
                try:
                    source_meta = _load_source_meta(state_file, _source_key(url))
                    source_meta["parsed_count"] = parsed_count
                    source_meta["unique_count"] = len(source_parsed)
                    # Preserve the established public callback contract (3 args).
                    # The backend worker opts into the optional fourth metadata arg.
                    try:
                        parameters = inspect.signature(on_source).parameters.values()
                        positional = [p for p in parameters if p.kind in (
                            inspect.Parameter.POSITIONAL_ONLY,
                            inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        )]
                        accepts_metadata = (len(positional) >= 4 or any(
                            p.kind == inspect.Parameter.VAR_POSITIONAL for p in parameters
                        ))
                    except (TypeError, ValueError):
                        accepts_metadata = False
                    if accepts_metadata:
                        on_source(url, source_parsed, changed, source_meta)
                    else:
                        on_source(url, source_parsed, changed)
                except Exception as error:
                    log("source callback failed %s: %s" % (url, error))

    # Keep the merged return value deterministic even though callbacks are immediate.
    seen = {}
    for url in urls:
        for item in results.get(url, []):
            seen[item["id"]] = item
    return list(seen.values())
