import json
import os

SOURCE_FEEDS = (
    "https://radarhub.top/v2ray.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
)

DEFAULTS = {
    "listen": "127.0.0.1",
    "port": 8787,
    "data_dir": "data",
    "public_dir": "public",
    "singbox": "sing-box",
    "curl": "curl",
    "admin_token": "",
    "api_keys": [],
    # Persistent "python -m kalan run" deployments poll once per minute.
    # GitHub Actions uses its own five-minute minimum schedule.
    "interval_minutes": 1,
    "batch_size": 20,
    "parallel": 5,
    # Up to seven isolated sing-box lanes; runtime adapts the active count.
    "parallel_batches": 7,
    "adaptive_workers": True,
    "min_concurrent_candidates": 12,
    "max_concurrent_candidates": 35,
    "adaptive_recovery_cycles": 2,
    "max_cycle_seconds": 4500,
    "batch_port_stride": 32,
    "source_parallel": 3,
    "source_candidate_quota": 20,
    "source_timeout": 25,
    "incremental_candidates": 105,
    "full_refresh_candidates": 1000,
    "full_refresh_hours": 6,
    "base_port": 21000,
    "pool_size": 24,
    "max_candidates": 1000,
    "per_host_limit": 2,
    "min_score": 60,
    "targets": [
        "https://www.gstatic.com/generate_204",
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://www.apple.com/library/test/success.html",
    ],
    "required_target_successes": 2,
    "tcp_connect_attempts": 3,
    "tcp_connect_timeout": 2.0,
    "stability_seconds": 30,
    "stability_interval_seconds": 3,
    "stability_min_ratio": 1.0,
    "download_bytes": 5000000,
    "upload_bytes": 262144,
    "min_download_mbps": 5.0,
    "min_upload_mbps": 0.5,
    "speed_timeout": 45,
    "upload_timeout": 20,
    "identity_url": "https://www.cloudflare.com/cdn-cgi/trace",
    "speed_url": "https://speed.cloudflare.com/__down?bytes=5000000",
    "upload_url": "https://speed.cloudflare.com/__up",
    "probe_count": 5,
    "probe_timeout": 8,
    "expire_fail_streak": 6,
    "expire_unseen_days": 3,
    # Every successful scan renews the signed snapshot before this lease expires.
    "pool_valid_hours": 6,
    "pool_max_age_hours": 2.0,
    "rate_limit_per_min": 30,
    "repos": list(SOURCE_FEEDS),
    "extra_sources": [],
    "custom_sources_enabled": False,
}


def load(path=None):
    cfg = json.loads(json.dumps(DEFAULTS))
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    # Ignore legacy feeds from an old config.json unless custom feeds are explicit.
    if not cfg.get("custom_sources_enabled", False):
        cfg["repos"] = list(SOURCE_FEEDS)
        cfg["extra_sources"] = []
    env = os.environ.get("KALAN_ADMIN_TOKEN")
    if env:
        cfg["admin_token"] = env
    # Hosting platforms normally inject PORT; allow the persistent worker to bind
    # to the platform's interface without requiring a hand-edited config file.
    if os.environ.get("KALAN_LISTEN"):
        cfg["listen"] = os.environ["KALAN_LISTEN"]
    if os.environ.get("PORT"):
        try:
            cfg["port"] = int(os.environ["PORT"])
        except ValueError:
            raise ValueError("PORT must be an integer")
    for k in ("data_dir", "public_dir"):
        os.makedirs(cfg[k], exist_ok=True)
    return cfg
