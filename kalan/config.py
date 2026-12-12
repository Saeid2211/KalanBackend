import json
import os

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
    "parallel": 10,
    # Two isolated sing-box batch lanes; each lane has its own local port range.
    "parallel_batches": 2,
    "batch_port_stride": 32,
    "source_parallel": 13,
    "source_candidate_quota": 4,
    "source_timeout": 25,
    "incremental_candidates": 60,
    "full_refresh_candidates": 400,
    "full_refresh_hours": 6,
    "base_port": 21000,
    "pool_size": 24,
    "max_candidates": 400,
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
    "repos": [
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/refs/heads/main/All_Configs_Sub.txt",
        "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
        "https://github.com/Epodonios/v2ray-configs/raw/main/All_Configs_Sub.txt",
        "https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/refs/heads/main/config/all_configs.txt",
        "https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/master/sub/proxies.txt",
        "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/reality",
        "https://raw.githubusercontent.com/yebekhe/V2Hub/main/merged_base64",
        "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
        "https://raw.githubusercontent.com/coldwater-10/V2ray-Configs/main/Sub1.txt",
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
        "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
        "https://raw.githubusercontent.com/10ium/free-config/refs/heads/main/HighSpeed.txt",
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt",
    ],
    "extra_sources": [],
}


def load(path=None):
    cfg = json.loads(json.dumps(DEFAULTS))
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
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
