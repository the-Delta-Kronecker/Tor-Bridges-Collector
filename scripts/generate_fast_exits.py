#!/usr/bin/env python3
"""Generate a ranked list of fast Tor exit relays from Onionoo data.

Outputs (in --output-dir, default: exits/):
  - fast-exits.json         ranked metadata for applications
  - fast-exits.txt          fingerprints, one per line (ExitNodes / ConfluxExitFile)
  - ExitNodes.conf          ready-to-use torrc snippet
  - fast-exits.json.sha256  checksum of fast-exits.json

The downloader tries a direct HTTPS request first and falls back to a SOCKS5
proxy (default: socks5h://127.0.0.1:9050) if the direct request fails.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

ONIONOO_URL = (
    "https://onionoo.torproject.org/details"
    "?type=relay&running=true&flag=Exit"
)
DEFAULT_SOCKS_PROXY = "socks5h://127.0.0.1:9050"
USER_AGENT = "DeltaTor-FastExits/1.0"
DEFAULT_LIMIT = 100
MIN_EXITS = 20
MIN_OBSERVED_BANDWIDTH = 200_000  # bytes/sec
MIN_UPTIME_HOURS = 24
REQUIRED_PORTS = (443,)
MAX_PER_AS = 3
MAX_PER_COUNTRY = 10
FINGERPRINT_RE = re.compile(r"^[0-9A-F]{40}$")


def log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}", file=sys.stderr)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        default="exits",
        help="directory for generated files (default: exits)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_LIMIT,
        help=f"maximum number of exits to keep (default: {DEFAULT_LIMIT})",
    )
    parser.add_argument(
        "--min-bandwidth",
        type=int,
        default=MIN_OBSERVED_BANDWIDTH,
        help=(
            "minimum observed_bandwidth in bytes/sec "
            f"(default: {MIN_OBSERVED_BANDWIDTH})"
        ),
    )
    parser.add_argument(
        "--url",
        default=ONIONOO_URL,
        help="Onionoo details URL",
    )
    parser.add_argument(
        "--input-file",
        help="use an already downloaded Onionoo JSON file instead of the network",
    )
    parser.add_argument(
        "--socks-proxy",
        default=os.getenv("ONIONOO_SOCKS_PROXY", DEFAULT_SOCKS_PROXY),
        help=(
            "SOCKS5 proxy used as fallback when direct download fails "
            f"(default: {DEFAULT_SOCKS_PROXY})"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="HTTP timeout in seconds (default: 30)",
    )
    return parser.parse_args()


def _socks_hostport(proxy):
    """Turn socks5h://host:port into host:port for curl."""
    value = (proxy or "").strip()
    if not value:
        return ""
    if "://" in value:
        parsed = urlparse(value)
        host = parsed.hostname or ""
        port = parsed.port or 9050
        return f"{host}:{port}"
    return value


def download_onionoo(url, timeout, socks_proxy):
    headers = {"User-Agent": USER_AGENT}
    errors = []

    # 1. Direct HTTPS request.
    try:
        response = requests.get(url, headers=headers, timeout=timeout)
        response.raise_for_status()
        return response.json()
    except Exception as exc:  # noqa: BLE001 - report all fallback reasons
        errors.append(f"direct: {type(exc).__name__}: {exc}")

    if not socks_proxy:
        raise RuntimeError("; ".join(errors))

    log(f"Direct download failed ({errors[-1]}); trying SOCKS proxy {socks_proxy}")

    # 2. requests via SOCKS proxy (works when PySocks is installed).
    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=timeout,
            proxies={"http": socks_proxy, "https": socks_proxy},
        )
        response.raise_for_status()
        log("Downloaded Onionoo data through SOCKS proxy")
        return response.json()
    except Exception as exc:  # noqa: BLE001
        errors.append(f"requests-socks: {type(exc).__name__}: {exc}")

    # 3. curl via SOCKS5 hostname (no extra Python dependency needed).
    hostport = _socks_hostport(socks_proxy)
    if hostport:
        try:
            output = subprocess.check_output(
                [
                    "curl",
                    "-fsSL",
                    "--max-time",
                    str(timeout),
                    "--socks5-hostname",
                    hostport,
                    "-A",
                    USER_AGENT,
                    url,
                ],
                stderr=subprocess.PIPE,
            )
            log("Downloaded Onionoo data through curl + SOCKS proxy")
            return json.loads(output.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"curl-socks: {type(exc).__name__}: {exc}")

    raise RuntimeError("; ".join(errors))


def parse_onionoo_time(value):
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def policy_allows_port(summary, port):
    """Return True if Onionoo exit_policy_summary permits TCP port."""
    if not isinstance(summary, dict):
        return False

    def matches(rule, target):
        rule = str(rule).strip()
        if rule in ("*", "*:*"):
            return True
        if "-" in rule:
            parts = rule.split("-", 1)
            try:
                low, high = int(parts[0]), int(parts[1])
            except ValueError:
                return False
            return low <= target <= high
        try:
            return int(rule) == target
        except ValueError:
            return False

    accepts = summary.get("accept")
    if isinstance(accepts, list):
        return any(matches(rule, port) for rule in accepts)

    rejects = summary.get("reject")
    if isinstance(rejects, list):
        return not any(matches(rule, port) for rule in rejects)

    return False


def has_required_flags(relay):
    flags = set(relay.get("flags") or [])
    if "Exit" not in flags or "Fast" not in flags or "Running" not in flags:
        return False
    if "BadExit" in flags:
        return False
    return True


def uptime_hours(relay):
    last_seen = parse_onionoo_time(relay.get("last_seen"))
    started = parse_onionoo_time(
        relay.get("last_restarted") or relay.get("first_seen")
    )
    if not last_seen or not started:
        return None
    return (last_seen - started).total_seconds() / 3600.0


def build_candidates(relays, min_bandwidth):
    candidates = []
    for relay in relays:
        if not has_required_flags(relay):
            continue
        fingerprint = str(relay.get("fingerprint", "")).strip().upper()
        if not FINGERPRINT_RE.match(fingerprint):
            continue
        bandwidth = relay.get("observed_bandwidth") or 0
        if bandwidth < min_bandwidth:
            continue
        summary = relay.get("exit_policy_summary")
        if not all(policy_allows_port(summary, p) for p in REQUIRED_PORTS):
            continue
        uptime = uptime_hours(relay)
        if uptime is not None and uptime < MIN_UPTIME_HOURS:
            continue
        exit_probability = relay.get("exit_probability") or 0.0
        score = float(exit_probability) * float(bandwidth)
        if score <= 0:
            # Fallback if exit_probability is missing.
            score = float(bandwidth)
        as_id = str(relay.get("as") or relay.get("as_name") or "unknown")
        country = str(relay.get("country") or "unknown").upper()
        candidates.append(
            {
                "fingerprint": fingerprint,
                "nickname": relay.get("nickname") or "",
                "observed_bandwidth": int(bandwidth),
                "exit_probability": float(exit_probability),
                "score": score,
                "flags": sorted(relay.get("flags") or []),
                "version": relay.get("version") or "",
                "as_number": as_id,
                "as_name": relay.get("as_name") or "",
                "country": country,
                "exit_policy_summary": summary,
                "_as_key": as_id,
            }
        )

    # Deduplicate by fingerprint, keeping the highest score.
    best = {}
    for item in candidates:
        fp = item["fingerprint"]
        if fp not in best or item["score"] > best[fp]["score"]:
            best[fp] = item
    return sorted(
        best.values(),
        key=lambda item: (-item["score"], item["fingerprint"]),
    )


def select_exits(candidates, limit):
    selected = []
    as_counts = {}
    country_counts = {}
    for item in candidates:
        as_key = item["_as_key"]
        country = item["country"]
        if as_counts.get(as_key, 0) >= MAX_PER_AS:
            continue
        if country_counts.get(country, 0) >= MAX_PER_COUNTRY:
            continue
        clean = {k: v for k, v in item.items() if not k.startswith("_")}
        clean["rank"] = len(selected) + 1
        selected.append(clean)
        as_counts[as_key] = as_counts.get(as_key, 0) + 1
        country_counts[country] = country_counts.get(country, 0) + 1
        if len(selected) >= limit:
            break
    return selected


def validate_output(payload):
    exits = payload.get("exits") or []
    if payload.get("count") != len(exits):
        raise ValueError("count does not match exits length")
    if len(exits) < MIN_EXITS:
        raise ValueError(
            f"only {len(exits)} valid exits found (minimum {MIN_EXITS})"
        )
    seen = set()
    for item in exits:
        fp = item.get("fingerprint", "")
        if not FINGERPRINT_RE.match(fp):
            raise ValueError(f"invalid fingerprint: {fp!r}")
        if fp in seen:
            raise ValueError(f"duplicate fingerprint: {fp}")
        seen.add(fp)
    if payload.get("schema_version") != 1:
        raise ValueError("unexpected schema_version")


def write_outputs(output_dir, payload, fingerprints):
    os.makedirs(output_dir, exist_ok=True)
    json_path = os.path.join(output_dir, "fast-exits.json")
    txt_path = os.path.join(output_dir, "fast-exits.txt")
    conf_path = os.path.join(output_dir, "ExitNodes.conf")
    sha_path = os.path.join(output_dir, "fast-exits.json.sha256")

    json_text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    json_bytes = json_text.encode("utf-8")

    with open(json_path, "wb") as f:
        f.write(json_bytes)
    with open(txt_path, "w", encoding="utf-8", newline="\n") as f:
        for fp in fingerprints:
            f.write(fp + "\n")
    with open(conf_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("# Generated by Tor-Bridges-Collector; refresh periodically.\n")
        f.write("# ExitNodes restricts exits; StrictNodes requires one of them.\n")
        f.write("ExitNodes " + ",".join(fingerprints) + "\n")
        f.write("StrictNodes 1\n")
    digest = hashlib.sha256(json_bytes).hexdigest()
    with open(sha_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  fast-exits.json\n")
    return json_path, txt_path, conf_path, sha_path, digest


def main():
    args = parse_args()
    if args.limit < MIN_EXITS:
        raise SystemExit(
            f"--limit must be at least {MIN_EXITS} to avoid unsafe lists"
        )

    if args.input_file:
        log(f"Reading Onionoo data from {args.input_file}")
        with open(args.input_file, "r", encoding="utf-8") as f:
            data = json.load(f)
    else:
        log(f"Fetching {args.url}")
        try:
            data = download_onionoo(args.url, args.timeout, args.socks_proxy)
        except Exception as exc:  # noqa: BLE001
            log(f"Failed to fetch Onionoo data: {exc}")
            raise SystemExit(1)

    relays = data.get("relays") or []
    if not isinstance(relays, list) or not relays:
        log("Onionoo response has no relays")
        raise SystemExit(1)

    candidates = build_candidates(relays, args.min_bandwidth)
    exits = select_exits(candidates, args.limit)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "schema_version": 1,
        "generated_at": now,
        "source": args.input_file if args.input_file else args.url,
        "relays_published": data.get("relays_published", ""),
        "algorithm": (
            "flags Exit+Fast+Running, no BadExit, uptime>="
            f"{MIN_UPTIME_HOURS}h, policy allows {list(REQUIRED_PORTS)}, "
            f"observed_bandwidth>={args.min_bandwidth}; "
            "score=exit_probability*observed_bandwidth; "
            f"max {MAX_PER_AS}/AS, max {MAX_PER_COUNTRY}/country"
        ),
        "count": len(exits),
        "exits": exits,
    }
    validate_output(payload)
    fingerprints = [item["fingerprint"] for item in exits]
    paths = write_outputs(args.output_dir, payload, fingerprints)
    log(
        f"Wrote {len(exits)} exits to {paths[0]} "
        f"(sha256 {paths[4]})"
    )


if __name__ == "__main__":
    main()
