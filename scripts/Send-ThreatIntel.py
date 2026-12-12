#!/usr/bin/env python3
"""Fetch abuse.ch Feodotracker C2 indicators and push to Sentinel via CCF Push.

Environment variables:
    CCF_TENANT_ID      - Entra tenant ID
    CCF_CLIENT_ID      - App registration client ID (from CCF Push deploy)
    CCF_CLIENT_SECRET  - Client secret (from CCF Push deploy)
    CCF_DCE_URI        - Data Collection Endpoint URI
    CCF_DCR_ID         - Data Collection Rule immutable ID
    CCF_STREAM_NAME    - Stream name (default: Custom-FeodoTrackerStream)
"""

import json
import ipaddress
import os
import re
import sys
import time
from datetime import datetime
from urllib.parse import urlsplit

import requests

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
BATCH_SIZE = 100
MAX_RETRIES = 3
RETRY_DELAY = 5
MAX_RETRY_AFTER = 60
AZURE_INGEST_HOST_SUFFIX = ".ingest.monitor.azure.com"
DCR_ID_PATTERN = re.compile(r"dcr-[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
STREAM_NAME_PATTERN = re.compile(r"Custom-[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
MAX_FEED_BYTES = 4 * 1024 * 1024
MAX_INDICATORS = 20_000
FEED_CONNECT_TIMEOUT = 10
FEED_READ_TIMEOUT = 10
FEED_BODY_SECONDS = 60
MAX_BATCH_BYTES = 512 * 1024
FIELD_MAX_BYTES = {"ip_address": 64, "port": 5, "status": 32, "malware": 128,
                   "first_seen": 64, "last_online": 64, "country": 8}


def get_env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None or not value.strip():
        print(f"Error: environment variable {name} is required", file=sys.stderr)
        sys.exit(1)
    return value.strip()


def get_oauth_token(tenant_id: str, client_id: str, client_secret: str) -> str:
    """Acquire OAuth 2.0 token via client credentials flow."""
    if not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", tenant_id) or not int(tenant_id.replace("-", ""), 16):
        raise ValueError("CCF_TENANT_ID must be a nonzero tenant GUID")
    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    resp = requests.post(url, data={
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "https://monitor.azure.com//.default",
    }, timeout=30, allow_redirects=False)
    if resp.status_code != 200:
        raise ValueError(f"Token request failed (HTTP {resp.status_code})")
    payload = resp.json()
    token = payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token.strip() or any(c.isspace() for c in token):
        raise ValueError("Missing or invalid access token")
    return token


def fetch_indicators() -> list[dict]:
    """Read the fixed provider within byte/time limits before parsing or ingestion."""
    print(f"Fetching indicators from {FEODO_URL}")
    resp = requests.get(
        FEODO_URL,
        headers={"User-Agent": "nine-lives-zero-trust-ccf-lab/1.0", "Accept-Encoding": "identity"},
        timeout=(FEED_CONNECT_TIMEOUT, FEED_READ_TIMEOUT),
        stream=True,
        allow_redirects=False,
    )
    try:
        if resp.status_code != 200:
            raise ValueError(f"Feodotracker returned unexpected HTTP status {resp.status_code}")
        if resp.headers.get("Content-Encoding", "identity").lower() not in ("", "identity"):
            raise ValueError("Compressed feed responses are refused; the request requires identity encoding")
        length = resp.headers.get("Content-Length")
        if length is not None and (not length.isdecimal() or int(length) > MAX_FEED_BYTES):
            raise ValueError("Feodotracker declared an invalid or excessive response size")
        deadline = time.monotonic() + FEED_BODY_SECONDS
        body = bytearray()
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError("Feodotracker body exceeded its read budget")
            # read1 returns available bytes instead of waiting to fill a chunk;
            # a keepalive trickle must return control to the deadline check.
            chunk = resp.raw.read1(min(65536, MAX_FEED_BYTES + 1 - len(body)), decode_content=False)
            if time.monotonic() >= deadline:
                raise TimeoutError("Feodotracker body exceeded its read budget")
            if not chunk:
                break
            body.extend(chunk)
            if len(body) > MAX_FEED_BYTES:
                raise ValueError("Feodotracker response exceeded its byte limit")
        data = json.loads(body)
    finally:
        resp.close()
    indicators = data if isinstance(data, list) else data.get("data") if isinstance(data, dict) else None
    if not isinstance(indicators, list):
        raise ValueError("Feodotracker response did not contain an indicator list")
    validate_indicator_limits(indicators)
    print(f"  Fetched {len(indicators)} indicators")
    return indicators


def validate_indicator_limits(indicators: list[dict]) -> None:
    """Reject the whole feed on overflow; never ingest its valid-looking prefix."""
    if not isinstance(indicators, list) or len(indicators) > MAX_INDICATORS:
        raise ValueError("Feodotracker indicator count exceeded its limit or is not a list")
    for indicator in indicators:
        if not isinstance(indicator, dict):
            continue  # Existing malformed-record handling remains in transform.
        for field, limit in FIELD_MAX_BYTES.items():
            value = indicator.get(field)
            if value is None:
                continue
            if not isinstance(value, (str, int, float)) or isinstance(value, bool):
                raise ValueError(f"Feodotracker {field} must be a bounded scalar")
            if len(str(value).encode("utf-8")) > limit:
                raise ValueError(f"Feodotracker {field} exceeded its byte limit")


def transform(indicators: list[dict]) -> list[dict]:
    """Transform Feodotracker JSON to table schema."""
    validate_indicator_limits(indicators)
    records = []
    skipped = 0
    for ind in indicators:
        if not isinstance(ind, dict):
            skipped += 1
            continue

        try:
            address = str(ipaddress.ip_address(str(ind.get("ip_address", "")).strip()))
            port = int(ind.get("port", 0))
            if not 1 <= port <= 65535:
                raise ValueError("port outside valid range")
        except (TypeError, ValueError):
            skipped += 1
            continue

        def normalize_datetime(value):
            if not value:
                return None
            text = str(value).strip()
            try:
                datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                return None
            return text

        records.append({
            "ip_address": address,
            "port": port,
            "status": str(ind.get("status", "") or ""),
            "malware": str(ind.get("malware", "") or ""),
            "first_seen": normalize_datetime(ind.get("first_seen")),
            "last_seen": normalize_datetime(ind.get("last_online")),
            "country": str(ind.get("country", "") or ""),
        })
    if skipped:
        print(f"  Skipped {skipped} malformed indicator(s)")
    return records


def build_ingestion_url(dce_uri: str, dcr_id: str, stream_name: str) -> str:
    """Build a public-Azure ingestion URL without exposing a token to arbitrary hosts."""
    parsed = urlsplit(dce_uri.strip())
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("CCF_DCE_URI contains an invalid port") from exc

    hostname = (parsed.hostname or "").lower()
    if (
        parsed.scheme.lower() != "https"
        or not hostname.endswith(AZURE_INGEST_HOST_SUFFIX)
        or hostname == AZURE_INGEST_HOST_SUFFIX.lstrip(".")
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "CCF_DCE_URI must be an HTTPS base URL on *.ingest.monitor.azure.com"
        )
    if not DCR_ID_PATTERN.fullmatch(dcr_id):
        raise ValueError("CCF_DCR_ID must be a valid dcr-* immutable ID")
    if not STREAM_NAME_PATTERN.fullmatch(stream_name):
        raise ValueError("CCF_STREAM_NAME must be a valid Custom-* stream name")

    authority = hostname if port is None else f"{hostname}:{port}"
    return (
        f"https://{authority}/dataCollectionRules/{dcr_id}"
        f"/streams/{stream_name}?api-version=2023-01-01"
    )


def send_batch(
    records: list[dict],
    dce_uri: str,
    dcr_id: str,
    stream_name: str,
    token: str,
) -> int:
    """Send a batch of records to the DCE ingestion endpoint."""
    url = build_ingestion_url(dce_uri, dcr_id, stream_name)
    if len(records) > BATCH_SIZE or len(json.dumps(records).encode("utf-8")) > MAX_BATCH_BYTES:
        raise ValueError("Ingestion batch exceeded its record or byte limit")
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            resp = requests.post(
                url,
                json=records,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                timeout=60,
                allow_redirects=False,
            )
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
            if attempt == MAX_RETRIES:
                raise
            delay = RETRY_DELAY
        else:
            if 200 <= resp.status_code < 300:
                return resp.status_code
            if resp.status_code not in (408, 429, 500, 502, 503, 504) or attempt == MAX_RETRIES:
                raise requests.exceptions.HTTPError(
                    f"Ingestion refused (HTTP {resp.status_code})", response=resp
                )
            delay = RETRY_DELAY
            if resp.status_code == 429:
                seconds = resp.headers.get("Retry-After", "")
                if seconds.isascii() and seconds.isdecimal():
                    if len(seconds) > 6 or int(seconds) > MAX_RETRY_AFTER:
                        raise requests.exceptions.HTTPError("Retry-After exceeds the wait budget", response=resp)
                    delay = int(seconds)
        print(f"  Transient failure, retrying in {delay}s (attempt {attempt}/{MAX_RETRIES})")
        time.sleep(delay)
    raise RuntimeError("Batch ingestion exhausted all retry attempts")


def main():
    tenant_id = get_env("CCF_TENANT_ID")
    client_id = get_env("CCF_CLIENT_ID")
    client_secret = get_env("CCF_CLIENT_SECRET")
    dce_uri = get_env("CCF_DCE_URI")
    dcr_id = get_env("CCF_DCR_ID")
    stream_name = get_env("CCF_STREAM_NAME", "Custom-FeodoTrackerStream")

    # Validate the destination and complete feed before acquiring a credential
    # or sending any prefix of an oversized upstream response.
    build_ingestion_url(dce_uri, dcr_id, stream_name)
    indicators = fetch_indicators()
    records = transform(indicators)
    print(f"  Transformed {len(records)} records")
    if not indicators:
        print("Source feed is empty. No authentication or ingestion was attempted.")
        return
    if not records:
        raise RuntimeError("The nonempty Feodo feed contained no valid indicators; refusing malformed input")
    print("Authenticating via OAuth 2.0 client credentials...")
    token = get_oauth_token(tenant_id, client_id, client_secret)
    print("  Token acquired")

    # Send in batches. total_batches is computed up front so an empty feed still
    # reports cleanly instead of failing on an unbound name after all the work.
    total_sent = 0
    total_batches = (len(records) + BATCH_SIZE - 1) // BATCH_SIZE
    for i in range(0, len(records), BATCH_SIZE):
        batch = records[i : i + BATCH_SIZE]
        batch_num = (i // BATCH_SIZE) + 1
        print(f"Sending batch {batch_num}/{total_batches} ({len(batch)} records)...")
        status = send_batch(batch, dce_uri, dcr_id, stream_name, token)
        total_sent += len(batch)
        print(f"  Status: {status}")

    print(f"\nDone. Sent {total_sent} records in {total_batches} batches.")
    print("Validate actual FeodoTracker_CL ingestion and source timestamps; no fixed latency is guaranteed.")


if __name__ == "__main__":
    main()
