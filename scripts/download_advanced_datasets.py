"""
GhostRoute — Advanced Dataset Downloader
==========================================
Downloads real network and cloud threat telemetry datasets:
  1. Suricata Network Alerts (eve.json)
  2. Zeek Connection Logs (conn.json)
  3. AWS CloudTrail Audit Logs (cloudtrail.json)
"""

from __future__ import annotations

import urllib.request
from pathlib import Path

import structlog

log = structlog.get_logger("download_advanced_datasets")

DATASETS = {
    "suricata/eve.json": "https://raw.githubusercontent.com/FrankHassanabad/suricata-sample-data/master/samples/first-org-conf-2015/eve.json",
    "zeek/conn.json": "https://raw.githubusercontent.com/brimdata/zed-sample-data/main/zeek-ndjson/conn.ndjson",
    "cloudtrail/cloudtrail.json": "https://raw.githubusercontent.com/amazon-archives/cloudwatch-logs-subscription-consumer/master/src/test/resources/aws-cloudtrail-log-example.json",
}


def download_all() -> None:
    base_dir = Path("datasets")
    base_dir.mkdir(parents=True, exist_ok=True)

    for rel_path, url in DATASETS.items():
        out_path = base_dir / rel_path
        out_path.parent.mkdir(parents=True, exist_ok=True)

        log.info("downloading_dataset", url=url, target=str(out_path))
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
            )
            with urllib.request.urlopen(req) as response:
                content = response.read()
            out_path.write_bytes(content)
            log.info("dataset_downloaded_successfully", path=str(out_path), bytes=len(content))
        except Exception as exc:
            log.error("dataset_download_failed", url=url, error=str(exc))


if __name__ == "__main__":
    download_all()
