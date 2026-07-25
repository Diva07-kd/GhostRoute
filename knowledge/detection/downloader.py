"""
GhostRoute — Rule Ingestion and Caching Downloader
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import zipfile
import urllib.request
import subprocess
from pathlib import Path
from typing import Dict, Any, List, Optional
import structlog

log = structlog.get_logger(__name__)

DEFAULT_URLS = {
    "SigmaHQ": "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip",
    "Elastic": "https://github.com/elastic/detection-rules/archive/refs/heads/main.zip",
    "Splunk": "https://github.com/splunk/security_content/archive/refs/heads/develop.zip",
    "Sentinel": "https://github.com/Azure/Azure-Sentinel.git",
    "Atomic": "https://github.com/redcanaryco/atomic-red-team.git"
}


class RuleDownloader:
    """
    Downloads and caches detection rule archives from remote repositories.
    Supports offline fallback cache.
    """

    def __init__(self, provider_name: str, repo_url: Optional[str] = None):
        self.provider_name = provider_name
        self.cache_dir = Path(os.getenv("APPDATA", ".")) / "ghostroute" / "cache" / "rules"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.repo_url = repo_url or DEFAULT_URLS.get(provider_name)
        self.cache_file = self.cache_dir / f"{provider_name}_rules.json"

    def download_archive(self, force: bool = False) -> Optional[Path]:
        if not self.repo_url:
            return None
            
        if self.provider_name in ["Sentinel", "Atomic"]:
            target_dir = self.cache_dir / "extracted" / self.provider_name
            if target_dir.exists() and not force:
                log.info("using_cached_git_repo", provider=self.provider_name)
                return target_dir

            log.info("running_shallow_git_clone", provider=self.provider_name, url=self.repo_url)
            try:
                if target_dir.exists():
                    shutil.rmtree(target_dir)
                    
                env = os.environ.copy()
                env["GIT_TERMINAL_PROMPT"] = "0"
                
                # Clone only the latest commit of the repository
                subprocess.run(
                    ["git", "clone", "--depth", "1", self.repo_url, str(target_dir)],
                    env=env,
                    check=True,
                    timeout=90,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                log.info("shallow_clone_completed", provider=self.provider_name)
                return target_dir
            except Exception as e:
                log.error("failed_shallow_clone", provider=self.provider_name, error=str(e))
                if target_dir.exists():
                    log.info("falling_back_to_existing_sparse_dir", provider=self.provider_name)
                    return target_dir
                return None

        zip_path = self.cache_dir / f"{self.provider_name}_repo.zip"
        try:
            req = urllib.request.Request(self.repo_url, method="HEAD", headers={"User-Agent": "GhostRoute-Agent/1.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                remote_size = int(resp.headers.get("Content-Length", 0))
        except Exception:
            remote_size = 0
            
        if zip_path.exists() and not force:
            if remote_size == 0 or zip_path.stat().st_size == remote_size:
                log.info("using_cached_zip_archive", provider=self.provider_name, path=str(zip_path))
                return zip_path

        log.info("downloading_zip_archive", provider=self.provider_name, url=self.repo_url)
        retries = 3
        for attempt in range(retries):
            try:
                req = urllib.request.Request(self.repo_url, headers={"User-Agent": "GhostRoute-Agent/1.0"})
                with urllib.request.urlopen(req, timeout=30) as resp:
                    with open(zip_path, "wb") as f:
                        while chunk := resp.read(65536):
                            f.write(chunk)
                log.info("download_complete", provider=self.provider_name)
                return zip_path
            except Exception as e:
                log.warn("download_attempt_failed", provider=self.provider_name, attempt=attempt+1, error=str(e))
                if attempt == retries - 1:
                    if zip_path.exists():
                        log.info("falling_back_to_existing_local_zip", provider=self.provider_name)
                        return zip_path
                    return None
        return None

    def extract_archive(self, zip_path: Path) -> Path:
        if zip_path.is_dir():
            return zip_path

        extract_to = self.cache_dir / "extracted" / self.provider_name
        extract_to.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                zip_ref.extractall(extract_to)
            log.info("extracted_archive_successfully", provider=self.provider_name, path=str(extract_to))
        except Exception as e:
            log.error("failed_extracting_archive", provider=self.provider_name, error=str(e))
        return extract_to

    def fetch_raw_rules(self, force: bool = False, fallback_rules: List[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        if self.cache_file.exists() and not force:
            log.info("loading_rules_from_local_cache", provider=self.provider_name, path=str(self.cache_file))
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                log.warn("failed_loading_cached_rules", provider=self.provider_name, error=str(e))

        rules = fallback_rules or []
        if not self.cache_file.exists() and rules:
            try:
                with open(self.cache_file, "w", encoding="utf-8") as f:
                    json.dump(rules, f, indent=2)
            except Exception as e:
                log.warn("failed_writing_fallback_cache", provider=self.provider_name, error=str(e))
        return rules

    def get_rules_hash(self) -> str:
        if self.provider_name in ["Sentinel", "Atomic"]:
            target_dir = self.cache_dir / "extracted" / self.provider_name
            if not target_dir.exists():
                return hashlib.sha256(b"[]").hexdigest()
            sha = hashlib.sha256()
            for path in sorted(target_dir.rglob("*")):
                if path.is_file():
                    sha.update(path.name.encode("utf-8"))
            return sha.hexdigest()

        zip_path = self.cache_dir / f"{self.provider_name}_repo.zip"
        if not zip_path.exists():
            return hashlib.sha256(b"[]").hexdigest()
        sha = hashlib.sha256()
        with open(zip_path, "rb") as f:
            while chunk := f.read(8192):
                sha.update(chunk)
        return sha.hexdigest()
