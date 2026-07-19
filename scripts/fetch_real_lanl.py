"""
Fetch a representative subset of the LANL Cyber1 dataset.

Downloads redteam.txt.gz in full (4.8 KB) and streams the first 100,000 lines
of auth.txt.gz (7.2 GB) and proc.txt.gz (2.2 GB) to avoid gigabytes of downloads
while providing real, valid data for training and testing.
"""

from __future__ import annotations

import gzip
import io
import urllib.request
from pathlib import Path


def fetch_full_file(url: str, output_path: Path) -> None:
    print(f"Downloading full file from {url} ...")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    )
    with urllib.request.urlopen(req) as response:
        with gzip.GzipFile(fileobj=response) as gz_file:
            with open(output_path, "wb") as out_file:
                out_file.write(gz_file.read())
    print(f"Saved to {output_path}")


def fetch_partial_file(url: str, output_path: Path, max_lines: int) -> None:
    print(f"Streaming first {max_lines:,} lines from {url} ...")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    )
    
    line_count = 0
    with urllib.request.urlopen(req) as response:
        # We wrap the response in a GzipFile and decompress chunks on the fly
        with gzip.GzipFile(fileobj=response) as gz_file:
            # Wrap in BufferedReader/TextIOWrapper for line-based reading
            reader = io.TextIOWrapper(gz_file, encoding="utf-8", errors="ignore")
            with open(output_path, "w", encoding="utf-8") as out_file:
                for line in reader:
                    out_file.write(line)
                    line_count += 1
                    if line_count >= max_lines:
                        break
                        
    print(f"Saved {line_count:,} lines to {output_path}")


def main() -> None:
    dest_dir = Path("data/lanl")
    
    redteam_url = "https://csr.lanl.gov/data-fence/1784475691/IKKyo7ylMvHcxyxTe9tdKtxaN68=/cyber1/redteam.txt.gz"
    auth_url = "https://csr.lanl.gov/data-fence/1784475691/IKKyo7ylMvHcxyxTe9tdKtxaN68=/cyber1/auth.txt.gz"
    proc_url = "https://csr.lanl.gov/data-fence/1784475691/IKKyo7ylMvHcxyxTe9tdKtxaN68=/cyber1/proc.txt.gz"
    
    # 1. Download redteam.txt.gz in full
    fetch_full_file(redteam_url, dest_dir / "redteam.txt")
    
    # 2. Download partial auth.txt.gz
    fetch_partial_file(auth_url, dest_dir / "auth.txt", max_lines=100000)
    
    # 3. Download partial proc.txt.gz
    fetch_partial_file(proc_url, dest_dir / "proc.txt", max_lines=100000)


if __name__ == "__main__":
    main()
