"""
GhostRoute — Detection Content Ingestion Coordinator & Multiprocessing Parser
"""

from __future__ import annotations

import hashlib
import os
import yaml
from pathlib import Path
from multiprocessing import Pool, cpu_count
from typing import Dict, Any, List, Tuple, Optional
import structlog

try:
    import tomllib
except ImportError:
    # Fallback to tomllib if needed (e.g. on older Python versions, though 3.11+ is standard)
    import urllib.request

from .models import DetectionBundle, DetectionVersion, CanonicalRule
from .providers.sigma_provider import SigmaProvider
from .providers.elastic_provider import ElasticProvider
from .providers.splunk_provider import SplunkProvider
from .providers.sentinel_provider import SentinelProvider
from .providers.atomic_provider import AtomicProvider

from .parsers.sigma_parser import SigmaParser
from .parsers.elastic_parser import ElasticParser
from .parsers.splunk_parser import SplunkParser
from .parsers.sentinel_parser import SentinelParser
from .parsers.atomic_parser import AtomicParser

from .normalization.canonicalizer import Canonicalizer

log = structlog.get_logger(__name__)


def _parse_single_file_worker(args: Tuple[str, str]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Multiprocessing worker function to parse and normalize a single rule file.
    Runs at module level to remain picklable.
    """
    file_path_str, provider_name = args
    file_path = Path(file_path_str)
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        # Parse file by extension
        if file_path.suffix == ".toml":
            try:
                import tomllib
            except ImportError:
                # Basic fallback TOML parser if tomllib is missing
                return None, "tomllib missing"
            raw = tomllib.loads(content)
        else:
            raw = yaml.safe_load(content)

        if not isinstance(raw, dict):
            return None, "Content is not a dictionary structure"

        # Select corresponding parser
        parsers = {
            "SigmaHQ": SigmaParser(),
            "Elastic": ElasticParser(),
            "Splunk": SplunkParser(),
            "Sentinel": SentinelParser(),
            "Atomic": AtomicParser()
        }
        
        parser = parsers.get(provider_name)
        if not parser:
            return None, f"No parser registered for provider: {provider_name}"

        parsed = parser.parse(raw)
        canonicalizer = Canonicalizer()
        canonical = canonicalizer.canonicalize(parsed)
        return canonical.model_dump(), None

    except Exception as e:
        return None, str(e)


class DetectionBundleLoader:
    """
    Coordinates pluggable providers and parallel parsers to load and canonicalize rules.
    """

    def __init__(self):
        self.providers = {
            "SigmaHQ": SigmaProvider(),
            "Elastic": ElasticProvider(),
            "Splunk": SplunkProvider(),
            "Sentinel": SentinelProvider(),
            "Atomic": AtomicProvider()
        }
        self.canonicalizer = Canonicalizer()

    def load_bundle(self, force: bool = False) -> DetectionBundle:
        """
        Loads rules using default/fallback offline mock lists.
        """
        all_rules: Dict[str, CanonicalRule] = {}
        
        for name, provider in self.providers.items():
            log.info("loading_rules_from_provider", provider=name)
            raw_rules = provider.fetch_rules(force)
            
            # Map parser
            parsers = {
                "SigmaHQ": SigmaParser(),
                "Elastic": ElasticParser(),
                "Splunk": SplunkParser(),
                "Sentinel": SentinelParser(),
                "Atomic": AtomicParser()
            }
            parser = parsers.get(name)
            if not parser:
                continue
                
            for raw in raw_rules:
                try:
                    parsed = parser.parse(raw)
                    canonical = self.canonicalizer.canonicalize(parsed)
                    all_rules[canonical.id] = canonical
                except Exception as e:
                    log.error("failed_parsing_or_canonicalizing_rule", provider=name, error=str(e))

        import hashlib
        sorted_ids = sorted(all_rules.keys())
        hash_input = "".join(f"{rid}:{all_rules[rid].rule_hash}" for rid in sorted_ids)
        bundle_hash = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()

        return DetectionBundle(
            version=DetectionVersion(version="1.0.0", bundle_hash=bundle_hash),
            rules=all_rules
        )

    def parse_production_repositories(self, base_extracted_dir: Path) -> Tuple[List[CanonicalRule], Dict[str, Any]]:
        """
        Concurrently parses all rule files located under extracted base directory using multiprocessing.
        Returns a list of successfully normalized CanonicalRules and a parsed summary/report.
        """
        tasks: List[Tuple[str, str]] = []
        
        # Define provider subdirectories and patterns
        patterns = {
            "SigmaHQ": ("**/*.yml", "**/*.yaml"),
            "Elastic": ("**/*.toml",),
            "Splunk": ("**/*.yml", "**/*.yaml"),
            "Sentinel": ("**/*.yaml",),
            "Atomic": ("**/*.yaml",)
        }

        for provider, paths in patterns.items():
            provider_dir = base_extracted_dir / provider
            if not provider_dir.exists():
                continue
                
            for pattern in paths:
                for file_path in provider_dir.rglob(pattern):
                    # Filter out helper, templates or config files if necessary
                    if "pack.json" in file_path.name or "test_" in file_path.name:
                        continue
                    tasks.append((str(file_path), provider))

        log.info("starting_parallel_multiprocessing_parse", total_files=len(tasks))
        
        successful_rules: List[CanonicalRule] = []
        failures: List[Dict[str, str]] = []
        stats = {prov: {"parsed": 0, "failed": 0} for prov in patterns}

        # Run parallel parsing using Process Pool
        num_workers = max(1, cpu_count() - 1)
        with Pool(processes=num_workers) as pool:
            results = pool.map(_parse_single_file_worker, tasks)

        for (file_path_str, provider_name), (rule_dict, err) in zip(tasks, results):
            if err:
                failures.append({"file": file_path_str, "provider": provider_name, "error": err})
                stats[provider_name]["failed"] += 1
            elif rule_dict:
                try:
                    rule = CanonicalRule.model_validate(rule_dict)
                    successful_rules.append(rule)
                    stats[provider_name]["parsed"] += 1
                except Exception as e:
                    failures.append({"file": file_path_str, "provider": provider_name, "error": str(e)})
                    stats[provider_name]["failed"] += 1

        report = {
            "total_files_found": len(tasks),
            "successfully_parsed": len(successful_rules),
            "failed_parsing": len(failures),
            "provider_stats": stats,
            "failures": failures[:100]  # Limit sample failures in log
        }
        
        log.info("parallel_parsing_completed", successful=len(successful_rules), failed=len(failures))
        return successful_rules, report
