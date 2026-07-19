"""GhostRoute pipeline package."""

from ghostroute.pipeline.ingest import ADAPTER_REGISTRY, IngestSummary, ingest_file

__all__ = ["ingest_file", "IngestSummary", "ADAPTER_REGISTRY"]
