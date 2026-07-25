"""GhostRoute pipeline package."""

from ghostroute.pipeline.ingest import ADAPTER_REGISTRY, IngestSummary, ingest_file
from ghostroute.pipeline.stream_bus import StreamingIngestBus

__all__ = ["ingest_file", "IngestSummary", "ADAPTER_REGISTRY", "StreamingIngestBus"]
