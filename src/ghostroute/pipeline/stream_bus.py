"""
GhostRoute — Real-Time Async Streaming Ingestion Bus & SSE Event Stream
========================================================================
Provides a high-throughput, non-blocking asynchronous event bus (`StreamingIngestBus`)
for real-time security log processing and live dashboard push notifications (Server-Sent Events).

Features:
  - Non-blocking async queue with backpressure handling
  - Subscriber callbacks & async SSE stream generator
  - Real-time DetectionEngine integration
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator, Callable
from typing import TYPE_CHECKING

import structlog

from ghostroute.features.featurize import featurize_events
from ghostroute.schema.canonical_event import CanonicalEvent

if TYPE_CHECKING:
    from ghostroute.detection.engine import DetectionEngine
    from ghostroute.detection.schema import DetectionResult

log = structlog.get_logger(__name__)


class StreamingIngestBus:
    """
    Asynchronous streaming ingestion bus for real-time log pipelines.

    Parameters
    ----------
    max_queue_size: maximum buffered events before backpressure applies
    """

    def __init__(self, max_queue_size: int = 10_000) -> None:
        self.max_queue_size = max_queue_size
        self._queue: asyncio.Queue[CanonicalEvent] = asyncio.Queue(maxsize=max_queue_size)
        self._subscribers: list[Callable[[DetectionResult], None]] = []
        self._is_running = False
        self._worker_task: asyncio.Task | None = None
        self._processed_count = 0

    def subscribe(self, callback: Callable[[DetectionResult], None]) -> None:
        """Register a callback function to receive DetectionResults in real time."""
        self._subscribers.append(callback)

    async def publish(self, event: CanonicalEvent) -> None:
        """Publish a single CanonicalEvent into the streaming bus."""
        await self._queue.put(event)

    async def publish_batch(self, events: list[CanonicalEvent]) -> None:
        """Publish a list of CanonicalEvents into the bus."""
        for ev in events:
            await self._queue.put(ev)

    async def start(self, detection_engine: DetectionEngine, batch_size: int = 10) -> None:
        """Start the background streaming worker."""
        if self._is_running:
            return
        self._is_running = True
        self._worker_task = asyncio.create_task(
            self._worker_loop(detection_engine, batch_size)
        )
        log.info("streaming_bus_started", max_queue_size=self.max_queue_size)

    async def stop(self) -> None:
        """Gracefully shutdown the streaming worker after processing queued events."""
        if not self._is_running:
            return
        self._is_running = False
        if self._worker_task:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
        log.info("streaming_bus_stopped", total_processed=self._processed_count)

    async def _worker_loop(
        self, detection_engine: DetectionEngine, batch_size: int
    ) -> None:
        """Internal async worker loop harvesting events from the queue."""
        while self._is_running:
            batch: list[CanonicalEvent] = []

            # Dequeue up to batch_size items without blocking indefinitely
            try:
                first = await asyncio.wait_for(self._queue.get(), timeout=0.1)
                batch.append(first)
                self._queue.task_done()

                while len(batch) < batch_size and not self._queue.empty():
                    item = self._queue.get_nowait()
                    batch.append(item)
                    self._queue.task_done()
            except TimeoutError:
                continue
            except asyncio.CancelledError:
                break

            if not batch:
                continue

            # Run feature extraction & detection pipeline
            try:
                fvs = featurize_events(batch)
                results = list(detection_engine.run(batch, fvs))

                for result in results:
                    self._processed_count += 1
                    # Dispatch to all registered subscribers
                    for cb in self._subscribers:
                        try:
                            cb(result)
                        except Exception as exc:
                            log.error("subscriber_callback_failed", error=str(exc))
            except Exception as exc:
                log.error("streaming_batch_processing_failed", error=str(exc))

    async def sse_event_stream(
        self, detection_engine: DetectionEngine
    ) -> AsyncGenerator[str, None]:
        """
        Server-Sent Events (SSE) generator for web clients / dashboard live streams.

        Yields SSE-formatted JSON strings: data: {...}\n\n
        """
        results_queue: asyncio.Queue[DetectionResult] = asyncio.Queue()

        def _enqueue_result(res: DetectionResult) -> None:
            results_queue.put_nowait(res)

        self.subscribe(_enqueue_result)

        if not self._is_running:
            await self.start(detection_engine)

        try:
            while True:
                res = await results_queue.get()
                payload = {
                    "event_id": res.event_id,
                    "timestamp": res.timestamp.isoformat(),
                    "src_entity": res.src_entity,
                    "is_flagged": res.is_flagged,
                    "confidence_score": res.confidence_score,
                    "severity": res.severity,
                    "kill_chain_stage": res.kill_chain_stage,
                }
                yield f"data: {json.dumps(payload)}\n\n"
                results_queue.task_done()
        except asyncio.CancelledError:
            pass
