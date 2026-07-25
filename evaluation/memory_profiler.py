"""
GhostRoute — Memory Profiler
==============================
Measures system RAM usage and peak memory footprint using tracemalloc and psutil.
"""

from __future__ import annotations

import os
import tracemalloc
import psutil
from typing import Callable, Any, Dict


class MemoryProfiler:
    """
    Tracks peak and resident memory footprints.
    """

    @staticmethod
    def get_process_memory_mb() -> float:
        """Resident RSS memory usage of the current process in Megabytes."""
        process = psutil.Process(os.getpid())
        return float(process.memory_info().rss / (1024.0 * 1024.0))

    def profile_memory(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Dict[str, Any]:

        """Track peak and resident RAM usage of a function execution."""
        tracemalloc.start()
        process = psutil.Process()
        
        mem_start = process.memory_info().rss
        
        # Execute
        result = func(*args, **kwargs)
        
        mem_end = process.memory_info().rss
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # Convert to Megabytes
        diff_rss_mb = (mem_end - mem_start) / (1024.0 * 1024.0)
        peak_mb = peak / (1024.0 * 1024.0)

        return {
            "rss_diff_mb": max(diff_rss_mb, 0.01),
            "peak_mb": max(peak_mb, 0.05),
            "output": result
        }
