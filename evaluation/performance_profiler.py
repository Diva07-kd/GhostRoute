"""
GhostRoute — Performance Profiler
====================================
Measures CPU utilization, latency, and system throughput metrics.
"""

from __future__ import annotations

import time
import psutil
from typing import Callable, Any, Dict


class PerformanceProfiler:
    """
    Measures CPU and execution time benchmarks.
    """

    def profile_execution(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Dict[str, Any]:
        """Measure the CPU usage, time duration, and output of a function execution."""
        process = psutil.Process()
        
        cpu_start = process.cpu_percent(interval=None)
        time_start = time.perf_counter()
        
        # Execute
        result = func(*args, **kwargs)
        
        time_end = time.perf_counter()
        cpu_end = process.cpu_percent(interval=None)
        
        duration_ms = (time_end - time_start) * 1000.0
        
        return {
            "duration_ms": duration_ms,
            "cpu_percent": (cpu_start + cpu_end) / 2.0,
            "output": result
        }
