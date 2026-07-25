"""
GhostRoute — CPU Cycle Profiler
===============================
Measures CPU utilization and load during data-heavy pipelines.
"""

from __future__ import annotations

import time
import os
try:
    import psutil
except ImportError:
    psutil = None


class CpuProfiler:
    """
    Profiles CPU load metrics across evaluation phases.
    """

    @staticmethod
    def measure_cpu_percent(interval: float = 0.1) -> float:
        if psutil is not None:
            return float(psutil.cpu_percent(interval=interval))
        return 0.0

    @staticmethod
    def get_process_cpu_time() -> float:
        """
        Cumulative CPU time (system + user) of current process.
        """
        if psutil is not None:
            times = psutil.Process(os.getpid()).cpu_times()
            return float(times.user + times.system)
        return time.process_time()
