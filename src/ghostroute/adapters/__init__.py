"""GhostRoute adapters package."""

from ghostroute.adapters.base import BaseAdapter
from ghostroute.adapters.cef_adapter import CefAdapter
from ghostroute.adapters.evtx_adapter import EvtxAdapter
from ghostroute.adapters.goad_adapter import GoadAdapter
from ghostroute.adapters.lanl_adapter import LanlAdapter
from ghostroute.adapters.mordor_adapter import MordorAdapter
from ghostroute.adapters.syslog_adapter import SyslogAdapter
from ghostroute.adapters.universal_adapter import ADAPTER_REGISTRY, UniversalAdapter, detect_adapter

__all__ = [
    "BaseAdapter",
    "CefAdapter",
    "EvtxAdapter",
    "GoadAdapter",
    "LanlAdapter",
    "MordorAdapter",
    "SyslogAdapter",
    "UniversalAdapter",
    "ADAPTER_REGISTRY",
    "detect_adapter",
]
