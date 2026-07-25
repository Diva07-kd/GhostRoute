"""
GhostRoute — SOAR Connector Interfaces
=========================================
Vendor-neutral abstract interfaces for EDR, Firewall, Identity, and Notification systems.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict


class BaseConnector(ABC):
    """Abstract interface for all outbound SOAR integrations."""

    @abstractmethod
    def execute_task(self, action: str, target: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a connector task and return standard output data."""
        pass


class EndpointConnector(BaseConnector):
    """Abstract EDR/Host Response connector."""
    pass


class FirewallConnector(BaseConnector):
    """Abstract firewall or web-proxy configuration connector."""
    pass


class IdentityConnector(BaseConnector):
    """Abstract identity management (Active Directory / IAM) connector."""
    pass


class NotificationConnector(BaseConnector):
    """Abstract email or notification chat gateway connector."""
    pass


class TicketingConnector(BaseConnector):
    """Abstract ITSM / Case Ticketing integration connector."""
    pass
