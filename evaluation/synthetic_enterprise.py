"""
GhostRoute — Synthetic Enterprise Domain Entities
==================================================
Defines structure for synthesizing hosts, users, services, and accounts.
"""

from __future__ import annotations

import random


class SyntheticEnterprise:
    """
    Simulates a realistic corporate Active Directory domain topology.
    """

    def __init__(self, num_workstations: int = 1000, num_users: int = 2000) -> None:
        # Critical AD Infrastructure
        self.domain_controllers = [f"CORP-DC-0{i}" for i in range(1, 4)]
        self.backup_servers = [f"CORP-BKUP-0{i}" for i in range(1, 3)]
        self.db_servers = [f"CORP-SQL-PROD-0{i}" for i in range(1, 6)]
        self.file_servers = [f"CORP-FILE-0{i}" for i in range(1, 11)]
        
        # General workstations
        self.workstations = [f"WKSTN-{i:04d}" for i in range(1, num_workstations + 1)]
        
        # User Accounts
        self.admin_users = [f"adm_user_{i}" for i in range(1, 51)]
        self.service_accounts = [f"svc_backup", "svc_sql", "svc_replication", "svc_iis"]
        self.standard_users = [f"user_{i}" for i in range(1, num_users + 1)]

    def get_random_host(self, exclude_dc: bool = False) -> str:
        r = random.random()
        if r < 0.85:
            return random.choice(self.workstations)
        if r < 0.95:
            return random.choice(self.file_servers)
        if exclude_dc:
            return random.choice(self.db_servers)
        return random.choice(self.domain_controllers)

    def get_random_user(self) -> str:
        r = random.random()
        if r < 0.90:
            return random.choice(self.standard_users)
        if r < 0.98:
            return random.choice(self.service_accounts)
        return random.choice(self.admin_users)
