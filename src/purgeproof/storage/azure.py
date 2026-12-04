"""Read-only Azure ADLS Gen2 (HNS) & Microsoft Fabric OneLake config.

IMPORTANT: Blob Versioning is UNSUPPORTED on ADLS Gen2 accounts with Hierarchical
Namespace (HNS) enabled. On HNS & OneLake, inspect Blob/Container Soft Delete only.
"""

from __future__ import annotations

from dataclasses import dataclass

from purgeproof.storage import InvalidPathError


@dataclass(frozen=True)
class AzureReadOnlyConfig:
    account: str
    container: str
    is_hns_enabled: bool = True

    def validate(self) -> None:
        if not self.account.strip() or not self.container.strip():
            raise InvalidPathError("Azure account and container must be non-empty")
