"""Read-only Google Cloud Storage (GCS) config.

IMPORTANT: GCS enforces a default 7-day Soft Delete policy and explicitly forbids
early permanent deletion of soft-deleted objects. Audit soft-deleted generations,
report exact UTC expiry timestamps, and flag bucket soft_delete_policy config.
"""

from __future__ import annotations

from dataclasses import dataclass

from purgeproof.storage import InvalidPathError


@dataclass(frozen=True)
class GcsReadOnlyConfig:
    bucket: str

    def validate(self) -> None:
        if not self.bucket.strip():
            raise InvalidPathError("GCS bucket name cannot be empty")
