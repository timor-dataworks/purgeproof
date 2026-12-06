"""Defense-in-depth Zero-Mutation-Liability security & read-only invariant tests.

Proves across 5 independent layers that PurgeProof can NEVER mutate customer tables:
1. Static AST audit across all of `src/purgeproof/` (zero mutating cloud SDK or table-write calls).
2. Storage protocol & adapter public method surface audit.
3. OS-enforced read-only filesystem (`0555`/`0444`) + before/after SHA-256 tree snapshot proof.
4. Runtime `moto` S3 strict read-only proxy allowlist + before/after bucket state invariance proof.
5. Shipped cloud IAM policy templates (`deploy/iam/*.json`) & Helm security-context audit.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from purgeproof.core import lint_table, verify_table
from purgeproof.core.remediation import build_surgical_plan, render_remediation_markdown
from purgeproof.matcher import SubjectLookup
from purgeproof.storage import ReadOnlyStorage
from purgeproof.storage.azure import AzureReadOnlyStorage
from purgeproof.storage.gcs import GcsReadOnlyStorage
from purgeproof.storage.local import LocalStorage
from purgeproof.storage.s3 import S3ReadOnlyConfig, S3ReadOnlyStorage

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "purgeproof"
IAM_DIR = REPO_ROOT / "deploy" / "iam"

HAS_MOTO_AND_PARQUET = all(
    importlib.util.find_spec(mod) is not None for mod in ("boto3", "moto", "pyarrow", "fastavro")
)

# Cloud SDK & destructive filesystem calls forbidden EVERYWHERE in `src/purgeproof/`
FORBIDDEN_GLOBAL_CALLS: frozenset[str] = frozenset(
    {
        "put_object",
        "delete_object",
        "delete_objects",
        "copy_object",
        "upload_file",
        "upload_fileobj",
        "put_bucket_lifecycle_configuration",
        "delete_bucket_lifecycle",
        "put_bucket_versioning",
        "create_bucket",
        "delete_bucket",
        "upload_blob",
        "delete_blob",
        "delete_blobs",
        "set_service_properties",
        "create_container",
        "delete_container",
        "upload_from_filename",
        "upload_from_string",
        "upload_from_file",
        "patch",
        "write_table",
        "ParquetWriter",
        "unlink",
        "rmdir",
        "rmtree",
        "rename",
        "chmod",
        "truncate",
    }
)

# Local filesystem writes forbidden inside core/storage/receipt/matcher/findings
FORBIDDEN_ENGINE_WRITE_CALLS: frozenset[str] = frozenset(
    {"write_text", "write_bytes", "mkdir", "makedirs", "touch"}
)

# Subpaths under `src/purgeproof/` that MUST have zero filesystem writes of any kind
STRICT_ZERO_WRITE_SUBPATHS: tuple[str, ...] = (
    "core",
    "storage",
    "receipt",
    "matcher.py",
    "findings.py",
)

# Strict 6-method S3 read-only allowlist enforced at runtime
S3_READONLY_ALLOWLIST: frozenset[str] = frozenset(
    {
        "head_object",
        "get_object",
        "list_objects_v2",
        "list_object_versions",
        "get_bucket_versioning",
        "get_bucket_lifecycle_configuration",
    }
)


def _iter_source_files() -> list[Path]:
    return sorted(SRC_ROOT.rglob("*.py"))


def _is_engine_path(path: Path) -> bool:
    rel = path.relative_to(SRC_ROOT).as_posix()
    return any(rel == sub or rel.startswith(f"{sub}/") for sub in STRICT_ZERO_WRITE_SUBPATHS)


def _check_open_call_readonly(node: ast.Call) -> bool:
    """Return True iff an `open(...)` or `path.open(...)` call strictly uses read-only mode."""
    mode_arg: ast.expr | None = None
    is_builtin = isinstance(node.func, ast.Name) and node.func.id == "open"
    if is_builtin and len(node.args) >= 2:
        mode_arg = node.args[1]
    elif not is_builtin and len(node.args) >= 1:
        mode_arg = node.args[0]
    for kw in node.keywords:
        if kw.arg == "mode":
            mode_arg = kw.value
    if mode_arg is None:
        return True  # Default mode in Python is "r"
    if isinstance(mode_arg, ast.Constant) and isinstance(mode_arg.value, str):
        return mode_arg.value in {"r", "rb", "rt"}
    return False


def _snapshot_directory(root: Path) -> list[tuple[str, int, str, int]]:
    snap: list[tuple[str, int, str, int]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        st = path.stat()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        snap.append((path.relative_to(root).as_posix(), st.st_size, digest, st.st_mtime_ns))
    return snap


def _chmod_tree_readonly(root: Path) -> None:
    for path in sorted(root.rglob("*"), reverse=True):
        if path.is_file():
            os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        elif path.is_dir():
            os.chmod(path, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP)
    os.chmod(root, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP)


def _chmod_tree_writable(root: Path) -> None:
    os.chmod(root, stat.S_IRWXU)
    for path in sorted(root.rglob("*")):
        if path.is_dir():
            os.chmod(path, stat.S_IRWXU)
        elif path.is_file():
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


class _StrictReadOnlyS3Proxy:
    """Proxy wrapping a real boto3 S3 client that fails hard on ANY non-read-only API call."""

    def __init__(self, real_client: Any) -> None:
        self._real = real_client
        self.called_methods: list[str] = []

    def __getattr__(self, name: str) -> Any:
        if name not in S3_READONLY_ALLOWLIST:
            raise AssertionError(
                f"ZERO-MUTATION VIOLATION: disallowed S3 client method '{name}' accessed!"
            )
        self.called_methods.append(name)
        return getattr(self._real, name)


def _snapshot_s3_bucket(s3_client: Any, bucket: str) -> dict[str, Any]:
    versions_resp = s3_client.list_object_versions(Bucket=bucket)
    versions = sorted(
        (v["Key"], v["VersionId"], v["IsLatest"], v["ETag"], v["Size"])
        for v in versions_resp.get("Versions", [])
    )
    delete_markers = sorted(
        (d["Key"], d["VersionId"], d["IsLatest"]) for d in versions_resp.get("DeleteMarkers", [])
    )
    versioning = s3_client.get_bucket_versioning(Bucket=bucket).get("Status")
    return {
        "versions": versions,
        "delete_markers": delete_markers,
        "versioning": versioning,
    }


def _audit_ast_call(node: ast.Call, src_file: Path, engine_file: bool) -> list[str]:
    found: list[str] = []
    if isinstance(node.func, ast.Attribute):
        attr = node.func.attr
        if attr in FORBIDDEN_GLOBAL_CALLS:
            found.append(f"{src_file.name}:{node.lineno} forbidden .{attr}()")
        if engine_file and attr in FORBIDDEN_ENGINE_WRITE_CALLS:
            found.append(f"{src_file.name}:{node.lineno} engine .{attr}()")
        if engine_file and attr == "open" and not _check_open_call_readonly(node):
            found.append(f"{src_file.name}:{node.lineno} non-readonly .open()")
        return found

    is_open = isinstance(node.func, ast.Name) and node.func.id == "open"
    if engine_file and is_open and not _check_open_call_readonly(node):
        found.append(f"{src_file.name}:{node.lineno} non-readonly open()")
    return found


class TestZeroMutationLiability(unittest.TestCase):
    def test_layer1_ast_zero_mutating_calls_across_source_tree(self) -> None:
        violations: list[str] = []
        for src_file in _iter_source_files():
            tree = ast.parse(src_file.read_text(encoding="utf-8"), filename=str(src_file))
            engine_file = _is_engine_path(src_file)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    violations.extend(_audit_ast_call(node, src_file, engine_file))
        self.assertEqual(violations, [], f"Zero-mutation AST violations found: {violations}")

    def test_layer2_storage_protocol_and_adapters_expose_zero_mutating_methods(self) -> None:
        forbidden_prefixes = (
            "put",
            "delete",
            "write",
            "upload",
            "patch",
            "remove",
            "create",
            "set",
            "update",
            "modify",
            "purge",
            "truncate",
        )
        targets: tuple[type[Any], ...] = (
            ReadOnlyStorage,
            LocalStorage,
            S3ReadOnlyStorage,
            AzureReadOnlyStorage,
            GcsReadOnlyStorage,
        )
        for cls in targets:
            for name in dir(cls):
                if name.startswith("_"):
                    continue
                self.assertFalse(
                    name.lower().startswith(forbidden_prefixes),
                    f"{cls.__name__}.{name} violates ReadOnlyStorage zero-mutation contract",
                )

    def test_layer3_os_enforced_readonly_directory_is_bit_identical_before_and_after(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            table_dir = Path(tmp) / "ro_table"
            meta = table_dir / "metadata"
            meta.mkdir(parents=True)
            (meta / "v1.metadata.json").write_text(
                json.dumps(
                    {
                        "format-version": 2,
                        "properties": {},
                        "refs": {"main": {"snapshot-id": 1}, "stale_tag": {"snapshot-id": 1}},
                    }
                ),
                encoding="utf-8",
            )
            before = _snapshot_directory(table_dir)
            _chmod_tree_readonly(table_dir)
            try:
                storage = LocalStorage(table_dir)
                lint_rep = lint_table(storage, f"file://{table_dir}")
                verify_rep = verify_table(
                    storage,
                    f"file://{table_dir}",
                    SubjectLookup.from_raw_subjects(["anna.mueller.test001@example.invalid"]),
                )
                render_remediation_markdown(lint_rep)
                build_surgical_plan(verify_rep)
                after = _snapshot_directory(table_dir)
                self.assertEqual(before, after)
            finally:
                _chmod_tree_writable(table_dir)

    @unittest.skipUnless(HAS_MOTO_AND_PARQUET, "requires boto3, moto[s3], pyarrow, and fastavro")
    def test_layer4_moto_s3_strict_readonly_proxy_and_bucket_state_invariance(self) -> None:
        import boto3
        from moto import mock_aws

        fixtures_dir = REPO_ROOT / "fixtures"
        if str(fixtures_dir) not in sys.path:
            sys.path.insert(0, str(fixtures_dir))
        import generate_fixtures as fx

        prev_env = {
            k: os.environ.get(k)
            for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION")
        }
        os.environ["AWS_ACCESS_KEY_ID"] = "testing"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
        os.environ["AWS_DEFAULT_REGION"] = "eu-central-1"

        try:
            with mock_aws(), tempfile.TemporaryDirectory() as tmp:
                s3 = boto3.client("s3", region_name="eu-central-1")
                bucket, prefix = "zero-mutation-audit", "silver/customers"
                s3.create_bucket(
                    Bucket=bucket,
                    CreateBucketConfiguration={"LocationConstraint": "eu-central-1"},
                )
                s3.put_bucket_versioning(
                    Bucket=bucket, VersioningConfiguration={"Status": "Enabled"}
                )

                local_table = fx.build_fx_parquet_metrics_none(Path(tmp) / "table")
                for fpath in sorted(local_table.rglob("*")):
                    if fpath.is_file():
                        rel = fpath.relative_to(local_table).as_posix()
                        s3.put_object(Bucket=bucket, Key=f"{prefix}/{rel}", Body=fpath.read_bytes())

                # Create a hidden noncurrent version behind a delete marker too
                removed_key = f"{prefix}/data/old-removed.parquet"
                s3.put_object(Bucket=bucket, Key=removed_key, Body=b"PAR1-noncurrent")
                s3.delete_object(Bucket=bucket, Key=removed_key)

                before_state = _snapshot_s3_bucket(s3, bucket)
                proxy = _StrictReadOnlyS3Proxy(s3)
                storage = S3ReadOnlyStorage(
                    S3ReadOnlyConfig(bucket=bucket, prefix=prefix, region="eu-central-1"),
                    client=proxy,
                )

                lint_rep = lint_table(storage, f"s3://{bucket}/{prefix}")
                verify_rep = verify_table(
                    storage,
                    f"s3://{bucket}/{prefix}",
                    SubjectLookup.from_raw_subjects([fx.SYNTHETIC_EMAIL]),
                    pii_columns=["email"],
                )
                build_surgical_plan(verify_rep)
                render_remediation_markdown(lint_rep)

                after_state = _snapshot_s3_bucket(s3, bucket)
                self.assertEqual(before_state, after_state)
                self.assertTrue(proxy.called_methods)
                self.assertTrue(set(proxy.called_methods).issubset(S3_READONLY_ALLOWLIST))
        finally:
            for k, val in prev_env.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val

    def test_layer5_iam_policy_templates_and_helm_enforce_readonly(self) -> None:
        aws_doc = json.loads((IAM_DIR / "aws-s3-readonly.json").read_text(encoding="utf-8"))
        allow_actions = [
            act
            for stmt in aws_doc["Statement"]
            if stmt["Effect"] == "Allow"
            for act in stmt["Action"]
        ]
        deny_actions = {
            act
            for stmt in aws_doc["Statement"]
            if stmt["Effect"] == "Deny"
            for act in stmt["Action"]
        }
        for act in allow_actions:
            self.assertFalse(
                any(tok in act.lower() for tok in ("put", "delete", "write", "create", "restore")),
                f"Mutating AWS IAM action allowed: {act}",
            )
        self.assertIn("s3:Put*", deny_actions)
        self.assertIn("s3:Delete*", deny_actions)

        azure_doc = json.loads((IAM_DIR / "azure-adls-readonly.json").read_text(encoding="utf-8"))
        for act in [*azure_doc["Actions"], *azure_doc["DataActions"]]:
            self.assertTrue(act.endswith("/read"), f"Non-read Azure permission: {act}")
        self.assertTrue(any("delete" in a for a in azure_doc["NotDataActions"]))

        gcs_doc = json.loads((IAM_DIR / "gcs-readonly.json").read_text(encoding="utf-8"))
        for perm in gcs_doc["includedPermissions"]:
            self.assertTrue(
                perm.endswith((".get", ".list")),
                f"Non-read GCS permission: {perm}",
            )

        helm_tpl = (
            REPO_ROOT / "deploy" / "helm" / "purgeproof" / "templates" / "cronjob.yaml"
        ).read_text(encoding="utf-8")
        self.assertIn("readOnlyRootFilesystem: true", helm_tpl)
        self.assertIn("runAsNonRoot: true", helm_tpl)
        self.assertIn("allowPrivilegeEscalation: false", helm_tpl)


if __name__ == "__main__":
    unittest.main()
