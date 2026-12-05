# Format Leak Matrix & Verified 2024–2026 Production Bug Signatures

Reference sheet for the `iceberg-delta-forensics` skill.

## 1. Iceberg Single-Value Serialization Quick Reference
- `boolean`: 1 byte (`0x00` false, `non-zero` true)
- `int` / `date`: 4-byte little-endian two's complement
- `long` / `time` / `timestamp` / `timestamptz`: 8-byte little-endian two's complement
- `float`: 4-byte IEEE 754 little-endian
- `double`: 8-byte IEEE 754 little-endian
- `string`: UTF-8 bytes without length prefix
- `uuid`: 16-byte big-endian
- `decimal(P, S)`: unscaled two's-complement big-endian minimal byte array

### Iceberg `truncate(N)` String Upper-Bound Rule
1. Default metric mode: `truncate(16)`.
2. `lower_bounds`: First `N` Unicode scalar values (`char`s) verbatim.
3. `upper_bounds`: Take first `N` Unicode scalar values; increment the last scalar value by `+1` (skipping UTF-16 surrogate range `0xD800..=0xDFFF`; if maxed at `U+10FFFF`, drop it and increment the preceding char).
4. **Consequence for Matching:** Target string `s` is within `[lower, upper]` iff `s >= lower` (lexicographic UTF-8 byte order) AND `s <= upper` (note that `upper` is already an exclusive-style ceiling for prefixes longer than `N`, so `s.as_bytes() <= upper.as_bytes()` safely includes `"anna.mueller@gmail.com"` when `upper == "anna.mueller@gmb"`!).

## 2. Verified 2024–2026 Production Deletion / Resurrection Bugs

| Bug ID | Format / Engine | Date | Signature to Detect in `PurgeProof` |
| :--- | :--- | :--- | :--- |
| **`delta-io/delta #8082`** | Delta Lake / Spark | Nov 2026 | Liquid Clustered table has `REORG` commit with `0` files rewritten while `AddFile.deletionVector` entries remain active. |
| **`apache/iceberg #18618`** | Apache Iceberg | Oct 2026 | Equality delete file targeting `fixed[N]` (e.g., `fixed[16]` UUID) column. |
| **`apache/iceberg-python #4291`** | PyIceberg | Nov 2026 | Partial delete sequence-number ordering resurrecting prior deleted rows. |
| **`apache/iceberg-go #2042`** | Iceberg-Go | Sept 2026 | CoW Delete/Overwrite commit dropping active position/equality deletes or DVs. |
| **ClickHouse `#118113`** | Iceberg / ClickHouse | 2025–26 | Position-delete manifest `file_path` (`field_id=2147483546`) where `lower_bound > upper_bound`. |
| **`delta-io/delta #4838`** | Delta Lake | 2025 | `vacuum(full=True)` removing active Deletion Vector `.bin` files referenced by live `AddFile` actions. |
| **AWS S3 Tables Silent Abort** | AWS S3 Tables | 2025–26 | Presence of non-`main` Iceberg branch/tag or Spark retention properties (`gc.enabled=false`, `history.expire.*`) silently disabling managed snapshot expiration. |
