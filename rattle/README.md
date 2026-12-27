# Rattle Formal Verification Pilot (`pyclone`)

> **Disclaimer:** Uncompiled experimental stub following `anthropics/rattle` research-preview syntax. For high-speed multi-threaded hashing and sync diffing, use `../rust/`.

## Verified Invariant Targets
- **Dry-Run Immutability**: When `dry_run == true`, no mutating action (`COPY`/`DELETE`) is ever committed.
- **Copy vs. Sync Delete Guard**: Copy mode (`allow_delete == false`) can never emit a `DELETE` action.
- **Exact Skip Equivalence**: Matching size & hash always resolves to `SKIP`.
