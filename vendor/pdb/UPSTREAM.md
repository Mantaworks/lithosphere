# PDB reader provenance

This directory contains the published `pdb`0.8.0 Rust format reader, originally from Sentry/Will Glynn. The upstream MIT and Apache2.0 licences and notices are preserved. No external decompiler is linked.

Source: https://static.crates.io/crates/pdb/pdb-0.8.0.crate
Registry archive SHA256: `82040a392923abe6279c00ab4aff62d5250d1c8555dc780e4b02783a7aa74863`.

Lithosphere's changes check nested LF_ARGLIST counts before allocation, return an error for unknown numeric leaves in debug builds, and sign-extend LF_CHAR numeric values. The C13 path also checks module line slices and coordinate arithmetic, bounds allocated line subsections, and leaves unsorted line spans without an invented length instead of triggering a debug assertion. Engine-level MSF/type/source-view bounds remain required. The original verified archive is retained under target/references; production uses this project-local copy.
