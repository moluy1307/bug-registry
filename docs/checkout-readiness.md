# Clean checkout inventory

Run `python deploy/check_checkout.py` before proposing a release. The command
compares local runtime, migration, GUI and selected packaging file names with
the current Git index. Exit 1 means a candidate file is absent, untracked or
ignored; exit 2 means Git could not be inspected. Optional deployment overlays,
their image definitions and n8n integration files are included when present.
It does not stage files or
read and print secrets. Review each result: lab-named modules can still be
runtime dependencies, while local fixtures and staging material are excluded.
Unstaged changes to tracked runtime files also fail: their current working-tree
behavior would not be present in an index-based checkout. Use `--json` to emit
a machine-readable manifest of file names grouped by status; this output
contains no environment values or source contents.

The inventory excludes the explicitly identified lab-only modules and
migrations also excluded by the production image and migration profile. It
keeps the standalone GUI and migrations 058/060 despite their names because
the current runtime depends on them. The check inventories a superset of the
remaining runtime candidates and may include optional integrations. It cannot prove runtime reachability, detect
dynamic dependencies outside its selected roots, scan secrets, or establish
which modified tracked files are correct. A passing inventory is not proof of
production readiness. After selecting and committing the release files, build
from a clean checkout and run the appropriate integration and security checks.
