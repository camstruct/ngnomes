# The held-out runs of December 2026: what ran them

Written for: anyone checking the runs that `docs/evaluation.md`,
"Pre-registered: the held-out runs of December 2026", describes.

These are copies of the scripts and configurations that ran the runs,
kept beside the scanner's own code (they lived in the bench's work
directory, `~/.cache/ngnomes-setbench`). Each copy is the file as it was
when committed here; the git history holds any later version.

| File | What it is |
|---|---|
| `heldout-step1.sh` | Step 1's first driver: krb5's set, then capstone's. Stopped at 15:23 on 3 December while krb5's run went on, which was left running. |
| `heldout-step1b.sh` | The driver that replaced it: waited for krb5's run to end, applied `capstone_limits.py`, ran capstone's set. Its header still describes the third amendment's rule, withdrawn before it ran; the script that ran ignores krb5's record. |
| `capstone_limits.py` | Wrote capstone's three lifted limits into the user's configuration at 19:23, after krb5's run had ended, reading them back through the pinned scanner. Its version of 15:20, which applied the third amendment's rule, was rewritten at 15:41 and is not kept. |
| `config-capstone-limits.diff` | What that write changed in the user's configuration. |
| `staged_clusters.py`, `heldout-step2.sh` | Step 2: the write before the first staged run, and the staged runs' driver. |
| `capstone-fuzz-off.toml`, `capstone-fuzz-on.toml` | The staged arms' configurations. |
| `krb5-digests.txt` | SHA-256 of krb5's scored record, logs and scan records, taken before any of its scores was read. |
