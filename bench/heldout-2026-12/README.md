# The held-out runs of December 2026: what ran them

Written for: anyone checking the runs that `docs/evaluation.md`,
"Pre-registered: the held-out runs of December 2026", describes.

The scripts and configurations that ran the runs, beside the scanner's
own code. Step 1's drivers and the configuration change before capstone
lived in the bench's work directory (`~/.cache/ngnomes-setbench`) and
are copied here as they ran; step 2 runs from the files here, which its
driver holds to the committed version. The git history holds every
version.

| File | What it is |
|---|---|
| `heldout-step1.sh` | Step 1's first driver: krb5's set, then capstone's. Stopped at 15:23 on 3 December while krb5's run went on, which was left running. |
| `heldout-step1b.sh` | The driver that replaced it: waited for krb5's run to end, applied `capstone_limits.py`, ran capstone's set. Its header still describes the third amendment's rule, withdrawn before it ran; the script that ran ignores krb5's record. |
| `capstone_limits.py` | Wrote capstone's three lifted limits into the user's configuration at 19:23, after krb5's run had ended, reading them back through the pinned scanner. Its version of 15:20, which applied the third amendment's rule, was rewritten at 15:41 and is not kept. |
| `config-capstone-limits.diff` | What that write changed in the user's configuration. |
| `krb5-digests.txt` | SHA-256 of krb5's scored record, logs and scan records, taken at 20:37 on 3 December, before any of its scores was read. |
| `capstone-digests.txt` | The same for capstone's base scan, taken by code when its run ends. |
| `heldout-step2.sh` | Step 2's driver: the eight repeats in the order off, on, on, off, off, on, on, off, each with its own log, a repeat made again only after a stop the registration names, and the checks it makes before and after each. Run it from the repository: `sh bench/heldout-2026-12/heldout-step2.sh BASE_SCAN_DIR [--yes] [--from SLOT [--again]]`. |
| `staged_check.py` | Those checks: the arms' settings and their digest, that no other run goes on, step 2's spend against its ceiling, that a fuzzing-on repeat set fuzzing up, that a record would be compared, and how a stopped repeat stopped. None prints a result. |
| `capstone-fuzz-off.toml`, `capstone-fuzz-on.toml` | The staged arms' configurations: no scan cap, an unbounded hold, 60 clusters with 2.5 M fresh tokens a cluster a tier, no reproduction deadline; they differ only in `reproduction.fuzz.enabled`. |
| `readers.py`, `readers.sha256` | The blind readers' procedure (its models, its prompt, its draw and how verdicts combine), committed before the first staged run with its SHA-256, and tried on a development scan only. |
| `staged_clusters.py` | Written for the seventh amendment's lift of the cap on clusters, withdrawn by the eighth before any staged run; never run. |
