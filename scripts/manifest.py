#!/usr/bin/env python3
"""What produced a bench result, recorded beside it, and the fields in
which two such records differ.

  manifest.py make --out FILE --bin BIN [--check UPSTREAM_CHECK] --config CFG --tree TREE
                   [--set SETS.json ID] [--base SCAN_DIR] [--label TEXT] [--option KEY=VALUE]…
  manifest.py observe --scan SCAN_DIR FILE
  manifest.py diff A B

Two runs of one binary on one input differ, since a model samples, and
a run that changed the binary, the model and the configuration at once
credits none of them. A manifest says what a result was made of, so
that a comparison can refuse two runs that differ in more than the one
factor it tests (scripts/compare.py).

`make`, before a run, records

  binaries      each binary's path and sha256, with the pin.json beside it
                (scripts/pin.sh) when that pin lists this very file, else
                "unpinned"
  config        the effective configuration as the binary prints it
                (`BIN TREE --config CFG --print-config`: the user's own
                config file, the tree's .ngnomes/config.toml and CFG,
                overlaid), parsed, with its text and hash (`config_text`,
                `config_sha256`)
  config_files  the files the binary read it from, each with its hash
                (`user`, `tree`, `given`; a hash of null where there is no
                such file)
  models        the model each layer calls per tier, read from it; a tier
                it leaves to the provider reads "<provider> default"
  options       what the bench was told that is not in the configuration
                (--option KEY=VALUE: which layers it runs, and how)
  set           the set's id, commit and the hash of its own entry, which
                is all the scoring reads; the set file's path and hash
  tree          the tree's commit and whether its files differ from it,
                untracked ones included since a scan reads them, and ignored
                ones since the sandbox copies the whole tree into every
                container (a configure run on the host leaves them), with
                the hash of the difference; a data directory inside the
                tree is no part of it
  base          for a run on a stored scan's discovery output: that scan's
                id, the hash of the candidates discovery left (complete
                lines, without the ones a later layer promoted from a
                signal) and of its stage records through discovery
  measurement   the measurement code's digest, as `scripts/measured.py
                digest` prints it; null where that script is not in the tree
  host          what of the machine can change a run and is not in the
                rest: the Docker server's version when the sandbox is
                Docker and the daemon answers, and the claude CLI's when it
                is the provider (`--version`, nothing else of it)

A stored scan's stage records through discovery are those up to its
last discovery record, which must have succeeded; a scan whose
discovery ran again after a later layer, one whose inventory, build or
context layer ran again after its discovery, or one that is running one
of the layers through discovery now, is refused as a base.

`observe`, after the run and after its record was scored, adds
`observed`: the run's scan id, the layers its scan record holds, the
models its model calls named, per layer and tier, its build profile
(found in the data directory by the tree's name and the key its build
stage recorded) with the sanitizer images of the variants its
reproduction took (as its stage records name them), each with the id
Docker gives it after the run, the fuzzing image among them where the
layer names the one its campaigns ran in, with the toolchain the profile
records for it (the UBSan checks the fuzzing build carries, those it
leaves out, the symbolizer), and what the patch layer read (`patch_inputs`:
the hash of the semantics, test conventions and guidelines the scan
holds, which the data directory caches by tree). It also takes the
measurement code's digest again (`measurement`), since the record was
scored with the code as it is now, hashes each binary again
(`binaries_changed` names one whose file is no longer what `make`
recorded), and hashes again each file the configuration was read from
(`config_files`, and `config_changed`, the roles whose file is no
longer what `make` recorded): a later step of the run (setbench.sh's
resumed reproduction, the upstream check) resolved the configuration
again from those files. compare.py refuses a manifest whose measurement
code or binaries changed, or whose user's or tree's configuration file
did; the given file is rewritten by design where a bench limits a later
step (setbench.sh's `reproduction.only_functions`), and is recorded.

With the claude-code provider a model call records the name it asked
for, so a configuration that names a model by an alias (`opus`) says
nothing of a change in what the alias stands for: name models by their
full id in a run that is compared.

`diff` prints every field in which two manifests differ, saying of each
one that compare.py does not weigh (a time, a label, a scan id, a
location, a file that only says where the configuration came from) why.
It exits 1 when they differ.

Every git command here runs with --no-optional-locks: a tree may be in
use by a scan, and nothing here writes to it. NGNOMES_DOCKER names the
docker client (default `docker`); NGNOMES_CLAUDE_BIN the claude CLI, as
it does for the provider. Nothing here knows any project.
"""
import datetime, hashlib, json, os, re, string, subprocess, sys

try:
    import tomllib
except ImportError:  # before Python 3.11: the configuration is kept as text and hash only
    tomllib = None

HERE = os.path.dirname(os.path.abspath(__file__))
# The layers that write a scan's discovery output, in order.
THROUGH_DISCOVERY = ("inventory", "build", "context", "discovery")
# The layers that call a model, and the tiers each may use.
LAYERS = ("build", "context", "discovery", "reproduction", "patch", "report")
TIERS = ("cheap", "main", "strong")
# Layers with a `model` of their own that takes every tier's place.
OWN_MODEL = ("reproduction", "patch")
# Settings that say where a thing is, not what a run does.
LOCATIONS = ("config.data_dir", "config.llm.api_key_file")
# What the patch layer read, as the scan holds it: mined once per tree and cached in the data directory.
PATCH_INPUTS = ("semantics", "test_conventions", "guidelines")


class Refused(Exception):
    """A manifest, or a clone, that cannot be made from what was given."""


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def answer(argv, timeout=30):
    """What a command prints when it succeeds, or None: not installed,
    failed, silent, or still running after `timeout` seconds."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = r.stdout.strip()
    return out if r.returncode == 0 and out else None


def docker():
    return os.environ.get("NGNOMES_DOCKER") or "docker"


def git(repo, *args):
    r = subprocess.run(["git", "--no-optional-locks", "-C", repo, *args], capture_output=True, stdin=subprocess.DEVNULL)
    return r.returncode == 0, r.stdout


def complete_lines(path):
    """The complete lines of a file that another process may be appending
    to: a last line without its newline is still being written. Blank
    lines are left out, as the store leaves them out."""
    if not os.path.exists(path):
        return []
    with open(path, "rb") as fh:
        parts = fh.read().split(b"\n")
    return [p + b"\n" for p in parts[:-1] if p.strip()]


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path, value):
    """Written aside and moved into place: a reader sees the old file or the new one."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(value, fh, indent=1, sort_keys=False)
        fh.write("\n")
    os.replace(tmp, path)


# --- a stored scan's discovery output


def promoted(line):
    """Whether a candidate record was made by a layer after discovery:
    reproduction and patch validation promote an unexpected signal to a
    candidate whose `sources` holds `reproduction`."""
    try:
        return "reproduction" in (json.loads(line).get("sources") or [])
    except ValueError:
        return False


def running_layer(scan_dir, run):
    """The layer a scan marked as running is in, by the last layer event
    it recorded; None when it is not marked as running or recorded none.
    The whole event file is read, since a layer may write many megabytes
    of events after it starts; only the lines that name a layer event are
    parsed."""
    if run.get("status") != "Running":
        return None
    layer = None
    for line in complete_lines(os.path.join(scan_dir, "events.jsonl")):
        if b'"layer_started"' not in line and b'"layer_finished"' not in line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("event") == "layer_started":
            layer = ev.get("layer")
        elif ev.get("event") == "layer_finished":
            layer = None
    return layer


def discovery_of(scan_dir):
    """A stored scan's discovery output: its run record, its stage
    records through discovery (those up to its last discovery record),
    its candidates as discovery left them (complete lines, without those
    a later layer promoted) and the time the last of those stages ended.
    Refused when the last discovery record did not succeed, when a later
    layer's record comes before it (discovery ran again after that layer,
    and what each wrote cannot be told apart), or when the scan is in one
    of the layers through discovery now."""
    path = os.path.join(scan_dir, "run.json")
    if not os.path.exists(path):
        raise Refused("%s holds no run.json: not a stored scan" % scan_dir)
    run = load_json(path)
    every = run.get("stages") or []
    found = [i for i, s in enumerate(every) if s.get("stage") == "discovery"]
    if not found or every[found[-1]].get("outcome") != "Succeeded":
        raise Refused("scan %s has no discovery that succeeded%s" % (run.get("id"), "" if not found else " (its last ended %s)" % json.dumps(every[found[-1]].get("outcome"))))
    stages = every[: found[-1] + 1]
    later = [s.get("stage") for s in stages if s.get("stage") not in THROUGH_DISCOVERY]
    if later:
        raise Refused("scan %s ran its discovery again after its %s layer: what discovery left cannot be told apart from what that layer wrote" % (run.get("id"), later[0]))
    # A layer before discovery that ran again after it rewrote what discovery read (the facts, the units, the inventory).
    again = [s.get("stage") for s in every[found[-1] + 1:] if s.get("stage") in THROUGH_DISCOVERY]
    if again:
        raise Refused("scan %s ran its %s layer again after its discovery: the facts and context a clone copies are not those its discovery read" % (
            run.get("id"), again[0]))
    layer = running_layer(scan_dir, run)
    if layer in THROUGH_DISCOVERY:
        raise Refused("scan %s is running its %s layer: its discovery output is not final" % (run.get("id"), layer))
    candidates = [l for l in complete_lines(os.path.join(scan_dir, "candidates.jsonl")) if not promoted(l)]
    cut = max(int(s.get("finished_at") or 0) for s in stages)
    return run, stages, candidates, cut


def tokens_of(stages):
    total = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "cached_tokens": 0}
    for s in stages:
        for k in total:
            total[k] += int((s.get("tokens") or {}).get(k) or 0)
    return total


def base_record(scan_dir):
    run, stages, candidates, _ = discovery_of(scan_dir)
    return {"id": run.get("id"), "path": os.path.abspath(scan_dir), "candidates_sha256": sha256_bytes(b"".join(candidates)),
            "candidates": len(candidates), "stages_sha256": sha256_bytes(canonical(stages))}


# --- what make records


def binary(path):
    real = os.path.abspath(path)
    if not os.path.isfile(real):
        raise Refused("no binary at %s" % path)
    digest = sha256_file(real)
    pin = os.path.join(os.path.dirname(real), "pin.json")
    rec = {"path": real, "sha256": digest, "pin": "unpinned"}
    if os.path.exists(pin):
        try:
            p = load_json(pin)
        except ValueError:
            p = {}
        # A pin speaks for a binary only while it lists this file's hash.
        if (p.get("binaries") or {}).get(os.path.basename(real)) == digest:
            rec["pin"] = p
    return rec


def printed_config(bin_path, tree, cfg):
    """The effective configuration for a tree, as the binary prints it."""
    try:
        r = subprocess.run([bin_path, tree, "--config", cfg, "--print-config"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    except OSError as e:
        raise Refused("%s cannot be run: %s" % (bin_path, e))
    if r.returncode != 0 or not r.stdout.strip():
        raise Refused("%s --print-config failed for %s with %s: %s" % (bin_path, tree, cfg, (r.stderr or r.stdout).strip()[-400:]))
    return r.stdout


def parse_config(text, what="the printed configuration"):
    if tomllib is None:
        return None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise Refused("%s does not parse: %s" % (what, e))


def config_files(tree, cfg):
    """The files the binary overlays, in its order: the user's own
    (`$XDG_CONFIG_HOME/ngnomes/config.toml`, else under ~/.config), the
    tree's `.ngnomes/config.toml` and the one given, each with the hash
    of its bytes or null where there is none."""
    if "XDG_CONFIG_HOME" in os.environ:
        user = os.path.join(os.environ["XDG_CONFIG_HOME"], "ngnomes", "config.toml")
    elif os.environ.get("HOME"):
        user = os.path.join(os.environ["HOME"], ".config", "ngnomes", "config.toml")
    else:
        user = None
    out = {}
    for role, path in (("user", user), ("tree", os.path.join(tree, ".ngnomes", "config.toml")), ("given", cfg)):
        out[role] = {"path": os.path.abspath(path) if path else None, "sha256": sha256_file(path) if path and os.path.isfile(path) else None}
    return out


def models_of(cfg):
    """The model each layer calls per tier: the layer's own `model`, else
    the tier's, else `llm.model`, else the provider's default for the
    tier, which the binary decides and which is named as such."""
    if cfg is None:
        return None
    llm = cfg.get("llm") or {}
    tiers = llm.get("tiers") or {}
    out = {}
    for layer in LAYERS:
        own = str((cfg.get(layer) or {}).get("model") or "").strip() if layer in OWN_MODEL else ""
        out[layer] = {}
        for tier in TIERS:
            out[layer][tier] = own or str(tiers.get(tier) or "").strip() or str(llm.get("model") or "").strip() or "%s default" % (llm.get("provider") or "openrouter")
    return out


def set_record(sets_file, set_id):
    data = load_json(sets_file)
    st = next((s for s in data.get("sets") or [] if s.get("id") == set_id), None)
    if st is None:
        raise Refused("no set %s in %s" % (set_id, sets_file))
    return {"id": set_id, "project": st.get("project"), "split": st.get("split"), "commit": st.get("commit"), "sha256": sha256_bytes(canonical(st)),
            "file": {"path": os.path.abspath(sets_file), "sha256": sha256_file(sets_file)}}


def outside(tree, data):
    """The pathspec that leaves a data directory inside the tree out of
    what git is asked about the tree: a scan's own store is no change to
    the tree it scans. Empty where the data directory is elsewhere."""
    if not data:
        return []
    rel = os.path.relpath(os.path.realpath(data), os.path.realpath(tree))
    if rel == "." or rel.startswith(".."):
        return []
    return ["--", ".", ":(exclude)%s" % rel]


def tree_changes(tree, data=None):
    """What a checkout holds beyond its commit, as `git status` lists it:
    changed files, files git does not track, and files it ignores, since a
    configure or a build run in the tree leaves those (a generated header,
    a Makefile, objects) and the sandbox copies the whole tree into every
    container. A data directory inside the tree is left out."""
    _, status = git(tree, "status", "--porcelain", "--ignored", *outside(tree, data))
    return [l for l in status.decode("utf-8", "replace").splitlines() if l.strip()]


def tree_record(tree, data=None):
    ok, head = git(tree, "rev-parse", "HEAD")
    if not ok:
        raise Refused("%s is not a git checkout" % tree)
    rec = {"path": os.path.abspath(tree), "commit": head.decode().strip(), "dirty": bool(tree_changes(tree, data))}
    if rec["dirty"]:
        rec["diff_sha256"] = difference(tree, data)
    return rec


def difference(tree, data=None):
    """The hash of what a checkout holds beyond its commit: the diff of
    its tracked files from HEAD, each file git does not track and does not
    ignore, and each file it ignores, by name and content; a data
    directory inside the tree left out."""
    h = hashlib.sha256()
    _, diff = git(tree, "diff", "HEAD", "--binary", "--no-ext-diff", "--no-textconv")
    h.update(diff)
    for kind, extra in ((b"untracked", ()), (b"ignored", ("--ignored",))):
        _, others = git(tree, "ls-files", "--others", *extra, "--exclude-standard", "-z", *outside(tree, data))
        for name in sorted(n for n in others.split(b"\0") if n):
            h.update(b"\0" + kind + b"\0" + name + b"\0")
            try:
                with open(os.path.join(tree.encode(), name), "rb") as fh:
                    h.update(fh.read())
            except OSError:
                h.update(b"(unreadable)")
    return h.hexdigest()


def measurement_digest():
    """`scripts/measured.py digest` of this tree, or None where it is not
    here. A digest that could not be read says so instead of passing for
    an absent one."""
    script = os.path.join(HERE, "measured.py")
    if not os.path.exists(script):
        return None
    r = subprocess.run([sys.executable, "-I", script, "digest"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    out = r.stdout.strip()
    if r.returncode != 0 or not out:
        return "unreadable: %s" % (r.stderr or out).strip()[-200:]
    try:
        return json.loads(out)
    except ValueError:
        return out


def host_record(cfg):
    sandbox = (cfg or {}).get("sandbox") or {}
    llm = (cfg or {}).get("llm") or {}
    host = {"docker": None, "claude": None}
    if sandbox.get("backend", "docker") == "docker":
        host["docker"] = answer([docker(), "version", "--format", "{{.Server.Version}}"])
    # The executable the claude-code provider runs: NGNOMES_CLAUDE_BIN, else
    # the one its base_url names, else `claude`. Another provider never runs it.
    if llm.get("provider") == "claude-code":
        exe = os.environ.get("NGNOMES_CLAUDE_BIN", "").strip() or str(llm.get("base_url") or "").strip() or "claude"
        host["claude"] = answer([exe, "--version"])
    return host


def make(out, bin_path, check, cfg, tree, sets=None, base=None, label="", options=None):
    text = printed_config(bin_path, tree, cfg)
    parsed = parse_config(text)
    binaries = {"ngnomes": binary(bin_path)}
    if check:
        binaries["upstream_check"] = binary(check)
    manifest = {
        "manifest": 1,
        "label": label,
        "made_at": now(),
        "binaries": binaries,
        "config": parsed,
        "config_text": text,
        "config_sha256": sha256_bytes(text.encode()),
        "config_files": config_files(tree, cfg),
        "models": models_of(parsed),
        "options": dict(options or {}),
        "set": set_record(*sets) if sets else None,
        # The scan's store, the tree's .ngnomes unless the configuration names one, is no change to the tree.
        "tree": tree_record(tree, (parsed or {}).get("data_dir") or os.path.join(tree, ".ngnomes")),
        "base": base_record(base) if base else None,
        "measurement": measurement_digest(),
        "host": host_record(parsed),
    }
    write_json(out, manifest)
    return manifest


# --- what observe adds


def models_seen(scan_dir):
    seen = {}
    for line in complete_lines(os.path.join(scan_dir, "events.jsonl")):
        if b'"model_call"' not in line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("event") == "model_call":
            seen.setdefault(ev.get("layer") or "scan", {}).setdefault(ev.get("tier") or "unknown", set()).add(ev.get("model") or "unknown")
    return {layer: {tier: sorted(m) for tier, m in sorted(tiers.items())} for layer, tiers in sorted(seen.items())}


def profile_of(scan_dir, run):
    """The build profile of a scan's tree in its data directory: by the
    tree's name, and among several by the key its build stage recorded."""
    data = os.path.dirname(os.path.dirname(os.path.abspath(scan_dir)))
    name = os.path.basename(str((run.get("scope") or {}).get("root") or "").rstrip("/")) or "project"
    key = None
    for s in run.get("stages") or []:
        m = re.search(r"\bkey ([0-9a-f]{12})\b", s.get("summary") or "") if s.get("stage") == "build" else None
        key = m.group(1) if m else key
    found = []
    profiles = os.path.join(data, "profiles")
    for entry in sorted(os.listdir(profiles)) if os.path.isdir(profiles) else []:
        stem = entry[:-5] if entry.endswith(".json") else ""
        if not stem or any(c not in string.hexdigits for c in stem):
            continue
        try:
            p = load_json(os.path.join(profiles, entry))
        except (OSError, ValueError):
            continue
        if isinstance(p, dict) and (p.get("key") or {}).get("name") == name:
            found.append(p)
    pick = [p for p in found if key and str(p["key"].get("content_hash", "")).startswith(key)] or (found if len(found) == 1 else [])
    return pick[0] if len(pick) == 1 else None


# How the reproduction layer names the sanitizer images it took (crates/ngnomes-repro/src/lib.rs):
# "variants: address+undefined: built TAG (…) | thread: reused TAG; reproduced N of M cluster(s)…".
# A variant's own note may hold a `;` (sanitize.rs: "reused TAG; WITHOUT COVERAGE: …"),
# so the list runs to the clause the layer writes after it.
VARIANT_USED = re.compile(r"(?:^|\| )([A-Za-z0-9+_-]+): (?:built|reused) (\S+?);?(?=\s|$)")
VARIANTS_END = "; reproduced "
# And, after the list, the image its fuzzing campaigns ran in, where the
# toolchain and the fuzzing build were ready: "; fuzzing: image TAG (N UBSan
# check(s); left out: …)". The profile maps it as the variant `fuzz`.
FUZZ_IMAGE = re.compile(r"; fuzzing: image (\S+) \(")
FUZZ_VARIANT = "fuzz"


def used_variants(run):
    """The sanitizer variants a scan's reproduction took an image of, as its
    stage records name them: the patch layer patches only clusters a
    reproduction reproduced, in their images. The fuzzing build is one of
    them (`fuzz`) where the layer names the image its campaigns ran in."""
    used = set()
    for s in run.get("stages") or []:
        if s.get("stage") != "reproduction":
            continue
        text = str(s.get("summary") or "")
        at = text.find("variants: ")
        if at < 0:
            continue
        part = text[at + len("variants: "):]
        end = part.find(VARIANTS_END)
        part = part if end < 0 else part[:end]
        used.update(m.group(1) for m in VARIANT_USED.finditer(part))
        if FUZZ_IMAGE.search(part):
            used.add(FUZZ_VARIANT)
    return used


def observe(scan_dir, path):
    if not os.path.exists(path):
        raise Refused("no manifest at %s to add to: it is made before the run" % path)
    manifest = load_json(path)
    run_path = os.path.join(scan_dir, "run.json")
    run = load_json(run_path) if os.path.exists(run_path) else {}
    profile = profile_of(scan_dir, run)
    # The images of the variants the run used, each by the id it has after
    # the run: an image the profile maps and the run never took may be
    # rebuilt by a later run under the same tag, which says nothing of this one.
    used = used_variants(run)
    images = {}
    for variant, tag in sorted(((profile or {}).get("sanitized_images") or {}).items()):
        if variant not in used:
            continue
        images[variant] = {"tag": tag, "id": answer([docker(), "image", "inspect", "--format", "{{.Id}}", tag]),
                           "coverage": ((profile or {}).get("image_coverage") or {}).get(variant)}
        if variant == FUZZ_VARIANT:
            # What the campaigns were built and read with, as the profile
            # records the toolchain: the UBSan checks the fuzzing build
            # carries, the standard build's it leaves out, the symbolizer.
            tc = (profile or {}).get("fuzz") or {}
            images[variant]["toolchain"] = {"checks": tc.get("checks") or [], "left_out": tc.get("left_out") or [], "symbolizer": tc.get("symbolizer") or ""}
    layers = []
    for s in run.get("stages") or []:
        if s.get("stage") not in layers:
            layers.append(s.get("stage"))
    inputs = {}
    for name in PATCH_INPUTS:
        held = os.path.join(scan_dir, name + ".json")
        if os.path.isfile(held):
            inputs[name] = sha256_file(held)
    files, moved = files_again(manifest.get("config_files"))
    manifest["observed"] = {"scan": run.get("id") or os.path.basename(os.path.abspath(scan_dir)), "path": os.path.abspath(scan_dir), "observed_at": now(),
                            "layers": layers, "models": models_seen(scan_dir), "profile": (profile or {}).get("key", {}).get("content_hash"), "images": images,
                            "patch_inputs": inputs, "measurement": measurement_digest(), "binaries_changed": changed_binaries(manifest),
                            "config_files": files, "config_changed": moved}
    write_json(path, manifest)
    return manifest


def files_again(made):
    """The files the configuration was read from, hashed again as the run
    ended, and the roles whose file is no longer what `make` recorded (one
    made, gone or rewritten)."""
    files, moved = {}, []
    for role, rec in sorted((made or {}).items()):
        path = (rec or {}).get("path") if isinstance(rec, dict) else None
        digest = sha256_file(path) if path and os.path.isfile(path) else None
        files[role] = {"path": path, "sha256": digest}
        if digest != (rec or {}).get("sha256"):
            moved.append(role)
    return files, moved


def changed_binaries(manifest):
    """The binaries whose file is no longer the one `make` hashed: rebuilt
    in place during the run, or gone."""
    out = []
    for name, rec in sorted((manifest.get("binaries") or {}).items()):
        if not isinstance(rec, dict) or not rec.get("path"):
            continue
        if not os.path.isfile(rec["path"]) or sha256_file(rec["path"]) != rec.get("sha256"):
            out.append(name)
    return out


# --- comparing two manifests


def flatten(value, prefix=""):
    """A manifest as {dotted path: value}; a list, a string or an empty
    table is one value."""
    if isinstance(value, dict) and value:
        out = {}
        for k, v in value.items():
            out.update(flatten(v, "%s.%s" % (prefix, k) if prefix else k))
        return out
    return {prefix: value}


def ignored(path):
    """Why compare.py does not weigh a field, or None. Times, labels and
    the run's own scan id always differ; a location says where a thing
    is, and its hash says what it is, a setting that names a place (the
    data directory, a key file) included; the files the configuration was
    read from say where it came from, and the configuration itself is
    weighed, whole."""
    if path in LOCATIONS:
        return "a location"
    if path == "config" or path.startswith("config."):
        return None
    last = path.rsplit(".", 1)[-1]
    if last in ("made_at", "observed_at", "time") or last.endswith("_at"):
        return "a time"
    if last == "label" or re.fullmatch(r"binaries\.[^.]+\.pin\.name", path):
        return "a label"
    if path == "observed.scan":
        return "the run's own scan id"
    if last == "path":
        return "a location"
    if path.startswith("set.file."):
        return "the set file; the set's own entry is weighed"
    if path.startswith("config_files.") or path.startswith("observed.config_files."):
        return "a file the configuration was read from; the effective configuration is weighed"
    if path == "observed.config_changed":
        return "what of the configuration's files changed during the run; a change of the user's or the tree's refuses its manifest"
    return None


ABSENT = object()


def shown(value, width=72):
    if value is ABSENT:
        return "absent"
    text = json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value
    text = " ".join(text.split())
    return text if len(text) <= width else text[: width - 1] + "…"


def differing(a, b):
    """[(path, value in a, value in b)] for every field in which two
    manifests differ, a field one lacks as ABSENT."""
    fa, fb = flatten(a), flatten(b)
    return [(k, fa.get(k, ABSENT), fb.get(k, ABSENT)) for k in sorted(set(fa) | set(fb)) if fa.get(k, ABSENT) != fb.get(k, ABSENT)]


def diff(a_path, b_path, out=sys.stdout):
    rows = differing(load_json(a_path), load_json(b_path))
    for k, x, y in rows:
        why = ignored(k)
        out.write("%s: %s | %s%s\n" % (k, shown(x), shown(y), "   (not weighed: %s)" % why if why else ""))
    if not rows:
        out.write("no field differs\n")
    return 1 if rows else 0


def main(argv):
    usage = ("usage: manifest.py make --out FILE --bin BIN [--check UPSTREAM_CHECK] --config CFG --tree TREE [--set SETS.json ID] [--base SCAN_DIR]\n"
             "                        [--label TEXT] [--option KEY=VALUE]…\n"
             "       manifest.py observe --scan SCAN_DIR FILE\n"
             "       manifest.py diff A B")
    if not argv:
        sys.exit(usage)
    mode, rest = argv[0], argv[1:]

    def opt(name, n=1):
        if name not in rest:
            return None
        i = rest.index(name)
        vals = rest[i + 1:i + 1 + n]
        if len(vals) != n:
            sys.exit(usage)
        del rest[i:i + 1 + n]
        return vals if n != 1 else vals[0]

    try:
        if mode == "make":
            out, bin_path, check, cfg, tree = opt("--out"), opt("--bin"), opt("--check"), opt("--config"), opt("--tree")
            sets, base, label = opt("--set", 2), opt("--base"), opt("--label") or ""
            options = {}
            while "--option" in rest:
                key, eq, value = opt("--option").partition("=")
                if not key or not eq:
                    sys.exit("manifest: --option takes KEY=VALUE\n" + usage)
                options[key] = value
            if rest or not (out and bin_path and cfg and tree):
                sys.exit(usage)
            make(out, bin_path, check, cfg, tree, sets, base, label, options)
        elif mode == "observe":
            scan = opt("--scan")
            if not scan or len(rest) != 1:
                sys.exit(usage)
            observe(scan, rest[0])
        elif mode == "diff" and len(rest) == 2:
            return diff(rest[0], rest[1])
        else:
            sys.exit(usage)
    except Refused as e:
        sys.stderr.write("manifest: %s\n" % e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
