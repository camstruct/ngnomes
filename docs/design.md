# nGnomes design rationale

Why nGnomes is built the way it is: the decisions that shape each layer,
each with its reason and the research or the measurement behind it.
[Architecture](architecture.md) says how the layers work,
[Evaluation](evaluation.md) holds the numbers, and the
[User guide](user-guide.md) covers daily use.

**Contents:** [Research grounding](#research-grounding) ·
[Cross-cutting decisions](#cross-cutting-decisions) ·
[Build](#layer-1--build) · [Context](#layer-2--context) ·
[Discovery](#layer-3--discovery) · [Reproduction](#layer-4--reproduction) ·
[Patch](#layer-5--patch) · [Report](#layer-6--report) ·
[Publishing](#publishing) ·
[Observability](#observability-and-the-terminal-ui) ·
[Deferred and open](#deferred-and-open)

## Research grounding

Each source was read for two things: what worked, and what its
limitations section says went wrong. The limitations are treated as
design requirements, not footnotes.

| Source | What it showed | What nGnomes takes from it |
|---|---|---|
| Aisle Research, [*AI cybersecurity after Mythos: the jagged frontier*](https://aisle.com/research/ai-cybersecurity-after-mythos-the-jagged-frontier) | Model capability is jagged. | The system around the model matters more than the model. |
| Aisle Research, [*System over model*](https://aisle.com/research/system-over-model-zero-day-discovery-at-the-jagged-frontier) | Per-file, self-contained analysis by cheap models finds real CVEs; specificity varies between models. | Per-file briefings on the cheap tier, skeptical triage in rounds, every bench case run on the patched code too, reports shaped by what maintainers want to receive. |
| [*All You Need Is A Fuzzing Brain*](https://www.alphaxiv.org/pdf/2509.07225v1) (AIxCC) | An end-to-end detect-and-patch system works on real C projects. | The baseline the later ideas improve on. |
| [*FuzzingBrain V2*](https://arxiv.org/pdf/2605.21779) | The suspicious point as the unit of work; models skip functions when handed many. | Points with control-flow landmarks, priority scheduling, directions for mining codebase logic, a static call graph never invented by a model, one function per model call. |
| [*SoK: DARPA's AI Cyber Challenge*](https://www.usenix.org/system/files/usenixsecurity26-zhang-cen.pdf) (USENIX Security '26) | Competition-wide lessons: ensembles of independent approaches win, stateful bugs need repeated runs, the wrong sanitizer loses a class, hang "fixes" cap loops. | Independent passes that share findings, repeated runs, a sanitizer per family, multi-PoV patch validation, reflection on patches, SARIF. |
| [*OpenAnt*](https://arxiv.org/pdf/2606.19149) | Reachability from entry points drops 83 to 99% of functions; adversarial verification removes about half of flagged units before dynamic testing. | Per-function units with callees inlined, reachability as the main cost control, verification before reproduction, labelled evidence levels. |
| [*Patch Validation in Automated Vulnerability Repair*](https://arxiv.org/pdf/2603.06858) (PVBench) | 42% of patches that pass build, PoC and tests still fail behaviour tests derived from the PoC. | Functionality preservation against the project's own suite, and a regression test, are hard acceptance criteria. |
| [*SyzHarness*](https://arxiv.org/pdf/2609.23889) | File, function and line reachability tells a failing harness which prerequisite is missing. | Hierarchical reachability fed back each iteration, growing budgets, earlier iterations retained. Its fuzzing half is adopted for reproduction only. |
| [*ProtocolGuard*](https://www.ndss-symposium.org/wp-content/uploads/2026-f521-paper.pdf) (NDSS '26) | A defect that corrupts no memory has no oracle until a rule is stated: 158 non-compliance bugs in 11 protocol implementations, 70 confirmed. | Rules taken from documents, the code checked against each, the inconsistency turned into an assertion that execution can fail. Its fuzzing step is not adopted. |
| [*The History Is the Detector*](https://arxiv.org/abs/2609.05335) (Bugstone-E2E) | Fixing commits become detection rules anchored on identifiers. One-off design flaws and stateful invariants have no rule. | Fix patterns whose candidate sites are found by code and only then judged by a model. |
| [*LLM-based Vulnerability Detection at Project Scale*](https://arxiv.org/abs/2601.19239) | Misses in C/C++ trace to unmodelled project APIs, above all allocators and deallocators; false positives to context cut at the function boundary. | The project's allocators and release functions as records; callers and guards shown where points are judged. |
| [*Root-Cause-Driven Automated Vulnerability Repair*](https://arxiv.org/abs/2605.04251) (Kumushi) | Plausible-patch rates no longer separate patchers; what does is whether the fix lands where the bad value is produced. | Root-cause analysis that can ask who writes a field. Its fuzzing-based localization is not adopted. |
| Aisle, [*One AISLE curl audit produced 24 CVEs*](https://aisle.com/blog/one-aisle-curl-audit-produced-24-cves-18-ship-today) and the [audit report](https://curl.se/docs/audit/aisle-security-report.pdf) curl publishes | Their flow "searches for those broken invariants at codebase scale", "traces state across components, proposes concrete failure sequences", then "attempts to disprove any potential finding" against "current code, documentation, supported configurations, and the project's stated security model"; a researcher reads what survives. Of the audit's 35 CVEs, six are memory safety and 29 are trust and state logic. | Investigations across functions, the logic family, a verifier that tries to refute, the project's own security policy by quote. |
| Daniel Stenberg on AI-assisted reports to curl ([*A new breed of analyzers*](https://daniel.haxx.se/blog/2025/10/10/a-new-breed-of-analyzers/), [*Ignore the slop*](https://daniel.haxx.se/blog/2026/10/22/ignore-the-slop/), [*High quality chaos*](https://daniel.haxx.se/blog/2026/04/22/high-quality-chaos/)) | Good reports are "typically accurate and correct, even if much too wordy" and come with reproducers; the tools are "still bad at figuring out exactly where the line is between a bug and a vulnerability"; about one report in six to curl is a confirmed vulnerability. | Vulnerability or bug decided by code and said first; short descriptions; a reproducer with every report. |
| Sean Heelan, [*How I used o3 to find CVE-2025-37899*](https://sean.heelan.io/2025/05/22/how-i-used-o3-to-find-cve-2025-37899/) | One handler and its callees (about 3,300 lines) found a known bug in 8 runs of 100; all handlers at once (12,000 lines) in 1 of 100. | The context is chosen by a rule a program can apply, and one run is not a measurement. |
| Project Zero, [*Naptime*](https://projectzero.google/2024/06/project-naptime.html) and [*From Naptime to Big Sleep*](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html) | Several independent trajectories on one question, not several hypotheses in one; a recent fix as the starting point "removes a lot of ambiguity". | A question asked more than once; variant hunting that starts from fixes. |
| Anthropic, [*Mythos preview*](https://www.anthropic.com/research/mythos-preview) | A cheap rating of where the interesting bugs are, one agent per unit, a final agent that must "confirm if it's real and interesting". A sanitizer separates real bugs from hallucinations; for logic bugs "we too lose the ability to (near-)perfectly validate". | A sanitizer as the oracle where there is one, a quoted rule where there is none. |
| Theori, [*AIxCC and RoboDuck*](https://theori.io/blog/aixcc-and-roboduck-63447) | A cheap score on every report, an agent with the source only for the top fifth, a proof only for what survives. | The funnel: generalist, triage, verifier, reproduction. |
| curl's [2026 advisories](https://curl.se/docs/security.html) fixed in 8.22.0 | Six defects found by an outside AI system after other tools reported none: one use-after-free and five decisions that did not hold, none with a sanitizer-visible outcome. | The logic family, and its bench cases. |
| [*KNighter*](https://arxiv.org/abs/2503.09002) (SOSP 2025) | A checker made from a fix is kept only if it flags the code before the fix and not after: valid for 39 of 61 commits, 92 new kernel bugs. Majority voting over five runs "did not offer a significant improvement". | Every fix pattern is tested on its own commit. |
| [Semgrep's study of coding agents](https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex), [*CyberGym*](https://arxiv.org/abs/2506.02548), [*VulTrial*](https://arxiv.org/abs/2505.10961) | Three identical runs produced 3, 6 and 11 distinct findings; the union over models reaches 27.2% where the best single one reaches 22.0%. More debate rounds score lower: 96, 87, 81 correct pairs with one, two, three. | Generation is repeated where a question paid and the results joined. Verdicts are never voted on. |
| [*Evident*](https://arxiv.org/abs/2606.15122), [*Sifting the Noise*](https://arxiv.org/abs/2601.22952) (ISSTA 2026), [a study of industrial alarms](https://arxiv.org/abs/2601.18844) | A model's dismissal loses real bugs: verdict baselines missed 27.5 to 45% of 40 confirmed ones. Wrong dismissals come from guards that do not hold and mitigations that do not exist. | A rejection quotes the guard, accounts for every writer of a field it leans on, and gets an adversarial second look where most is at stake. |
| [*PatchAgent*](https://www.usenix.org/conference/usenixsecurity25/presentation/yu-zheng) (USENIX Security 2025) | 77.33% of 75 cases repaired; 64.00% without a cleaned sanitizer report, 70.67% without failed patches shown as counterexamples. | The patch agent reads a digest of the report, and each iteration carries the last diff and its failures. |
| [*PAGENT*](https://arxiv.org/abs/2604.07624), [*SEC-bench*](https://arxiv.org/abs/2506.11791) | Dropping dynamic feedback loses about 25% and 42% of proofs of concept; "failure to utilize a debugger significantly impedes" precise inputs. | Support for the coverage feedback and the fixed observer Layer 4 has. |
| [*RepoAudit*](https://arxiv.org/abs/2501.18160) | Sources and sinks are enumerated by code and handed to the model one at a time; without its validators false positives rise 245%. | Investigation targets are chosen by code, and every quote is found by code. |

**Ensemble philosophy** (Team Atlantis, from the SoK): independent
approaches combine into something more robust than any one of them. Here
that means several discovery passes that share findings, and diverse
patch strategies rather than one canonical fixer.

**Fuzzing reproduces, it does not discover.** Discovery stays with the
passes and the verifier, where classes and stakes are reasoned about.
What a reproduction agent does badly is find concrete bytes for a
parser: SyzHarness's LLM-only ablation failed on exactly the values. So
for an upheld candidate reached through bytes, a bounded campaign
searches; the gate and the replay decide.

## Cross-cutting decisions

| Decision | Why |
|---|---|
| **Outcomes come from execution evidence, never from the model's word.** Build validated, reproduced, mitigated and report-sound are set by code that parsed sanitizer output, exit status, coverage and test results. | A model asked "did it reproduce?" will say yes, and every later decision would rest on a claim. |
| **Facts from tools, reasoning from the model.** The call graph, entry points and object touches come from tree-sitter and clang; the model annotates and is checked against them. | Macros and conditional compilation make model-invented call graphs wrong on real C projects, and wrong edges poison every later layer. |
| **Adversarial verification before reproduction.** A strong-tier agent tries to refute each candidate and must quote code to reject. | False positives are the main reason maintainers stop trusting a tool, and reproduction is the most expensive step. |
| **Shared objects are first-class records**: every struct type with its allocation, mutation, free and lock sites. | Race and state bugs are the class the design most wants; free text cannot be queried or joined across files. |
| **Two-phase network.** Dependencies are installed with the network on, the container is committed, and every later command runs from the snapshot with the network off. | A reproducer or a prompt-injected command must not be able to exfiltrate source or reach the internet. |
| **Secrets and redaction.** File tools deny secret-looking paths; every stored or displayed text passes a redaction pass; keys are never written to config. | Source goes to a third-party model and the snapshot image persists. |
| **The ignore files are read as git reads them.** Each directory's `.gitignore` and `.ignore` apply from the root of the checkout the project is part of down, and none above that root. A project its checkout's rules leave out is walked by its own rules. | The walk once read the ignore files of every directory above the project, up to the file system's root. A `p.c` rule beside a checkout dropped its `src/p.c`, and a home directory whose `.gitignore` says `*` would leave every project under it with no sources. The rules above a checkout's root belong to another tree. A checkout's own rules above a subdirectory are the project's, as they are for git. A project its checkout leaves out, such as a tree unpacked into an ignored directory, is still what the scan was asked for: walked under the checkout's rules it would have no sources. |
| **Content-addressed artifact store.** Transcripts, outputs, reports, coverage, diffs and reproducer sources are stored by hash and referenced by id. | Reports need citations, operators need to audit what an agent did, and re-runs need to diff against earlier evidence. |
| **Caching by content hash**: build profiles by project key, briefings by file hash, units by body hash, semantics by tree hash. | A new version of a project re-analyses only what changed. |
| **Model tiers and a token ledger.** Cheap, main and strong tiers per task; a per-scan token cap on by default. | A kernel-scale Layer 2 without a cap can cost thousands of dollars in one run. |
| **The artifact index is read once.** The file store reads a scan's `artifacts.jsonl` the first time it stores an artifact of the scan, keeps the id and kind of each record, and reads only the lines appended since. | An artifact is recorded once per kind, and the look for an earlier record has to share the store's one write lock with the append. Parsed whole on every put, the index held that lock longer as a scan grew: a large scan's index holds 93,000 records (32 MB), and every event append waited behind the parse. |
| **File store and resume.** JSON and JSON-lines under the data directory, with `--resume` and `--only`. | A six-layer pipeline is usable only if a scan that dies at Layer 4 does not restart from zero. |
| **Structured events.** One stream serves the UI, the plain CLI and later inspection. | A 60-minute layer cannot be a black box. |
| **A usage limit holds, it does not fail.** Every model call waits, one probe goes out per interval, and held time is excluded from the budgets. | Under a subscription a multi-day scan meets the five-hour window several times a day: libxml2 held six times for 16 of its 33 hours and lost nothing. The CLI's own wait-for-reset mode would exceed the per-call timeout. |
| **An attempt the model cut short is not an attempt.** A reproduction or a patch whose agent stopped because the model stopped answering is recorded as interrupted, and a resumed scan makes it again. | A model's own allowance ran out during the libXi scan (held out then, dev data for reproduction since it was read) with a message the provider did not take for a limit: 31 of 59 clusters each gave up in seconds, and every one of them would have counted as tried on a resume. |
| **Config files overlay key by key.** | When each file replaced the whole, a per-run file that sized one scan silently dropped the user file's tiers and credit. |
| **Cancel stops pools.** Tasks that have not started return `Cancelled`. | A graceful cancel in a 2,859-unit layer kept starting units until the pool drained. |
| **Nothing in the code knows a project.** Word lists, prompt patterns, thresholds and gates are written from the defect classes (CWE entries, C and libc semantics). What a project calls things reaches the model through that project's own facts, annotations, documents and history. A test fails when code or prompt text names a scanned or benchmarked project. | Anything fitted to the bench cases is measured by them. The first gate of the logic specialist listed `cookie`, `hsts`, `netrc`, `suffix` and `match`, because the curl advisories were in functions so named; it would have selected nothing of the kind in a project that is not an HTTP client. The same holds in small things: an assertion is any call with `assert` in its name, `static` is whatever the tree `#define`s as it. |
| **Benches are generated, graded and split.** Cases come from known CVEs, from a project's own recent fixes and from published records, each run on the vulnerable and the fixed commit. A grader compares a scan's points with the fix. Whether a case is dev data is its project's, per layer, never its own: a hash of each record's id once put half of every held-out project's cases in the half to tune on. | Changes are otherwise judged by feel, and a list of picked cases measures whatever was built while looking at it. "A point survived in the function" read 10 of 12 on vulnerable trees and 9 of 12 on fixed ones, so only a graded figure means anything ([measured](evaluation.md#a-bench-from-two-projects-own-fixes)). |
| **A change is judged on projects it was not made on, by scans that are told the files and nothing else.** Whole projects are tuned on or held out; a scan set holds several known defects in one tree. | Given the function, the pipeline found 16 of 24 known defects; given the files, about half. A bench that names the function measures the easier half of the problem, and half of a project's cases are not held out from changes made while reading the other half. |
| **"Found" is an execution.** A known defect is found when a reproducer of one of its own points (upheld at its fix, or raised in a function the fix changes), one that still fires on the tree as scanned, stops firing with the upstream fix in. | Read twice by a model, the same stored points gave two accounts; read by the place of the fix, three of nine finds were a neighbouring defect ([measured](evaluation.md#the-same-scan-read-by-code)). Neither can be tuned on. Execution also asks nothing of how a patch of ours is written. Crediting only a defect's own points lets the bench reproduce just those and leave out nothing it counts: reproducing everything a scan upheld costs most of the scan. |
| **A case is a defect of its set's tree only when the tree holds what its fix was written for.** The fix is not in the tree's history, it applies to the tree (a merge that changes nothing finds it there under another commit), it names as the commit it fixes (`Fixes:`) none the tree lacks, and every name its added code takes from the code it was written on is in the tree or written by an earlier fix, on which it is then stacked; a name is the fix's own only where C declares one. One case stands for each fixing commit, and fixes are taken in the order they were written. | Applying as text was taken for being in the tree. libXi's history set held two fixes of a regression a later commit brought into one function (each names it), whose defects were never in the tree: they were the only two the scan "missed", and a control with them in did not compile. Another fix applied alone only by a merge and used a flag an earlier fix declared, so the check was handed it on a tree where it does not build; a krb5 fix called a helper a later refactoring added. Records that name one fixing commit counted one point at the fix as two defects found: three such pairs were in the held-out sets. Fixes committed in one second (a series applied at once) went in in the order of their ids. Read by the shape of a declaration alone, a product among a call's arguments (`f(a * b)`) declared `b`: a fix that multiplied by a name of later code took nothing from its tree. |
| **The check replays a reproducer as it was made, and more than once.** In a container held to the reproduction layer's limits once its tree is built under a build's, from the record's own files alone, with as many executions as its match needed; three replays, and on the tree as scanned it fires only if it fires every time; a silent one with a fix in is replayed while it stays silent; a record found flaky is not run, nor is one whose files and commands do not rebuild its reproducer. A stacked fix is read with its base in. | One run each way credits an intermittent reproducer to any change it happens to be silent under: a ThreadSanitizer run of up to twenty executions that hits one in twenty has odds of about one in four of firing once and then being silent once. The patch layer's limits are four times the memory and twice the CPUs a reproducer was accepted under, which a memory- or schedule-dependent signal reads. The tree is rebuilt in the same container first, and a build is not a reproducer: under a reproducer's 256 processes libXi's thread build, which records its compile database as it runs, deadlocked at the limit and left both of its race reproducers unable to run, so the container is held to the reproducer's limits only once the build is done, as one created with them is. A stacked fix credited with everything its base did not silence counted reproducers that could not run with the base in at all. The tree is compared with what the scan read by content, not by size: a fix's own edit often keeps a file's size (`n <= 65` for `n <= 64`), and the control would have run on the fixed tree. And by every file a container receives, not its sources alone: libxml2 includes five generated tables (`codegen/*.inc`) its inventory never listed, an ignored header is built as much as a tracked one, and the bench's trees hold hundreds of such inputs (FFmpeg 428, glibc 2374). A comparison by function bodies, all an older inventory allows, is in part, and the record says so: a changed macro in a header no record digested passes it. A resume compares the tree too, where the containers copy it, and an inventory read again keeps its first digests: a layer resumed on an edited tree read it beside facts and reproducers made of another, and digests read then would have vouched for both. A container that is the checkout itself (a bind mount, the host backend) is no fresh tree: each fix written into it stayed for the next. |
| **A debugger's record is its own, or it is no record.** The hang sampler's and the observer's scripts and a token are written, just before each run, into a directory drawn for that run outside the reproducer's, once code has ended every process the reproducer left in the container, and only where the kernel lets a process trace its own children and no other (Yama's `ptrace_scope` at 1); the token by a command the event log keeps no text of. Before the program exists each script makes the debugger non-dumpable (one the kernel does not hold so deletes the token unread), reads and deletes the token, and takes its settings out of the program's environment; the debugger's Python reads no per-user startup files. The token is never written again: the record's first line is its HMAC-SHA256 under the token. A record counts only under that seal, and where it agrees with the run; a sampler's stops count only where the debugger itself sent them, at the timer's times, and they were seen on time. Each execution's loopback peer is compiled afresh in a directory of its own. A reproducer's file or command that names the directories or the settings is refused. | The records decide outcomes no sanitizer reports, a hang and an observed state, and the program they watch runs as the same user in the same container. Six reviews in a row found ways for a driver to make its own record count. With the scripts in the reproducer's directory one execution could leave the next a script of its own. A driver that read its debugger's environment, wrote a record of a stop and killed the debugger had it read as the sampler's (a live test of it placed a hang in the candidate), and no rule on the run's status holds, since the container's `timeout` ends a run with the 124 a stop gives when it is signalled, and gdb answers a SIGTERM with 0. A token written into the record was copied out of it: by a second copy the shell started without the debugger, by a child of the program that outlived the debugger's kill, and by a daemon a build left running, which could also read the token before the script deleted it; a program could swap the peer's binary for the next execution's, or interrupt itself through a child at a moment of its choosing. The step that ends what was left read `kill -s STOP -1`, which dash, the shell of the default image, takes for an illegal option, so nothing was stopped; a process's name could make it read as a zombie; its word could be written by a leftover; and the processes it spares could have been taken over where the kernel lets any process trace another. Its one list missed what the kernel itself resumed (a process group a kill orphans) and what that forked, and a leftover could write the step's word into its output: it now counts by the kernel's own count of the container's tasks, kills again while any is left, and takes no output but its one line. A program that blocked the timer's SIGINT chose when its first stop was seen, so that a call of under a second read as a hang: the timer now stops the program with a SIGSTOP, which no program can block or catch, sent from inside the debugger, which the kernel names as the sender. A SIGSTOP cannot be blocked, but when it is seen still can be put off (by starving the thread the kernel wakes to take it, by pausing the debugger once it is taken, by a SIGSTOP the program sends itself naming the debugger as its sender, which the kernel allows for a signal to oneself, while the timer's own is lost behind it), and each of the three placed a call of under a second once a check on when the first stop was seen had been taken out: the check is kept, and a thread counts as running only by the processor time it gained. A Python startup file in the container's home ran inside the harness's own debugger. A secret the program can never read is the one proof of authorship a same-user program cannot forge: root in a container without the tracing capability reads neither a non-dumpable process's memory nor its environment (measured), the token is gone from the file before the program exists, nothing of the reproducer's runs while it is on disk, and a seal shows the words without the key. Each path above was a live test that succeeded with its defence taken out, but for the step's word and the kernel's tracing rule, which a live test cannot make fail: unit tests hold the first, and the step's reading of the second is tested on a file of each value. What it does not cover is a reproducer that replaces the debugger, its Python, their system-wide startup files or the tools as root, the host backend, where nothing is ended, and the peer's files and the socket table, which a running program can read or write; those are known limits, and the last decides only the credential observation. |
| **What else was reported is part of every result**: the upheld points at no known fix, the tokens per defect reached and, on request, the same scan with every fix applied. | The classes that confirm most readily are the ones maintainers answer with "not a vulnerability", so a change can find more known defects by reporting more of everything. |
| **A project is held out per layer, and once read it stays dev data.** A project whose stored scan was read to change a layer is dev data for that layer; each stage of the scoreboard is read with the split of the layer that decides it, and a sets file written again keeps the dev projects it held. | Reading a held-out scan to decide what to build fits the tool to it as a scan of a dev project would: libXi's held-out set was read for a week to fix reproduction and for three discovery measurements, so a later scan of it measures those changes on the data they were made from. The reading is usually of one layer's outcomes, and a project read for one layer still measures a change to another. A file written again by the generator, by default the one in the repository, would otherwise hold the project out again. |
| **Precision is read by execution beside recall.** For each point upheld at no known fix the scoreboard says how its reproduction ended: by a reproducer of its own, found by execution while another point was reproduced, only through its cluster, never reaching its file, refused, cut short, without a match, or never tried. Judgments of readers and maintainers are kept in a ledger and listed beside it as matches. | A count of other upheld points cannot tell a change that finds more from one that upholds more of everything. A reproduction is the evidence the bench already trusts for a known defect, and for the others the best it has; a refusal, an interruption or an attempt that never reached the file concluded nothing, so none counts as not reproduced, and a reproducer of another cluster member is a claim of one root cause, so it is counted apart. A signal promoted from another point's run was confirmed by that run and by no verifier, and its record is filed under the cluster it was found in without being made for any member: on the libxml2 trial scan, read as ordinary points, 27 of the 94 points reproduced by their own reproducer were such signals, and 11 points read as reproduced through their cluster only by a promoted record. A ledger match is a place judged before and never a judgment of the new point: two defects of one class can share a function. |
| **The upstream check's code is every file it is built from**, held through the check a run uses: its pin's commit, or the checkout for a check built from it, and not at all by a run that runs none. | Three reviews in a row found files that decide a replay left off the list: the judge, then the screen, the observer's script and the sandbox, then the clustering that gives a target its scope, the graph that gives its range and the sources its landmark lines are read from. A list of files cannot be kept complete by hand, and the crates a binary is built from can be read from their manifests. Held in the checkout by every run, the closure would make each change to the pipeline under measurement need a review of its own before a discovery run, which runs no check. |
| **The code that decides a score is reviewed before a run is paid for, and a run reads it as it started on it.** The paths whose code or data decides what a run shows are listed with the digest of their contents at their last review, and a measured run starts only while they hold, or when told to go ahead, which its output then says; each later step that reads them checks them against what the run started on. | In November the scoreboard and the check were corrected more than once after runs they had scored were paid for: a reproducer counted for five cases through its cluster, a quote whose line held an escape missed it, and a run that timed out counted as silenced. A run costs tens of millions of tokens and many hours; reading a diff of the scoring costs minutes. A run of days scores each scan with the checkout as it stands when the scan ends, so a check made only at the start would let a change merged meanwhile decide the score unread. |

## Layer 1 · Build

Build and environment robustness decides whether analysis runs at all
(SoK): the AIxCC systems that failed here found nothing.

| Decision | Why |
|---|---|
| **The build agent learns from evidence** (CI workflows, Dockerfiles, install docs) before it tries anything; heuristics are hints. | Projects document their builds for CI; the agent reads what CI reads. |
| **Validation checks artifacts, not exit codes**, and `submit_build` accepts only the proposal that validated. | The model cannot assert success; the sandbox decides. |
| **A proposal submitted after another one ran is built again.** When another proposal's steps ran in the container after it validated, its steps run again before it is accepted, counting no attempt. Every submission writes back the compile database validation read. The agent's own `run` commands do not count. | Layer 2 reads the compile database from that container and every later layer starts from its snapshot. A later attempt that configured the same tree with other options and failed left them there, while the profile recorded the earlier commands. Forgetting the validated proposal instead would leave nothing to submit once the attempts are spent. A build that records its compile database as it runs (`bear -- make`, `intercept-build`) lists only what it compiles, so run again it leaves the few files it recompiled, or none: that holds for the same proposal validated a second time as much as for a rebuild. Most `run` commands only look, and code cannot tell a look from a change: counting them would put every correct tree through a rebuild. |
| **The environment is cached as an image**, not only as steps. | Images are 700 MB to 1 GB, cheap next to re-running the agent and installing dependencies on every scan. |
| **Subset builds for large projects only.** The profile records what was proven. | A full build of a kernel-sized tree cannot be validated. A subset build leaves the test suite out and Layer 5 then has nothing to compare against, so a targeted scan of a small project still builds everything. |
| **A tool the harness needs is added to the image by code** (clang, git), in a container with the network on that runs one fixed command. | The facts pass must be able to rely on clang in every snapshot. Git arrived after profiles were validated, and validating a build again costs minutes of agent work for one package. |
| **The test baseline is recorded, not required to be green**, with its own timeout. | Layer 5 compares against it, and suites outlast builds. |
| **A test command is evidence only if it ran tests.** Validation runs it and refuses an empty suite while the agent can still correct it. | A command written from memory can exit 0 having run nothing. On curl bare `ctest` found no tests; refused, the agent found the project's own targets and the baseline became 1,776 passing tests. |

Well-documented CMake projects need three or four agent steps.
Compile-database coverage below 100% is normal (contrib, examples and
platform-specific sources are never compiled) and tells Layer 2 which
units to put first.

## Layer 2 · Context

A cheap model's per-file briefing is enough to find real CVEs, but
file-level context misses multi-file bugs (Aisle). Per-function units
with callees inlined are self-contained, and reachability is the main
cost control (OpenAnt). A model handed many functions skips some
(FuzzingBrain V2).

| Decision | Why |
|---|---|
| **The graph is static; the model annotates.** A model claim that contradicts the facts is stored as a discrepancy, never merged. | Model-invented graphs poison later layers. |
| **Per-file briefings and per-function units are both kept.** | The briefing is the cheapest context; the unit is the self-contained one, and takes its file's briefing as input. |
| **Not every function is annotated by default**: entry-reachable functions and subsystem cores. `context.annotate = "all"` widens it. | Most of the rest would be wasted (OpenAnt's funnel). |
| **Function ids are derived** from file, name and starting line. | A random id per run left the earlier generation in the store beside the new one, and nothing tied a candidate to its new record. |
| **Subsystems come from one strong-tier call.** | They schedule Layer 3 and give the operator a "pick a subsystem" scan. |
| **Structural edges from facts, semantic edges from units.** | Cheaper and more accurate than asking the model for relationships broadly. |
| **tree-sitter first, clang when the image has it.** | Clang adds call edges hidden behind macros and wrappers. CodeQL and Semgrep are deferred: licensing on non-open targets, heavy setup, and nothing in the pipeline needs them yet. |
| **Facts follow a member through other members.** An access more than one step deep (`a->b.c`) is a touch on the struct the last member belongs to, resolved once every type is known. A member handed to a call is recorded with the callee, and members declared under conditional compilation are read from every branch. | Real state lives in nested structures. Everything built on field touches (field flows, the writers a rejection must account for, comparisons and copies) was blind one step down: the replication bench missed a use-after-free in curl whose member, nested and declared under `#ifdef`, the facts recorded no touch of. |
| **A function the grammar loses is read again on its own.** The scanner that recovers such a function finds a name and a span; the function is then parsed alone, from the first line of its declaration, and if needed without the conditional-compilation lines inside it. A function whose braces balance only branch by branch is found by scanning the first branch of every conditional alone; its calls are read from every branch of its code, without comments, literals, and the signatures its later branches write again. | What loses a function is usually an earlier construct that derails the file, or a directive in the middle of an expression. Such functions are the portable, configurable core of a project: in curl two of the fifteen set up and check TLS, and they had no field facts at all. Read from the line of the name, a function written with its type on the line above did not parse: none of libxml2's seventeen recovered functions was read. Read from the first branch alone, a call that only a later branch makes was lost; read from the text, a comment or a string that named a function was a call of it (seven in curl, two in krb5, one of them an edge to the function a comment mentioned). |
| **A struct has one name in the facts.** Every touch is filed under the name the struct's record carries; the record lists its typedefs. | A tree that declares through typedefs has several names for one struct, and the writers of a field under one never met its readers under another: in libxml2, 303 of the 321 fields reached through another member had their direct accesses under a different name, and 149 fields were shown to hunters as "written nowhere else" that other functions write. curl declares by struct tag throughout, which is why its runs did not show it. |
| **A function defined once per build configuration is every one of its definitions.** A call reaches each, and so does a pointer to it, taken directly or through a table; its name stands for the one that is built, the longest among equals. | A file's stub for the build without a feature hid the feature: the grammar read the five-line stub, the recovery skipped the hundred-line implementation for having a name it knew, the call graph gave the stub the callers, and four agents asking for the function's source were shown the stub. Counting each definition makes 165 more functions reachable in curl, 78 in krb5 and 47 in GnuTLS. A pointer still reached only the first definition in its file, and some definitions are reached no other way: the `Curl_fnmatch` a Linux build of curl compiles and GnuTLS's TCP Fast Open writer had no path from an entry point, and with the default annotation such a function is never hunted. Reached like a call, 6 more functions are reachable in curl, 6 in krb5 and 8 in GnuTLS. |
| **The facts are the same each time they are made.** A table that several files define (one per backend) is, for a reference from a third file, the one of the first file in path order, as a function's definitions are taken. | In the order of a map, the reference went to another backend's table on each run: two runs over krb5 gave 42,079 and 42,075 call edges, and a change to the facts could not be measured against them. |
| **A table names what its file can see.** Its members are resolved as calls are: the table's own file first, then, for a table a header defines, the file whose copy of it is used, then a definition that is not static. | A table a header defines is a copy in every file that includes it, and each copy names that file's own static function; taken as the first definition in path order, every copy named the first file's. A table naming a function declared there and defined elsewhere could name an unrelated file's static function of that name. On the seven trees measured the rule changes no edge today; it is how a build resolves the name. |
| **A function is shown what its limits are worth**: the constants it uses that hold a number and the macros it calls that compute, from the whole tree. A name its own file defines is that file's definition alone, and the heading says that a header's is shown whether or not the file includes it. A definition made only where the name is not yet defined (`#ifndef NAME`) is marked as a default, and where the file's own are all defaults the headers' are shown after them. | No per-function pass could look a constant up, and a size is judged against a number. Two functions of one library bounded the same record by different limits, each named in a header neither prompt held: about twenty readings of them raised nothing. A macro that only renames or forwards, a 0 or a 1, and a name that is another file's macro are left out, which leaves under one line a function on four trees. Taken from every header in path order, the definitions displaced a file's own: a nesting bound of 4 in FFmpeg was shown as two unrelated headers' 64 and 256, and a file's case-label macro as another directory's index. The heading had said the build picks among what is shown; it does not, since the files a source includes are not read. A file's own definition is not always the one in force: krb5's logger.c defines `MAXHOSTNAMELEN` as 256 only where nothing has, and on Linux a system header it includes already says 64; shown the 256 alone, a hunter reads the value the build skips. |
| **A comparison is shown what sits beside its type.** Where the compared type is held by value in a larger struct, the members beside it there that are read together with it are listed. | A reuse decision compared a struct field by field while the setting that decided how a peer is verified sat beside it in the struct that held it. The investigation asked about it named the member and argued it away, because nothing showed it who wrote it and who read it. Listed by what is read together with the compared fields, the member is first; a member only read apart from them is left out, which keeps the lists to a few lines on five trees. |
| **A field left out of a comparison is "derived" only by its writes.** The question asks for each write quoted with what it depends on; one that depends on anything not compared is reported or set aside for the verifier. | The question used to close such a field on the agent's word ("name it in `examined`"). In four investigations of one comparison the agent named the member that was the known defect and closed it that way: its second write stood under three flags the comparison never read. |
| **A dispatch's arms are compared for what each checks of this side's state.** Where one arm of a `switch` or an `else if` chain tests a struct member on the way to a call and a sibling arm makes the call without one, the facts record it with the function: switches and chains of two conditions or more only, and members the function only reads. A guard clause is a test, and so is a test through a local copy of the member; what chooses an arm does not make it an arm without. Calls that format a message and macros whose replacement calls nothing are left out, and a test of the value the call is handed decides nothing, while the arm that makes it is not one without. | The class (CWE-841: a handler chosen by a value someone else sends, run without a check of what this side asked for or is in the middle of) leaves no sanitizer trace, and nothing in one function's text draws a hunter to it: in curl's TFTP client the arm for one kind of reply checked which way the transfer was asked to go, the arms for the two others did not, and twelve per-function calls with the three arms in view raised nothing on it. Code finds the shape. On the eight files of the stored scan it selects 5 of 201 functions, that one among them on the flag; at the upstream fix the pair is gone. On the libXi tree (held out when it was measured, dev data since) it selects one function, the one upstream fix c4cbdcf7 changed, and the two arms it finds without the sibling's test are the two the fix guards. An `if` with an `else` is one decision with two sides, and a counter the function keeps differs by design: held to dispatches and to state it only reads, both instances stay, and 13 of the 1,419 functions in the files of the sets held out when it was measured (libXi's among them) have one, 3 in a thousand over the whole trees ([measured](evaluation.md#what-the-shapes-select)). The three rules the measurement's counts did not have are C's, not a tree's: a macro whose replacement calls nothing makes no call, a local that holds a member is the member, and an arm that tests the value it hands a call has tested it. Over the whole curl tree the first takes 17 differences away and the second adds 7; in FFmpeg the first takes most, `AVERROR` among them, and the functions go from 281 to 230. The third took away five differences over the held-out trees, each of them false: the arm said to have no test made it, on a value it then handed the call (an SMB dissector's three requests test the information level they print; GnuTLS's DANE matcher compares the two sizes before `memcmp`). Requiring the same call on both sides lost the libXi instance, and counting parameters and locals as well reaches a per-arm length check at 2.6 times the volume: neither is used. The dispatches are read from the trees extraction parses: on Wireshark the facts pass takes 3% longer and its peak memory is 160 MiB higher. |
| **No file stops the facts.** A source in another encoding is decoded with its stray bytes replaced, and the syntax tree is walked without recursion. | A function with one Latin-1 byte in a comment panicked the pass, and a table nested five thousand deep in FFmpeg overflowed a worker thread's stack: either way the tree could not be scanned at all. |

- **What the build leaves out is not hunted.** The compile database says
  which files are compiled, not which definitions: every TLS backend of
  curl is a compiled file whose body the preprocessor empties unless
  that backend was selected. A finding there cannot be reproduced
  against the build the scan has. clang's AST is the evidence for what
  exists; on curl it removed 1,005 of 4,337 in-scope definitions.
- **Facts coverage is measured per file.** A function that was never
  parsed is never hunted, and tree-sitter's error recovery can swallow
  half a file after one macro-typed K&R definition: hence the fallback
  scanner and the clang pass. libexpat's tokenizer, included three times
  under a name macro and dispatched through function-pointer tables, was
  unreachable until name macros were seen through and address-taken
  functions got indirect edges.
- **The project's allocators are facts to establish, not names to
  list.** Most C/C++ misses trace to a tool not knowing which project
  functions allocate and release (the empirical study). Names the tree
  does not define are classified by name. Functions of the tree are
  classified by the model, because whether a cleanup function releases
  its argument or only what the argument owns is in the body; the claim
  stands only where the call graph reaches a deallocator. Candidates are
  gated by name first: 910 curl functions reach a deallocator and 184
  are named as one. A "takes ownership" role was left out, since no fact
  can confirm or refute it.
- **Producer and consumer of a field are joined by code.** Which
  function writes the length another one trusts was left to the model,
  and the writer is usually not a callee. The touches hold every field
  read and write, so the relation is a join. On curl the median field
  has one writer, which is what makes the writer worth naming; fields
  with more than six are ambient state and left out.

## Layer 3 · Discovery

The unit of work is the suspicious point: a structured report per
location, raised by a high-recall generator and verified by the
strongest model with tools (FuzzingBrain V2). The verifier rejects only
when certain: a failed reproduction is cheap, a missed bug is not. Most
of what an audit finds in a mature project is a decision about trust or
state (Aisle's curl audit). The decisions below follow this flow:

```mermaid
flowchart LR
    G["per-function passes<br/>every function, cheap"] --> T["triage<br/>one call per function"]
    T --> I["investigations<br/>a few questions, strong tier,<br/>aimed by what the passes raised"]
    T --> Q["queue<br/>likelihood × stake"]
    I --> Q
    Q --> V["verifier<br/>until it stops paying"]
    V -->|confirmed, plausible| R["Layer 4<br/>code decides"]
    V -.->|rejected, much at stake| S["second look"]
    S -.-> R
    V -.->|confirmed| W["variants,<br/>questions asked again"]
    W -.-> Q
```

### What is hunted

- **A generalist first, specialists only where flagged.** Every family
  prompt on every function multiplies the calls: on the first full run
  two thirds of all calls were specialists. Static signals and the
  generalist's own flags select which run.
- **Memory-family specialists go where outside data is in play.** On
  three stored scans, specialists run on functions with no untrusted
  input were the only source of 21 to 38% of all points and of ten of
  the 367 real ones, none reachable by input
  ([measured](evaluation.md#where-the-specialists-pay)). The
  generalist's word on the trigger opens the gate too.
- **A ninth family for decisions that do not hold.** Every signal was a
  memory cue, and five of the six curl defects of 2026 corrupt no
  memory. The generalist filed the kind under the input family at scores
  of 0.08 to 0.1 and it was never verified: a class without a name, a
  specialist or an oracle is not hunted.
- **The logic gate is the CWE vocabulary or a scored point, never a
  tick.** The words of the family's CWE entries select 400 of curl's
  3,332 hunted functions, and two of the four in which that build's
  logic defects were fixed. Any other function reaches the specialist on
  a logic point the generalist scored 0.3 or more. A tick is no signal:
  the generalist ticked logic for 37 of 43 protocol handlers.

- **An arm difference is a line beside the code, not a question.** Read by
  hand when the shape was measured, 2 of 17 selections were defects, both
  a switch on a message type a peer chose; the rest were arms meant to
  differ. So it takes the cheapest place first: one line in every prompt
  that shows the function (the hunters', the triage's, the verifier's of a
  point there, the task of an investigation that starts there), at no
  extra call and some 220 tokens for curl's TFTP function with its two
  lines. The tested line is shown as the function has it, so a finding or
  a verdict can quote it as the code that enforces the rule on a sibling
  path, which a decision needs to be confirmed, and the heading says that
  it is one only where the arms are meant to agree. Whether a model given
  the line raises the point and keeps it, and how many false points the
  line adds, is not measured yet: until it is, the shape chooses no
  investigation, and the line is shown only where a run asks for it
  (`discovery.arm_differences`, off by default) until a set run shows
  that a dev set gains and no held-out set loses. The facts record the
  differences either way.
- **Every arm difference of a function is shown.** Four to a function, in
  the order the facts record them (callee by name), the lines left out,
  unsaid, 8% of curl's and 26 to 77% of libxml2's, OpenSSL's, libpng's
  and libexpat's: the unguarded handler call libexpat's 6890c80750 fixed
  was the 20th of `doProlog`'s 25 lines. Which line a dispatcher's
  defect is cannot be known before it is found, and an order chosen so
  that a known one comes first would be chosen on it; so every line is
  shown, a tested line's text once, which keeps the largest function of
  the seven projects replayed to 34 lines and some 10,000 characters
  ([measured](evaluation.md#what-the-shapes-select)). Past 40 a function,
  a bound none of them reaches, the lines kept are the calls the
  smallest share of their arms make without the test: a check most arms
  make and one leaves out is the shape of the class, a check one arm
  makes and most never need is a case handled on its own. The block says
  how many it leaves out.

### Questions across functions

- **A few questions are asked across functions.** A hunter sees one
  function with its callees inlined, once. It cannot see a decision's
  missing input, a value's next use in another call, or a pointer kept
  by a function that never calls the one that frees. Depth comes from a
  narrow, rule-chosen context and more than one run (Heelan): a few
  strong-tier agents each take one question and read as far as it leads.
- **Code chooses the targets and finds every quote.** A model that
  decides where to look looks where it is pointed and cannot be measured
  (RepoAudit). A finding stands on lines code finds in the functions it
  names, and the agent that raised it does not verify it.
- **Depth goes where breadth pointed.** Given a known defect's
  functions, the bench finds it; given the eight files that held
  fourteen of them, a scan found two
  ([measured](evaluation.md#fourteen-known-defects-in-one-scan)). Its 24
  investigations, planned before any function was read, from names,
  shapes and placed rules, started in the functions of six. The
  per-function passes read every function once and cheaply, and what
  they leave behind says where to read deeply: ordered by the sum of
  their points' worth (estimate times forecast stake), the first 24
  functions hold those of nine of the fourteen. The sum is what is
  expected to be found in a function; ordered by the best single point
  the same list holds five. So investigations run after the passes and
  triage, and two targets in three are where the hunters point.
- **The facts' shape keeps every third question.** A comparison that
  leaves a field out, a member kept by code that outlives its owner: no
  hunter that reads one function raises these, so no sum of points leads
  to them. The two lists are joined, not weighed against each other, and
  together reach the functions of ten of the fourteen in the same 24.
- **A comparison is asked what it leaves out.** One missed defect was a
  predicate that compares two configurations and leaves out a setting.
  Code can see the shape: two objects of one struct type, some fields
  read, none written, a value returned. Under curl's `lib/` 17 of 3,918
  functions have it, an index of the project's trust decisions
  ([measured](evaluation.md#comparisons-the-facts-can-see)). The fix
  moved a setting into the type from another structure, so a comparison
  is also asked what is not a field of the type at all.
- **A lifetime is also asked from the side of whoever holds the
  pointer.** A release site shows who frees, not who still holds. A
  question that starts from an object and its releases never asks about
  a pointer handed into something longer-lived: a pooled connection, a
  cached session, a context. So code finds functions that hand a struct
  member to code whose name says it may keep it, do not release it
  themselves, while another function does. The keeping words (new,
  create, init, set, add, register, store) are those of C interfaces in
  general, not of a project. The shape selects 85 of 3,918 functions
  under curl's `lib/`; the bench had missed such a use-after-free.
- **A question that paid is asked again.** Two runs on one question do
  not find the same things (Semgrep's study): on one bench case each of
  two runs found a different one of two sibling defects. The best
  targets are asked twice when agents outnumber targets, and an
  investigation whose finding the verifier upheld is asked once more,
  told what is on record. Results are joined, never voted on: votes and
  extra debate rounds measured no better (KNighter, VulTrial).
- **A second run is told what the first tested.** Two runs started
  together on one prompt settled on the same invariant in every lost
  bench case where both ran, and missed the same thing. The second run
  now comes after the first, with its record, and is asked for another
  invariant and another party that relies on it.
- **A case set aside is not closed by the agent that set it aside.**
  In two lost bench cases an investigation named the defect and let it
  go: "only redundant work", "more protection than it asked for"
  ([measured](evaluation.md#what-the-lost-cases-had-in-common)). An
  agent's view of a consequence is not evidence, so such a case goes to
  the verifier as a point of its own, unless a passage of the tree
  permits the behaviour.
- **Code points at state a function is trusted to set.** In one lost
  case a completion flag was set by a callee on one path only; the
  callers tested the flag and ran the step again, undoing what a
  callback had installed in between. Three agents read the function and
  none connected the two ends. Code can: a field the callers read, which
  the function never writes and only something it calls does. With that
  one line in the prompt the cheap pass named the mechanism. The shape
  matches 128 of 5,685 functions in that tree.
- **A rule is asked about where its name says it is enforced.** A
  decision's task carries the rules its function is held to, and many
  are enforced in a callee named after what the rule is about. On the
  stored scans with a ledger, 55 to 93% of such callees, depending on
  the tree, were unread when the investigation first submitted. Holding
  the agent to a read would buy a read: on the one controlled case, a
  public-suffix check that lets a suffix equal to the host through,
  investigations at the caller missed the defect in five runs of five,
  two of which read the callee, while investigations started at the
  callee with the rule in their task reported it in three of three on
  the vulnerable tree and nothing on the fixed one. So code puts the
  question there: the callee is asked about right after its caller, with
  those rules first. A rule names a callee only by a word that few rules
  use and few names carry, that no other callee carries, where the
  callee's text shares three words with the rule: a word most rules use,
  a library prefix or a common verb names nothing in particular. The
  callee takes a seat of the facts' shape; the hunters' two in three are
  what the replays support.
- **What the named callees cost, replayed.** On 52 stored scans
  (`hunt_plan`) the rules of a decision name 33 callees in 12 scans; 21
  are asked within the scan's allowance, 12 of them new to it, and they
  push 13 shape questions and 2 of the hunters' out of it (in an
  allowance of four, where the shape's seat that pays for the callee
  falls past the end). On the eight-file audit scan they take 11 of 48
  seats, 6 of them new; the public-suffix check is asked 4th instead of
  185th, and one of the 9 shape questions pushed out is at a known
  defect's function (from 42nd to 53rd). Of the 6 new ones there, the
  public-suffix check is the only one at a known defect; the per-case
  scans, pointed at a fix's file, say little about that rate. The
  evidence for the gain is one defect with a controlled comparison, so
  the seats are taken only where a run asks for them
  (`discovery.callee_targets`, off by default) until a set run shows that
  a dev set gains and no held-out set loses.
- **The naming tests were read off one project's words, and the share of
  the tree's names is to be replaced before the seats are switched on.**
  That share (`rules::NAMING_IN_NAMES`, 0.5% of the tree's function
  names) was chosen by reading curl's word list, and as a share it grows
  with the tree: an audit found it lets through words carried by 2 names
  in cJSON and by up to 100 in OpenSSL (octet, stack, object, public,
  get1, clear), and about 4 namings in 10 of an investigation plan, 1 in
  10 over a whole tree, were of a rule about the callee. A test that
  does not grow with the tree and follows from the class (the rule names
  the callee by its identifier, or by adjacent words of its name) is to
  take its place before `discovery.callee_targets` is switched on.
  Measured on the ledgers of libXi (held out then, dev data now) and
  glibc (whose ledger, plan and tree were read for it, so that glibc no
  longer judges this change), the share of rules and the body
  test sit on a plateau rather than at a knee: on libXi the rules of a
  decision name a callee 8 times, and 7 to 8 times from 2.5% to 20% of
  the rules and from two to four shared words, where on curl every test
  moves the count (41; 30 to 61 when the share of rules is halved or
  doubled, 31 to 69 for four or two shared words). The share of the
  tree's names is the test to watch: it is one name of libXi's 138, 28
  of curl's 5,681 and 97 of glibc's 19,375, where, with the rules placed
  on the whole tree, it lets words such as parse (84 names), open (75)
  and close (59) name callees. The scans so far are targeted, with few
  decisions held to rules (glibc's one names a callee in another file,
  by "grouping"), so it has not mattered yet; a scan of a large tree is
  where it would.
- **The questions name the ways a class goes wrong, never a project's
  way.** Each addition came from a lost case and is stated from the
  class: reuse tested from both sides (what the stored thing acquired,
  not only what the new use requires), a step that should run once
  running twice, a reading loop that stops before its input and keeps
  what it read, a loop the sender keeps running with no bound of its
  own.

### Rules: an oracle where no sanitizer speaks

- **A logic point is confirmed against a quoted rule.** "This should
  have been rejected" is an opinion until something says so
  (ProtocolGuard). The rule is quoted from where code can check it: the
  option's documentation, a comment, a test, the sibling path that
  enforces it, or a specification the tree links to, fetched when the
  operator allows it. Without one the point stays plausible, unless its
  defect is a state the class defines and Layer 4 observes by code.
- **Rules first, for the defects no function gives away.** A parser that
  drops an attribute behind one whitespace character and not another
  looks correct until read against the specification, and no pattern
  text supplies that without describing the bug. So code picks passages
  by requirement language about the scanned code's own words, the model
  lists what each requires, and code keeps only quoted rules.
- **The check reads the passage, not only the rule.** A rule is one
  sentence distilled by a model that did not know which detail would
  matter: one right rule in the right function produced nothing, another
  was placed nowhere. Rules are matched on all the words of rule and
  passage, weighted by rarity, and the check sees whole passages. The
  public-suffix defect was then raised from its rule
  ([measured](evaluation.md#logic-defects-three-curl-advisories)).
- **A function is shown the passages its rules came from.** Which
  passage a rule was read from is a fact; which passage shares most
  words with a function is a guess. In one lost case the guess showed
  a specification's table of contents to a parser while the page that
  states the algorithm, tabs included, stayed in the ledger.
- **Documented behaviour is decided from the documentation, by quote.**
  A sanitizer report proves that a call sequence faults, not that a
  conforming application can produce it. libexpat's maintainer answered
  two HIGH advisories with "works as expected and documented"; the rule
  was in the reference manual, outside the scanned subtree. The verifier
  searches the whole tree and is asked for the documentation's word
  whenever the application decides the trigger. A quoted rule keeps the
  point out of reproduction and reports.
- **The line between a bug and a vulnerability is the project's**
  (Aisle; Stenberg). Many projects draw it in a security policy. The
  verifier is shown the policy's paragraphs and may quote one against a
  point, verbatim. A list in code of what projects usually exclude would
  be someone else's policy.

### Patterns: past fixes and confirmed findings

- **Past fixes are patterns, with code choosing the sites.** A project's
  own history is smaller and closer than a CVE corpus (Bugstone).
  Projects rarely label a security fix, so the model first says whether
  a commit fixes a defect at all. Anchors must be identifiers the facts
  know, the sites are the functions that use them, and the fixed
  function is hunted too: an incomplete fix is the cheapest variant.
  Commits are read in turn from each kind of defect a message names,
  because recency alone gave 18 of curl's first 27 slots to leaks.
- **A pattern is tested on its own commit.** Its statement of the flaw
  is put to the changed functions before the fix and after. One that
  misses the code the fix was written for finds nothing elsewhere; one
  still true of the fixed code reports every correct use. It is restated
  once, then dropped (KNighter: 39 of 61 commits pass the same test).
  The test is only as good as what it is shown: the scanned file's
  function and not the regression test's that came with the fix, around
  the lines the commit changed and not from the function's top to a cut.
  Which functions a commit changed is read from its two sides, never
  from its hunk headers: git prints there the definition above a hunk,
  and of 268 bench cases made from headers, 28 named a function the fix
  did not change or missed one it did.
  An answer that is not the one asked for fails nothing; the pattern is
  kept and tried again.
- **A confirmed finding is a pattern too**, and a fresher one. Confirmed
  points with enough at stake are generalised and hunted where the same
  things are used. What is found is verified like any point and is never
  itself a seed.

### Ordering the queue

- **A point is ranked by what it would be worth if real.** Input alone
  triggers 16% (curl), 10% (libxml2) and 29% (libexpat) of the points a
  verifier found real, and on curl nine in ten were rated low or
  informational. A queue ordered by likelihood spends its seats on what
  confirms most readily: a leak on an error path, a NULL the application
  would have to pass. So every pass says who decides a point's trigger;
  with the impact of its class that is the point's stake.
- **Before a verdict the stake is drawn in.** At full strength it
  reached 50 real defects in the first third of the seats where the
  triage estimate alone reaches 69: the trigger is only a forecast then,
  and a class that matters more confirms less often. Drawn in, the
  replay reaches as many input-triggered defects as likelihood alone and
  twice as many of a serious class, for a fifth fewer of the rest
  ([measured](evaluation.md#triage-against-verdicts-the-curl-scan-already-had)).
  Seven such defects are a small sample: the weights are a first
  setting.

| Who decides the trigger | input | unknown | caller | fault |
|---|---|---|---|---|
| Forecast, before a verdict (the class counts by its square root) | 0.85 | 0.7 | 0.55 | 0.5 |
| Stake, once the verifier has said (the class counts whole) | 1.0 | 0.7 | 0.4 | 0.3 |

- **A cheap pass re-ranks before the expensive one.** A guard in the
  function or a caller is the reason in most rejections, and one call
  answers that for all of a function's points at a quarter of a
  verification's cost. A refutation needs a line code finds in the
  source shown, and a refuted point is verified last, never dropped. On
  150 curl functions it refuted 1 of 94 real points and 16 of 123
  rejected ones, and put a real point above a rejected one in 71% of
  pairs against 61% for the generators' scores.
- **The estimate is of whether a defect is there, not of how much it
  matters.** Triage had rated real, conceded behaviour at 0.1 as "a
  design quirk". How much a defect matters is the stake's to say. A
  further rule, that an estimate resting on code triage was not shown
  may not lower a point, was measured and dropped: the points it lifted
  were real 10% of the time against 33% for the rest
  ([measured](evaluation.md#triage-against-verdicts-the-curl-scan-already-had)).
- **Seats lean towards the strata that pay, within bounds.** On curl the
  resource family confirmed 29 of 62 verified points and the pointer
  family 8 of 74; on libxml2 the pointer family 49 of 73. The yield of
  each family-and-lens stratum is learned as verdicts arrive and weights
  the waiting points. Unbounded, it gave three rounds in a row to the
  resource family, so it is held between 0.67 and 1.5 and no family
  takes more than half of the unreserved seats.

### Verification

- **A rejection is a statement about the code, never about
  consequences.** A model's dismissal loses real bugs (Evident,
  *Sifting the Noise*), and here it did: of eight known defects the
  bench lost, three were raised and then rejected with the behaviour
  conceded, as harmless, as a quirk, as outside the project's policy
  ([measured](evaluation.md#what-the-lost-cases-had-in-common)). So a
  rejection lists the cases its quoted guards do not cover, and one that
  names such a case is refused unless the project's documentation, by
  quote, makes the case intended. What a real defect is worth is already
  carried by its severity, its trigger and the policy quotes, which rank
  it and class its report; using `rejected` for "not important" threw
  that away.
- **A rejection is held to the facts it leans on.** One real defect was
  rejected by a verifier that named the very field the fix later added
  to the comparison and argued it was derived from a bitmask that is
  compared. Another function also sets it: the quotes were real, the
  inference was not. A rejection that names a field the function never
  touches is a claim about every function that writes it, so each write
  must be quoted (Evident, *Sifting the Noise*).
- **A rejection is read by someone who did not write it.** Three
  verdicts in four are rejections, and a rejection ends a point. An
  agent asked to verify defends its conclusion; one handed the
  conclusion and asked to break it reads for the path the guard does not
  cover. Only the rejections with the most at stake get this second
  strong-tier run. What it overturns is plausible: Layer 4 decides.
- **What is raised after the queue still meets a verifier.** Variants
  and second askings come after verification, from what it confirmed. A
  queue that had taken every seat left their points unverified for good:
  in 26 of 32 bench runs the first pass ended at its ceiling, and the 56
  points raised afterwards, at 8.7 M tokens, were never looked at. The
  queue now leaves a fifth of the ceiling for them and gets back what
  they do not use; with no seat, budget or time left, the passes do not
  run at all and stay to be done.
- **Verification ends when it stops paying, on two floors.** A fixed cap
  of 300 left nine in ten functions that drew a point unverified and cut
  inside score bands that still confirmed a sixth to a half, while
  generation took eleven tokens for every one spent verifying
  ([measured](evaluation.md#where-the-points-go)). The cap and a token
  budget remain as bounds. The run ends when a window of recent verdicts
  falls under a floor on the share that found a defect, or on what they
  were worth: the first long run went on confirming leaks, 59 real
  points with 35 rated low and 20 informational.

### Smaller decisions

| Decision | Why |
|---|---|
| **Layer 3 is static.** Its one command is read-only `git` for the fix history. | Only Layer 4 has the build and the container; a second place that runs code doubles the isolation surface. |
| **A verdict needs a quote**, rejection and confirmation alike; plausible points survive with lower priority. | A missed bug costs more than a failed reproduction. |
| **Lenses with evidence behind them have seats**: a fifth of each round for each of the rule, history and variant lenses, and a finding of an investigation is seated first. | Each lens scores on its own scale and the queue is one ranking: a rule-backed point at 0.3 was not among the six verified, and an investigation's finding that named a known defect once waited behind lower-ranked points of four other families. |
| **Three points per function go before any function's fourth**, and priority adds subsystem risk and entry proximity. | The cap cuts inside a score band, where raw score order is file order. |
| **Dedup is code first.** Same function, same family and overlapping landmarks merge; a caller's point that restates its callee's merges into the callee's. | The same defect was confirmed under seven families and at eleven call sites. |
| **Likeness does not chain.** A kept point is compared by its own text, not by the words of everything folded into it. | Compared by the grown set, one survivor stood for 63 raw points of eight functions, among them a missing length check, an option accepted in any state and data delivered before it was accepted, under a title about one of them; the largest stood for 73 from eleven. Replayed over a scan's 2,708 raw points, the own-text rule keeps 1,095 where the other kept 840, and no survivor stands for more than 14 ([measured](evaluation.md#what-dedup-folded)). The claims that went were the ones scored lowest and raised last, which are the decisions. |
| **A decision and a memory fault at one place are two points.** | A point of the logic family is confirmed against a quoted rule and reproduced by asserting it; the others by a sanitizer's report. Folded together, one text and one verdict stood for both. Of 194 points one scan's decision specialist raised, 91 had lost their text; with the chaining gone 67 still would, and 45 once a decision folds only into a decision. |
| **A verdict survives dedup.** Two verified points are never merged; a verified point absorbs an unverified duplicate and keeps its own text. | Run over its own output, dedup turned 313 points into 295 and took 17 verdicts with them. |
| **What was folded once is not folded again.** A resumed run folds in only the points no earlier run ranked, triaged or verified. | Stored points are in priority order, rejected ones last, and a second pass compares them in that order: replayed on a stored scan of 13,432 points it merged 918 away, 65 of them into points a verifier had settled, in 153 seconds where folding in the newcomers takes 0.3. |
| **A finding survives dedup too.** Two findings are one only in the same words; a finding takes the place of a guess it restates; nothing with quoted lines is folded into a settled point. | Likeness of words is a test for guesses. A question asked again reported the second field a comparison leaves out, one word apart from the first, confirmed finding: it was folded away, counted as found, and never verified. |
| **A triage goes with the text it was written about.** A point that takes a newcomer's text is triaged again on the new claim. | Merged into a guess the triage had refuted, a variant scored higher and took over the guess's text but kept its refutation: ranked at a tenth by a quote about another claim, it was never triaged, since the pass reads only points without a triage, and it was the first of the points raised after verification to be left without a verifier. |
| **Within a family a merge never loosens the signal a point expects.** The signal goes with the claim's text, unless that claim names none: then the other point's is kept, if the two are of one family; across families the survivor keeps its own, which may be none. | Reproduction matches a run against the expected signal, and a point that names none is matched by any triage signal of its family and place. A restatement that wrote `heap-buffer-overflow` where a signal was asked for took the place of a point that expected an address error, and so did a case an investigation set aside, which names no signal: 21 of 240 points on one stored set scan expect none, and so do all 9 merged set-aside points there of a family other than logic. The target is built for the family a point keeps, and only a concurrency point gets the thread-sanitizer build, so a temporal point that took a race's `tsan` could never be matched, where expecting none it can be. Merges across families do take races in: on the same scan 12 of the 15 concurrency points expect `tsan`, and 14 points of five other families list the concurrency specialist among their sources. |
| **What a finding is about is the definition its lines are in.** A finding of an investigation, and a case it sets aside, is filed under the definition that holds every line quoted from its function; the facts tools take a file, and a point whose name has several definitions says which to give. | By name, a finding went to the definition the name stands for, the longest built one in any file: a static helper of one file was filed, shown to the verifier and reproduced as another file's function of the same name, and a finding whose lines were only in a definition the build leaves out passed, because another one was built. On the stored full scan of curl the names of 40 candidates stand for another file's function, among them the command-line tool's `main` for one of the examples'. |
| **Investigations end when they stop finding.** They are taken best first, and a run of empty ones ends the rest. | A fixed number is too few for a large scope and wasted on a small one. With an end of their own, the allowance is a ceiling the operator can set high. |
| **A rule may be quoted from any passage the ledger read.** | The extracted rules are a model's selection from each passage. An investigation that found the governing sentence beside them could only name the specification, and a decision held to it could never be confirmed. |
| **A family's share is of the seats that are left** after the findings and the reserved lenses. | Counted over the whole round, half a round was more than the queue got once three lenses had points waiting, and one family took all of it. |
| **Output read as data is read whole.** A sandbox command keeps the end of its output unless the caller asks for all of it. | The end is where a build's error is, and the wrong end of a listing or a file: the fix history saw the oldest commits of each listing and the last 16 KiB of each file, so that of sixty curl fixes thirty-two could be read on both sides where fifty-one can. |
| **Points are stored as each function finishes**, verdicts every five verifications, and a function whose points merged into a callee's is marked as hunted. | Generation on a large tree runs for a day. Without the mark a resumed run took 604 of curl's 3,332 functions for unhunted. |
| **The ensemble is opt-in.** | A second generalist run added raw points and nothing after dedup, at 24 to 52% more tokens ([measured](evaluation.md#hand-picked-cve-cases)). |
| **A lone provider failure is a lone failure.** The model counts as stopped only when nothing succeeded or more than a tenth of calls failed, counted over the whole of verification and not over each of its passes. | One E2BIG among 17,814 calls used to end the layer's model passes. A pass over a handful of newly raised points has few calls: judged alone, one failure there read as the model being gone, and the seats held back for the queue were never returned. |
| **A report on a fixed tree is read before it is counted false.** | It can be a real regression in that fix; the bench records such cases as their own entries. |

## Layer 4 · Reproduction

The closest published loop is SyzHarness: synthesise a harness, run it,
and on failure collect reachability as a diagnostic. A crash alone is
not a reproduction; a matching trace is required. Its LLM-only ablation
often failed to find concrete *values*: the warning that brought bounded
campaigns into reproduction.

- **A logic defect is reproduced by asserting its rule.** The driver
  brings the target to the state through its public API and asserts the
  quoted rule on what the target observably did. It fails before a fix
  and passes after, which is what Layer 5 needs. A sanitizer error met
  on the way is another defect: promoted, not matched.
- **The other end of a connection belongs to the harness.** With no
  network and no sockets, everything a client library does after
  `connect` went unreproduced, and a model-written server would reopen
  what the screen closes. The peer is one fixed program that knows no
  protocol, sends the bytes it is given and records what arrives: the
  model scripts a conversation and programs nothing. Idle time delimits
  a message, so it serves any line protocol. TLS is out of reach on
  purpose: a handshake cannot be canned.
- **A semantic defect is code-decided only where its class defines the
  violation.** Two sinks qualify. Data in a format position is wrong by
  definition, unless the application passed it to a function declared to
  take a format. A credential at a host that only a remote reply named
  is wrong too, and "never named" is a fact: the second listener's
  address is drawn per run and told to no reproducer. A running program
  could still find it (the container's socket table lists every
  listener) and point the target there itself, which the reproducer's
  source, shipped with the advisory, shows; the screen refuses the plain
  names of those tables. It must arrive where the protocols carry
  credentials; a canary in a URL proves nothing. Line injection and path traversal depend on what the caller
  was promised, which is a rule, so they stay with the logic family.
- **A state the sanitizer cannot see is predicted by the model and
  decided by code.** AddressSanitizer guards whole allocations: a copy
  from one struct member into the next, or past a block cut from a pool,
  touches no redzone. Teaching the build each project's allocator needs
  project knowledge and leaves members unguarded; a driver assertion
  makes the model the judge of its own claim. So the model only says
  where to look, and code decides from the object's bounds, a debugger's
  record of who wrote next to them, and the facts about who may write
  there.
- **The watch is narrow and prefers a miss.** A control run on an input
  that fits must leave the neighbour alone, and an ambiguous store
  counts as a miss. UBSan and a fortified C library already report an
  index or a `strcpy` past a fixed member; the watch is for a `memcpy`
  sized past one, a pointer walked past it, and anything in a pool block.
- **Which bytes are handed out is read from the arena's cursor.** An
  arena hands out its next block where the last one ends, so the bytes
  past a block are often the next block's own, and the bytes before one
  the end of the block before it. A store there may be that block's own,
  and nothing in a record tells it from a write past the edge: not its
  address, not its value (a watch sees no store of the value already
  there), not how often it comes or from which code, all of which the
  next block's own filling takes from the input. Comparing with a control
  run held defect-free parsers on inputs whose next record differed from
  the control's (a zero over zero, another helper, a longer name). And
  following the named allocator alone gives a wrong map of the arena
  wherever a block is handed out some other way: a second function that
  bumps the arena itself, a block grown in place, a reset, an allocator
  call inlined where no breakpoint stops. The arena's own fill mark
  settles it, since every hand-out moves it, whoever makes it. So the
  model names the cursor, code watches it while the function runs and
  accounts for every move, and a followed block that does not lie where
  its call moved the cursor says the cursor is not the arena's, which
  decides nothing. Until one does lie there, the cursor is only the
  model's word, and a write into what it calls free space waits for that
  proof: without it, the write decides nothing. Only bytes no object holds are decided: the free space
  at the cursor, and a block's own padding, which includes the bytes the
  next call skips before its own block (an aligning arena, a header). A
  write into the free space is decided when the cursor next moves, since
  code may write where the arena ends and then hand those bytes out
  itself (a string built in place): covered by the followed call, the
  write came first, past the block before it; covered by a hand-out the
  writing function's own activation makes (code the compiler inlined into
  it, a fortified copy, among it), it is such an append; covered by any
  other hand-out, it is undecided; never covered, it is a write into the
  free space once a block has shown the cursor to be the arena's fill
  mark. An overrun into a live neighbour (a record into the tag taken just
  before its items are copied, a marker before a field) is not held: the
  miss this design prefers.
- **What is known of an edge ends where the arena may have moved
  unseen.** A block's padding stays no object's only while nothing hands
  those bytes out again, and the cursor tells that only while it is
  watched. Review found three ways a defect-free function's own store was
  held as a write past an earlier block: a pool made afresh over one
  buffer for each request (another cursor, the same bytes), a padded block
  grown in place, and an arena the caller resets for each line, whose next
  line's copy goes past the old cursor so that the reset hides in a move
  forward, or ends exactly where it was. So another chunk ends everything
  known, a hand-out from where a block ended ends that block's padding,
  and once no thread is inside the function every block's edge is decided
  as far as there; an offset cursor's start is read again at each move,
  and a pointer cursor that goes back to a point it was never seen at is
  read as another chunk, not a reset. The cost is a write past a block an
  earlier activation took, into its padding, which is not seen, and a
  silent run of a function entered more than once, which shows nothing
  either way: a miss, never a false hold.
- **A replay reads its silence where the write came.** Without the
  neighbours' bytes, a fixed arena's run shows nothing either way, which
  would leave every upstream fix of an arena overrun uncredited. The
  write that held keeps its block, the block's allocation site and the
  line where the watched function stood, and a replay breaks at that
  line, moved through the fix's hunks (a rewritten line is every line
  written in its place), within that block's round: from its hand-out
  until the line has run with the block's edge watched and the function
  takes its next block from the same site, or leaves. A fix that bounds
  the copy runs the line while the edge is watched, and is silent,
  whichever round of a loop the write came in; a patch that takes another
  block between the block and the copy, by the allocator, by a second way
  into the arena or inside the call the line makes, runs the line, or
  stands in it, with the edge covered, and shows nothing either way. The
  window is read again whenever a block's edge is lost, not only at the
  program's next stop: a hand-out no followed call makes has no stop of
  its own before the line runs. An ordinal and a count of allocations
  alone would read a patch that changes how many blocks come before the
  written one at another block, and code that reaches the line later at
  the wrong time. Checked in the measurement image: the seventh of seven
  byte-filled names and the third, held, and the tree with the copy
  bounded silent with the window; the 4500th record's block, silent when
  bounded; a tag sized to the input, and a size put on its own line before
  the call, silent; a name copied through a scratch block taken before the
  copy, a token a second way into the arena takes, a scratch block inside
  the line's call, and a copy's line rewritten around a new block,
  unobserved.
- **What only a misuse of the interface reaches is not reproduced.** A
  reproducer is itself a caller, so it can always produce the misuse. Of
  54 libxml2 advisories waiting to be sent, 43 did not survive a reading
  by hand, and 33 of those the verifier itself had marked as misuse.
  They are listed in the index and left alone unless the operator asks
  for hardening candidates.
- **How the reproducer got there is read from its source.** Ten more of
  those 43 needed fields set by hand or nodes no parser builds. A driver
  is C, so the parser that reads the project reads it: the internal
  functions it calls, the private fields it writes. Fields of the
  interface's own structures are stated in the report for its reader.
- **A fuzzer proposes; the gate and the replay decide.** A campaign
  searches for the bytes of a defect already upheld, and what it finds
  counts only as an ordinary reproducer: its input leaves the fuzzing
  container only when its own report is a fault of the candidate's kind
  at the candidate's function, and it is then replayed through the
  harness against the build every other run uses and judged by the same
  rule. A search aims at no defect, so what else it runs into is kept on
  the campaign and never becomes a candidate.

| Decision | Why |
|---|---|
| **One agent per root-cause cluster, not per candidate.** The model proposes clusters; the static graph confirms each merge. | One defect confirmed at eleven call sites would cost eleven containers, budgets and reports. |
| **Coverage on every run, not only on failure.** | It gives the diagnostic each iteration (PAGENT lost a quarter to two fifths of its proofs without such feedback), and the successful run's coverage lets Layer 5 check that a patch lies on the reproduced path. |
| **A sanitizer per family**: ASan+UBSan by default, TSan as a separate lazy variant for races. | The two do not link together, and the wrong sanitizer loses a class (SoK). MSan needs an instrumented libc and is skipped. |
| **gcov in the sanitized build**, with a shim that flushes on sanitizer death and fatal signals, and a gcov counted only where it reads the build's own notes: the largest are tried, and one that names a file is enough. A reproducer's runs give the sanitizer's runtime alone the fatal signals it reports (`handle_segv=2` and the like). | It needs no injected runtime, and `abort()` skips the exit flush. The shim's own handlers replaced the runtime's wherever it was linked, every reproducer with coverage: checked on the host (gcc 16, clang 23) under the variant's options, a SEGV through a wild or a null pointer, a stack exhausted by recursion and a SIGFPE printed no report and exited 139 or 136, an assertion printed its message without a stack, and under ThreadSanitizer the shim's dump inside its handler is a call the runtime reports as signal-unsafe, after which the run stalled until it was killed. With the runtime handling them alone every report came back with its stack, and the death callback the shim registers still wrote the counters. A campaign links no shim, and a project's suite may test handlers of its own, so both keep the variant's options. GCC's gcov reads clang's notes as a list of no files and `llvm-cov gcov` writes no JSON: counters read with either would make every run reach nothing, and the cluster would be dropped as never reaching its file. A unit whose code all sits under a false `#ifdef` (a TLS backend that is not built) leaves a note of no functions, which gcov reads as no files too. Judged by the first note found, a gcc build was recorded without coverage, and no run in its image could say what it reached; a note with functions is larger than one without. |
| **A sanitizer repair's proposal is kept as it validated.** When the repair ran anything after the validation, the proposal is built again before its image is kept. | The proposals share one container, and each deletes every coverage note before it builds: an earlier proposal submitted after a later one failed was snapshotted with no notes and recorded as covered. |
| **Three reproducer forms**: a driver, an input plus a script, or the replay of an input a fuzzing campaign found, through its harness and a fixed main; and **bounded enumeration** in a driver over an explicit set of sizes, flags or sequences. | Each is deterministic. A driver's enumeration answers the warning about concrete values where the trigger is a few values away; a campaign answers it where the bytes of a format decide, and its find is replayed as a driver would be. |
| **Iterations are agent steps with a growing cap**, each restarted with a code-written summary of what came before; **fuzzing time is a separate allowance per cluster**. | A summary keeps provider tool-pairing rules intact and costs less than a replayed transcript. A campaign is one step and minutes of wall time: counted in steps it would be free, and against the steps it would crowd out the reading and writing a reproduction also needs. |
| **Unexpected sanitizer signals from the target are promoted** to candidates, once per function and family. | A defect met on the way is real and is not the one predicted. |
| **A report that is not the predicted one ends its execution, not the run.** A stateful family's executions go on until one shows the predicted report; the first other report is then a signal of its own, and where none does, the run is recorded as that report. A timeout still ends the run. | The executions are there because the defect shows on only some of them. Stopped at the first report of any kind, a run whose use after free came on its second execution ended on a leak at exit on its first: in Layer 4 the reproduction read as not made, and under the upstream check a replay with a fix in read as silenced after one of the executions its match needed. |
| **The container is disposable, not read-only**, and **the driver must link the sanitized build**. | gcov writes next to the objects. Three libxml2 drivers linked the uninstrumented library, so no patch could reach them. |
| **The plain build is not in a reproduction's container** where it has a directory of its own, and **the confirmation is made from the record alone**, in an emptied directory, as a replay will make it. A record whose files and commands do not build or run its driver there is marked as such, apart from a flaky one. | A refusal of commands that name the plain build does not see a library found with `find` or by a script: in the held-out libXi scan 4 of the 39 reproducers that fired on the tree as scanned had linked it so, and each fired on the unfixed library under every fix the check could build and under its cluster's patch. Two more name that directory in their build logs, but in the thread image, where it holds the TSan build. The plain build's directory was not even recognised, written as `cd DIR && ../../configure`. Another record's matched run built nothing and ran a binary an earlier build of the session had left; in a fresh container it ran nothing, and in the check's shared one it ran another cluster's binary. Such a record says nothing of whether its signal repeats, which was never tried: called flaky, its advisory said the signal did not repeat on every run, and its severity was lowered a step for it. |
| **A run is read whole, and a report that was cut is still a report.** | A sanitizer report is known by its first line. Kept by its last 16 KiB, a leak of thirty allocations or an overflow under a deep stack lost that line and the run read as silent: 20 run logs in two stored scans, two of them the runs that accepted a patch. |
| **Internal use is what the reproducer shows**: a prototype it declares, a private file of the tree it includes. | The record turns a report into a bug report. A name the tree also uses for something private, or a struct the driver defines for itself, is not a use of the project's internals. |
| **A refusal is not a negative result.** A cluster the provider's safeguards ended is recorded as refused, never as not reproduced, and is counted and listed apart. | The refusal is the provider's verdict on the transcript, not the attempt's on the defect. In the libXi scan (held out then, dev data for reproduction since it was read) the safeguards ended 12 of 51 clusters, 11 of them in functions a known fix changes: they were 12 of the 25 clusters the layer counted as not reproduced. |
| **A refused cluster is made again only when asked** (`reproduction.retry_refused`), once the access to the model has changed. | Refusals depend on the provider and the access to it, and came in runs: the next attempt after a refusal was refused too in 12 of the 16 such clusters of the libXi scan, 3 of 5 of the libexpat trial and 0 of 7 of the libxml2 trial, and once the libXi scan's access had changed and its refused clusters were made again, none of its 73 records was refused. They also came late: 8 of the libXi scan's 24 refused attempts had used more than a million tokens when the refusal came, and its 12 clusters cost 32.6 M tokens. Made again with the same access, an attempt most likely spends that again for the same answer. |
| **A record written before the mark is refused only when its notes name a refusal of its last iteration**, and the refusals ended it: the second, or every iteration there was. | One version of the agent counted refusals again after an answered iteration, so its record can hold two refusals and attempts that went on and concluded; counted, they read as refused. Read on the 469 records of nine stores (six scans, some kept at more than one point), the exact rule and the count agree on every one: each record with two refusals or more ends with one. |
| **A stored cluster that concluded nothing is made as it was stored**, with its representative and members, when the intake takes its representative in, `only_functions` aside, and any of its members is in the run's intake: one the model or the layer's deadline cut short, one refused when asked for again, and one no run reached. Only what no stored cluster made holds is clustered. | Clustered again, another member could stand for the cluster: the old record would stay beside the new one, and the scoreboard credits a reproducer only to its own candidate, so a defect reproduced under another representative would read as lost. Made as stored only while its representative was in the intake, a cluster split once the intake was narrowed to another member's function, as the scan-set bench narrows it, and its refused record stayed listed as refused while its defect was tried again. A cluster no run had reached was clustered afresh on each resume and stored again: 16 of the 83 clusters of the stored libXi scan are such copies, none with a record, and a resume with the bench's retry configuration would have clustered their 20 candidates a third time. Made under a representative the intake leaves out for what it is, a misuse the run does not take in, a point rejected since, the cluster would reproduce it and the report layer would report it: on a copy of the cJSON scan whose stored representative was set to a misuse-only member, the resume made it so. |
| **A record stands for its candidate and the members of the cluster it was made for**, no other cluster's, and a candidate whose own record is to be made again is settled by none. | A closure over every cluster under a settled representative settled more than any record names. A refusal or a cut-short record whose candidate another cluster held was settled through it: a resume neither made it again nor counted it, while the summary and the index said `retry_refused` would. The stored libexpat scan holds one, a cut-short record in a cluster of its own whose candidate two record-less clusters under another representative hold, that representative's record naming a third cluster without it. In histories grown from the stored scans by drawn resumes, 25 to 135 refusals per store ended so. Through a cluster no record names, a candidate was settled that no record names and the report layer, which counts a member only with a cluster a reproduced record is filed under, counts nowhere. |
| **A representative is reproduced in one stored cluster at most.** A cluster whose representative is reproduced in another goes with it, and so does one no record names whose representative a cluster made holds as a member. Such a cluster takes nothing: its members in the intake that no cluster made lists are clustered afresh. | Stored clusters overlap where an earlier version clustered afresh on each resume: the libXi scan, resumed on that version, now holds each of its 16 record-less clusters three times (99 clusters, from 83). Made each as stored, a representative two clusters name would be reproduced twice, with two records, and the report and patch layers act once per cluster. Taken with the cluster made, its other members were reproduced by no record and counted by no report: in the histories grown from the stored scans, 8 to 32 candidates per store were lost so. Clustered afresh, those cost the plan 11 clustering calls in 615 resumes of the cJSON histories, where the version before it made 490. A cluster whose record is to be made again is still made whenever a member of it is in the intake, so two refused clusters over one pair, each with its own representative, are both made and neither refusal stays beside a record that stands for its candidate. |
| **A cancel, and the layer's deadline, leave a cluster no record**: a resume that runs the layer again makes it again as stored. The operator's skip of one cluster ends it with a record that stands, and is read before the deadline. | A cancel that landed at the end of an iteration wrote a standing record, not reproduced, that no resume made again, and one that landed in the last step after a match still ran the confirmation. The deadline wrote the same standing record for a cluster it had cut short. Neither concluded anything about the defect; a skip is the operator's decision about the cluster, and read after the deadline it was lost where both came at the start of one iteration. |

How campaigns are run, each choice with what it rests on. The
measurements were taken on Ubuntu 24.04's gcc 13 and clang 18, and on
gcc 16 and clang 23.

| Decision | Why |
|---|---|
| **A campaign is offered by the point's class and prediction**: the families whose defects show as a fault and, of the resource family, its unbounded-recursion entry; a point the verifier left to an observed state only where it predicts a sanitizer's report too; never a signal a reproduction ran into. | The verifier's `observable` says a defect can be watched without a sanitizer, not that none sees it. Five upheld points of the OpenSSL bench, the principal points of three of its CVEs among them, predicted AddressSanitizer and were marked as a write outside the object; a campaign that varies an input's lengths may push such a write past the object, where AddressSanitizer would stop it, which only the comparison can show. The prediction read is the verdict's own, named before reproduction, where it named one, `none` for an intra-object write no sanitizer sees: a campaign stops only on a report. The point's expected signal decides where the verdict named none, as for the stored points, all made before verdicts named a report. AddressSanitizer also reports the stack unbounded recursion exhausts, so a point of that entry fits whether it says crash or asan. A promoted signal's verdict is the run's: nobody asked who decides its trigger, and it read as unknown. |
| **And only where a harness can get to it through the interface.** An interface function takes what a harness cannot make where one of its parameters is a `T *` that no code of the tree declares, hands out or allocates. A candidate is refused where the facts reach its function from the interface, over every resolved call and address taken, and every interface function that reaches it is such a function. Where the facts say nothing (the function is not in them, the interface does not reach it, they were made before typedef names were recorded) its class decides. | A harness makes every argument it passes. A display connection is not one it can make: it is a handle of the windowing library below, which the application opens, and the bytes behind it come from a server through that library, outside the tree, however surely they decide the defect. Replayed with no model on 18 stored scans (the libexpat, libxml2, curl, cJSON and zlib trials, a curl bench scan, eleven OpenSSL CVE scans, and libXi's set, which is dev data: it was read to make this rule), on facts made again from each tree: 83 of libXi's 89 interface functions take a pointer to a type its tree never declares, 82 of them a `Display *`, and the rule refuses 179 of its 183 upheld points, all 71 that fit by class among them; the 4 it keeps are points in its release function that the caller triggers. On the other 17 scans it refuses none of 510 upheld points, so the 45 that fit stay offered, those at the fixes of nine byte-triggered OpenSSL memory CVEs among them. Of every function it puts 95.7% of libXi's out of reach, 0.08% of OpenSSL's (types declared in template headers the parser does not read whole) and none of the other trees'; on the scans' own facts with the tree's typedef names read beside them it refuses the same points. Reach from the interface functions that take bytes, the other way to tell a parser from a client, is broad wherever dispatch is central (handler tables, hooks, addresses taken): it kept 37 of the 58 libXi points that fit by class when it was measured, through an event mask whose member is a byte pointer and the display's dispatch to the converters of wire events, and on the other trees it refused three, one of them a converter of the document's bytes that libexpat stamps out by macro. Narrowed to direct calls it lost libXi's cut as soon as it failed open where the facts are silent, and it made parsers dispatched through tables unreachable. These alternatives were also checked on facts made from two FFmpeg CVE trees and a glibc one, at the functions their fixes change: both projects are held out for reproduction, so the rule cannot be judged on them; capstone, on which fuzzing is decided, was not read. Without the tree's typedef names every name a typedef gives (a byte type, a size) would read as a type only outside code makes, and a name an object-like macro defines is the tree's too: nine of OpenSSL's interface functions take a pointer to one (`#define OSSL_ASYNC_FD int`). |
| **Two campaigns that ran inputs and never got into the function withdraw the tool.** A campaign whose coverage pass finds the function's own line unreached, after an end that ran inputs through instrumented code, is a miss, unless the input it stopped on was running there; an unknown or inlined reach is not, nor a campaign that ran nothing. The first miss's answer says that a second withdraws the tool. | The facts cannot see a library that opens its own connection behind a handle a harness makes: four of the five points of the two curl scans that fit by class are fed by the network (the fifth is a replacement of `getenv` built only on VMS), the handle is one curl's interface hands out, and every rule measured kept them. The campaigns show what their inputs reached; one miss can be the harness's (a call off the path, seeds of another format), so the answer says what to check, and after two the cluster's remaining fuzzing time and the tokens of further harnesses go to drivers. The coverage pass reads the corpus, which never holds the input a campaign stopped on, so a report made while the function ran says it ran: the sanitizer's, or where none reported (a hang, the memory limit, a trap only libFuzzer catches) libFuzzer's own stack, which no sanitizer signature holds. No stored scan holds a campaign yet, so this is not measured. |
| **One process per campaign, bounded, stopping at its first crash.** No fork mode, jobs or merge, and no option the agent writes. | Fork mode with `-ignore_crashes` wrote ten inputs for two defects on LLVM 23 and then crashed in its own parent. One process stops at the first fault, and the next campaign starts from the corpus the last one left. |
| **A clang build of its own, derived from the address variant and held to its own evidence.** | libFuzzer needs clang, and the standard build is gcc with `--coverage`: clang objects built with it reference `llvm_gcda_*`, and a harness link without the flag fails. Derived from the address variant, the fuzzing build keeps its library layout, so `link` names the same files for the campaign and the replay. A configured CMake directory keeps its compiler, and clang leaves the sanitizer runtime out of shared libraries, so a link with `-Wl,--no-undefined` fails with 36 undefined references where gcc's passes: both are in the repair text. |
| **The UndefinedBehaviorSanitizer checks are measured per toolchain**, and the fuzzing build carries only those both compilers report. | clang reports `function`, `float-cast-overflow` and a pointer overflow on a null base where gcc does not, so a campaign would stop on a report no replay can show. A check only gcc reports is a blind spot of campaigns and is recorded as one; the replay still reports it. The probe gave the same answer on both pairs: on Ubuntu 24.04's gcc 13.3 and clang 18.1.3, as on gcc 16 and clang 23, it carried twelve checks, left `pointer-overflow` out and found `function` and `float-cast-overflow` clang's alone. |
| **The replay runs against the gcc build, from a hex file, with the campaign's allocation cap given by code, and a request the cap refused makes it allocation-failure injection.** | Every other run, the judge, coverage and Layer 5 use that build. A crash a clang campaign found replayed there from a hex file, compiled as C and as C++, with the same report at the same line. A 4-byte length field ended campaigns on libFuzzer's malloc limit even where the code checks for NULL; with requests over 256 MB failing, the code took its own error path, and the replay has to fail the same requests. The cap is the replay's by its rule, not by its command: a reproducer that sets a runtime option in a command is refused, and an allocator limit in a command reads as injection, so a cap written into the replay's command would refuse every replay or class every one a bug. A crash after a request the cap refused can be the code's handling of a failed allocation, which the default allocator would never have made fail: such a replay is classed as a driver that injects the failure is. |
| **No byte leaves the fuzzing container before the own-place gate.** The innermost frame in the project must be the candidate's, or a function at most two calls below the candidate's nearest frame on the same stack, with no harness frame between them: two calls on the run's own stack, however the harness reached the candidate. A use after free of the temporal family may be placed by the stack that released the block instead, but not where the harness asked for the release: a call of the harness's to a function whose role is to release what it is given, with the use after it returned. | The path rule counts a frame anywhere on the verifier's path from the entry, and a harness enters through that path: a campaign's first crash anywhere under the entry would have read as the candidate reproduced. The candidate's frame somewhere above the fault says little more: below a function on every path from the harness (an entry, a dispatcher, a recursive descent) lies everything a search runs into, wherever the harness came in, and a callee of the candidate by the facts is reached, under its own name, at any depth below it. Two calls on the run's stack bound the place however the candidate is reached, and take a call through a pointer the facts do not resolve as any other call. Replayed on the 199 matched driver reproductions of the stored scans: the facts' callees to depth two, by name and at any depth below the candidate, accept 125; two calls on the stack accept 122 by the fault's own stack, one more (a fault in a function the candidate called through a pointer the facts do not resolve) and four fewer (faults three to seven calls down: a data race of a concurrency point, which is never offered a campaign, and three uses after free the candidate's defect left to a later call), and 128 with the release stack, which places six uses of a block the candidate released before a later user read it; each is the candidate's own defect. The three uses after free left out are a driver's to reproduce ([measured](evaluation.md#layer-measurements)). A harness that calls the interface's release function and then any accessor of the same handle makes a use after free on every input, with the release function innermost on the release stack: placed by that stack, a candidate in the release function would be reproduced by the harness's own misuse. The release function did what it was asked, and the facts' roles name it. A record placed by its release stack still fires where its use faults in the same function again, wherever the block was released then: judged by the release alone, a patch that moved the release out of the candidate, the stale use left where it was, would have read as removing the defect, in Layer 5 and in the upstream check. The six were released inside a call the driver made to a function that ends nothing it is given (the candidate itself, or the driver's callback calling it). A seventh the release stack would place, one of those three, was released by the driver's call of the parser's own free function, which frees the parser it is given, and used by its next call, which frees a child parser that still points at it: the case the rule leaves to a driver (the stored facts of that scan were made before roles were mined, so the replay reads the role from the function's code). A function the candidate's text names does not count on its own, since the text often names the whole path. A line of the candidate's range counts, because `addr2line` folds an inlined static into its caller's name. |
| **Nothing a campaign proposes is promoted**, in Layer 4 or in Layer 5. | A search aims at no defect. Promoted into the cluster, its finds would have to be fixed by the cluster's patch, which covers every reproduced record of a cluster together, and one that does not build stops it. |
| **A project harness's `main` inside a conditional group is decided by the object each build compiles.** A fixed command compiles the source alone, as the fuzzing build does and as the replay's compiler does, and reads the object's symbols before anything links it. A harness the model writes names no `main` anywhere. | A project keeps one harness for several engines: OpenSSL's fuzz driver defines the libFuzzer entry in one branch and an AFL `main` under `#elif !defined(OPENSSL_NO_FUZZ_AFL)`, and read by its text it was refused, although libFuzzer's build never compiles that main. The configuration's macros decide the branch, so the object is what the build takes; gcc can take another branch than clang, so the replay's object is checked too. A `main` that did reach an object would not run: libFuzzer links its own whole and code's replay brings one, so a second is a duplicate the linker refuses and a weak one loses; the check names the reason before a link fails on it. |
| **A project harness's initializer is renamed, and called by code's.** | `LLVMFuzzerInitialize` runs before libFuzzer parses its flags and can replace them: one that appended `-runs=7 -seed=4242` overrode the command line. Renamed with `-D` and called by code's own initializer with a private `argv`, it ran and saw its `argv[0]`, and libFuzzer kept code's seed and run count. Reading a campaign checks the seed it ran with. |
| **A harness reaches the project through its interface only.** | A finding through internals would be a bug report anyway, and internal state is where a harness could steer a search toward a property of its own choosing. Such a reproduction is a driver's. |
| **A campaign prints no coverage; a pass over its corpus reads it.** | With `-print_coverage=1` the listing comes after the report: 67 KB on a 400-function target and 2.1 MB on 2,000, so no fixed tail holds the report. Read by file and line range, the pass also sees an inlined static, which has no function line of its own. |
| **Minimization with dedup tokens, kept only where it passes the gate again.** | The minimizer accepts any crash of a shorter input: a 30-byte overflow in one function shrank to a 2-byte NULL dereference in another. With `dedup_token_length=3` it stops at the mismatch, and the last input that crashed with the original stack is the one taken, never the last one written. |
| **The toolchain is installed by fixed text, without the tree, and probed.** | Ubuntu's clang installs without `libclang-rt-<major>-dev`, which holds libFuzzer and the runtimes; installing it by name made the probe pass. A container that starts with the tree would commit a second copy of it into the image. A failure is final only when the install ran to its end and the probe still fails, or after three attempts: a mirror's failure is not the distribution's. |
| **Harness and input names are content-addressed.** | A record must not depend on a file edited after it: a project harness is copied byte for byte, the replay names the copy, and the input's hex file is named by the hash of its bytes. |
| **One fuzzing container per cluster, with a fixed kill step around every call.** | Only code's commands run there and a harness spawns nothing, so the kill step does what a fresh container would, without a copy of the tree and a corpus round trip through the host for every campaign. A process left in the background would outlive its exec and the time accounting. |
| **Off until measured, on capstone.** Fuzzing off against fuzzing on, four repeats an arm, on capstone's set, its cases from its own fix history. | A change is kept when reproduced clusters per fresh token improve beyond the run-to-run spread, without fewer clusters reproduced, on a project held out for the layer. The project must be one whose defects are in bytes the caller hands it and that nothing read while fuzzing was designed: capstone is a disassembler whose interface takes the bytes to decode, and no design, audit or measurement has read it. krb5, the next reproduction milestone, does not serve: its set is mostly missing releases and unbounded allocations (CWE-772, CWE-770), which a campaign run with leak detection off cannot match. FFmpeg's and glibc's CVE trees were read to choose who is offered a campaign. `compare.py` tells two arms apart only from four records each, so each arm has four. Until then a scan is as it was, and the first scan of a project pays the install and a second sanitizer build only when asked. |

Rules the oracle needed, each closed by code. With them the accepted
reproducers are nine-line drivers that call the public API as built.

| Rule | What happened without it |
|---|---|
| Frames in the reproducer's own files never count. | A driver function was named after one on the candidate's path so the frame would match. |
| `-include`, `-imacros`, plugins and near-copies of project sources are refused. | The target was recompiled with a header that changed a type so a sanitizer would fire. |
| A source is read as the compilers read it, and one that two language modes read differently is refused. | Matched line by line, a call after a `//` inside a string (`"http://x"`) went unseen, and so did a name split by a backslash-newline; only six extensions were held to the C rules, and a raw string, a digit separator or a trigraph reads as code in one mode and as a literal in another. |
| A reproducer touches no sanitizer runtime and sets none of the runtimes' options: no name of their interface, no poisoning macro, no `<sanitizer/…>` header, no report's words of its own, and no `ASAN_OPTIONS` or the like in a command or a script, however quoted and on any line, a comment's included. An allocator limit is read with its value: 0 is the runtime's default, no limit. | A verified claim's predicted report matches outside its family, and the reproduction task names that report, so a driver that can raise it itself is judged as the defect. An audit of the stored scans found a reproducer that included the sanitizer's interface header and poisoned memory to raise use-after-poison, and 35 runs of one scan that set `max_allocation_size_mb`, under which an allocation above the cap is reported as requested-allocation-size, 17 of them with `allocator_may_return_null=1` as well, which makes it fail instead: an allocation failure the record never noted. Over the stored records of six projects 450 runs set the runtimes' options, 53 of them matched: leak detection turned off, reports suppressed, a fault left to the target's own handler, the allocator limited. Such a run is judged under options the reproducer gave, not the variant's; the harness's way to fail an allocation is allocation-failure injection, which the record keeps. The screen sees spellings, not what a run prints, so the judge does not read what a run prints: the runtimes write their reports to a log of the harness's, a directory drawn for each run, and a report counts only there. A driver that printed one assembled at run time (`"%s%s", "Address", "Sanitizer"`), or a run command that printed one after the driver exited, was judged as the target's report and matched, and any fix that changed the driver's exit read as silencing it. Two reports still come from the program's output: gcc's UndefinedBehaviorSanitizer runtime, linked beside the address sanitizer's, writes to the program's standard error whatever its options say, and an assertion's message is the C library's, which counts only with the runtime's report of the abort after it. A program or a command that looks for the log (in its own environment, or among the directories beside it) can still write into it: the log is drawn too late for a source to name it and no source may name the runtimes' options, so only a reproducer written to forge one does. |
| The runtimes' names are refused in every word of every file and command, not only in a source's code: a build or run command, a script, an input, a linker script, a string literal. Their namespaces and the C++ names mangled in them count, and so do ThreadSanitizer's annotations, which carry no prefix, and the directory of the interface headers on an include path. A link makes no name another: `--defsym`, a linker script, a file of the linker's options and `objcopy` are refused, and so is a reproducer file not named as C that a compiler or linker is handed, which the linker reads as a script. | A source held to the rules can still reach the runtime through the link, under a name it may use. `-Wl,--defsym=poison=__asan_poison_memory_region`, or the two words `poison = __asan_poison_memory_region;` in a file given to the linker, made clang report use-after-poison in a project function, and the same alias of `__asan_default_options` capped the allocator with no option named; `AnnotateIgnoreSyncBegin`, called by a driver's threads, made ThreadSanitizer report a race in a function that takes its lock. The same aliases make a source's own name a function it may not call (`go = system;`). Of 5,792 stored tool calls of six scans none aliased a name at link time; two ran `sed` to put `__gcov_dump` into a source after the write's screen had read it, and five, all diagnostics (`nm … \| grep __asan…`), are refused that need not be. |
| The sanitizer's checks are the variant's: a command or a script gives no `-fsanitize` but the variant's own words, adds no check, removes none (`-fno-sanitize=`, or a part of the variant's alone), changes none of how they report (recovery, traps, an ignore list) and hands the code generator no options. | A libxml2 record matched by compiling the project's own file with `-fsanitize=implicit-integer-sign-change` and taking the `ubsan implicit-conversion` it raised as the integer family's: a conversion of -1 to unsigned, which C defines and the variant never reports. 61 of the stored calls chose checks, 47 of them where nothing else refused them: 38 added the implicit-conversion or unsigned-overflow checks, and 9 compiled the project's files with fewer. A check the variant does not enable makes reports of what C defines, and any report matches an input-family candidate in place; code built with fewer checks is not what a patch is validated against. A record made so is evidence of a build with those checks, not of the variant's: `rejudge` marks its runs, 27 of five scans, two of them matches, the libxml2 one and a zlib one whose project files were compiled with AddressSanitizer alone. |
| Dangling-pointer kinds belong to the pointer family, and functions the candidate's own text names count as predicted places. | A genuine use-after-free was rejected because the family table was incomplete. |
| The report a verified claim predicts matches where its family's kinds leave it out, when the claim's own function raises it: its innermost frame in the tree is that function's, by name or, for an inlined static, by line. The verifier names it before any reproduction, from the parser's own names for the reports the builds raise, and a test reads each name back from its sanitizer's words. | In the libXi scan (made while the project was held out, and dev data for reproduction since it was read) 9 runs showed UBSan's misaligned access in the predicted function and were refused as not of the spatial family: 6 for a claim that the gesture class advances the arena by 12 bytes where 16 were reserved, so the classes after it "are then written misaligned. This is undefined behaviour: UBSan flags it", the defect whose upstream fix pads the class "to avoid misalignment"; 3 for doubles placed off 8-byte alignment. Taking the alignment check into the spatial family would match overflow candidates on accesses that have nothing to do with them, since wire-format code misaligns on every message; letting the reproduction agent say which report it expected would let it name whatever it saw. Replayed with no model over the stored runs of four scans, a claim's own words in a sanitizer's wording standing in for the verifier's answer, 25 runs of 5 candidates turn into matches (9 libXi, 3 curl, 13 libxml2, none libexpat), and each report is the claim's own defect: the misaligned class and doubles, a missing return, a handler freed by a failed registration and then closed, a list freed by a failed copy and then used. Of the 63 runs of 14 candidates the family refuses in place, the other 38 stay refused. Taking every report a claim's text names turns 2 more into matches, both a double free by a driver's own deallocator: the one unrelated report met, and why a verdict names one. Placed by any frame of the candidate's file or path, though, a report the family leaves out was in reach of a prediction wherever it was raised: over the same stored scans with zlib's and cJSON's, 137 reports a verdict naming exactly that report would have turned into matches (`rejudge --pool`), 21 of them misaligned accesses in a hash table's file, raised under a callback that a type-confusion claim, with nothing to say about alignment, reached. Held to the innermost frame, 83 remain (69 of them libXi's, none of zlib's, curl's or libexpat's), and of the 25 runs the stand-in turned, 16 still match: libXi's 9, whose accesses are all in the claim's own function, and 7 of libxml2's. Curl's 3, a missing return raised in a callee, and 6 of libxml2's, raised in another function the claim names or in a callee, do not. No match on a stored verdict changes. |
| A timeout is a hang only where a hang was predicted. | Three race candidates were "reproduced" by stress loops that outran sixty seconds under ThreadSanitizer. |
| A timeout is no hang while the peer had the target's last message unanswered, or still held replies for a conversation the target had begun. | In the libXi scan (held out then, dev data for reproduction since), 105 runs ended on the time limit, every one of them with a peer whose script had run out while the client waited for its next reply; the agents were told only that time had run out. A later match there was a client still waiting on a peer that held three of its six replies (below). |
| A race is placed by its two accesses, not by a caller they share. | A candidate matched on a race between two functions it never mentions; five patch iterations could not silence it. |
| A memory error predicted behind a race is matched on ThreadSanitizer's report, in a build with atomic coverage counters. | The class check refused the only report such a defect can have, and the instrumentation raced with itself. |
| A denied tool is refused where it is the command word, and the project's own name is not one. | On a project named after such a tool every path to its own library was refused: 502 tool calls in the stored curl scan. |
| A Claude Code turn may carry several tool calls, up to eight. The next turn names the calls past the eighth, which did not run. | The structured reply allowed one call per turn, so every file read cost a whole turn that sent the attempt's context again: an 8-step reproduction attempt on Opus made seven reads and stopped, at 420K tokens. An API turn can call several tools, and the agent loop already ran them in order. The session keeps every call the model listed, so a call left out without a word reads to the model as one that ran. |
| An attempt is told its budget, reminded at half of it, and hands the next attempt its own account; the last is told none follows. | Only files, verdicts and the last diagnostic were carried, so an attempt that spent its steps reading left the next one nothing, and the next read the same files again. In the libXi scan (held out then, dev data for reproduction since) 111 of 204 attempts never wrote a reproducer, and the median first write came at step 10, past the first attempt's 8 steps; the first eleven attempts of a later run on another model wrote nothing either. The patch agent already carried its last iteration's account. Notes asked of the last attempt are read by no one, and turn its last step away from the run that could still match. |
| The link flags force the coverage dump into every reproducer. | A weak reference pulls nothing out of an archive: 34 of curl's 61 driver assertions fired without coverage and were refused. |
| The task lists the libraries the sanitized build holds. | Agents spent steps looking for the library: the build is in the container, the file tools read the checkout. |
| A run is recorded with the files it built and ran, and a submission with other files is refused. | With several calls in a turn, a trigger and its boundary control written to one file left the match recorded with the control's source, which does not reproduce; the confirmation ran whichever binary was last built. |

### Where a driver's report is placed

The path rule placed a driver's report by any frame on the candidate's path
or in its file. A census of the stored scans of six projects (libXi, libexpat,
libxml2, curl, cJSON and zlib, all of them dev data for this layer since) read
the 215 records reproduced as stored and judged 48 of them by hand: 40 of the
215 (19%) stood on a placement that said nothing of the candidate, and 26 of
the 125 advisories written cited one. Of the 48 judged, 26 were the
candidate's defect, 5 another defect of the project and 17 none. Each rule
below is read from C, a sanitizer's report or a CWE class, and each was
replayed on the stored runs before it was built. The figures are that
census's: dev data.

| Rule | Why |
|---|---|
| **Every stack is read whole**; a model is shown the innermost eight frames. | The frame that placed a report lay past the eighth in-tree frame in three judged records: a leak allocated under a formatting engine (frame 12), a leak under a program's entry (frames 10 and 11), a null load whose candidate was the ninth. |
| **A report is found by its place in the output, never by its words.** | Every ThreadSanitizer report of a process begins with the same line, which carries only the process id. Found by that line, the report read was a race on a coverage counter that the parser had skipped for the signature, and the accesses were read from it, in three runs. |
| **A report placed by a stack counts only with the candidate on that stack, at any depth.** A fuzzing campaign keeps its own two calls, and looks for the harness's call a release ran under within the eight frames it was made with. | A driver is written for one claim, and the candidate's frame is what ties its report to that claim. A frame on the path or in the file alone placed the reports of drivers that called a function past the candidate directly, that linked a build without instrumentation, or that built an object field by field. With the four ties below, the rule refuses 2 judged candidate defects (a link to the plain build, where only an interceptor could report, and a member left NULL whose runs recorded no coverage, which its tie needs) and 3 that were none. Read at eight frames it refused one more, whose candidate was the ninth frame: there the place was right. A campaign's input aimed at no defect, and its rule was settled on stacks of eight frames in the tree: read whole, a harness frame past them would say who asked for a release where the rule could not tell, or that a use ran inside the release's own call where it saw none, and either would turn one of its refusals into a match. |
| **The function a corrected verdict names counts as the candidate's.** | When the verifier corrects a claim, its first evidence quote names the function the defect is in. 35 stored records were corrected to another function, and nine judged candidate defects were filed under the one the verifier had moved away from. |
| **(a) A fault in a direct caller, on a quoted line that uses what the candidate returned.** | A function that returns a wrong size (CWE-131, CWE-682) or a NULL (CWE-476) faults where its caller uses the value, never in itself. The line must be one the verifier quoted, and it must read the variable the caller assigned from an earlier call of the candidate. On the call's own line the arguments run before the candidate does, so a fault there (a NULL context handed to it) uses nothing that call returned, and the line counts only where it reads what an earlier call returned. Two judged records rest on it, both the candidate's defect, and both faulted on a later line of the caller. |
| **(b) A call through a null function pointer, at a line that calls the candidate.** | At program counter zero the frame-pointer unwinder drops the frame that made the call: frame 1 is that frame's caller, at the line that calls it. Asking the runtime for its slow unwinder (`fast_unwind_on_fatal=0`) does not bring it back, without the coverage shim and with it under the run's own options: on gcc 16's and clang 23's runtimes the slow unwinder cannot step out of address zero, returns two frames or fewer, and the runtime falls back to the frame pointers. clang's `-fsanitize=function`, which gcc lacks, faults in the caller first and so names it. One judged record rests on this tie. |
| **(c) An assertion raised outside the tree, with no frame of the project on its stack, only with valid coverage of the candidate's landmark lines in the same run.** | A library outside the tree checks its own consistency and fires in the driver's next call, where no stack can show the candidate. Coverage of the line the claim names is then the only tie. It rests on one dev record (libXi's, an early error exit that left a reply unread) and is to be judged again on held-out runs. |
| **(d) A null-pointer access tied by a member the candidate writes, only with valid coverage that it ran.** | A NULL left in a member (a failure ignored, CWE-252) is dereferenced by a later reader of the member. The link comes from the facts: a function on the stack reads a member, struct and field, that the candidate or a function it calls to depth two writes. A member can have many writers (a list's links had seven to eighteen), so the link alone also admits faults the candidate had no part in; coverage that the candidate ran is required as well. It rests on one judged record, libxml2's, whose stored runs recorded no coverage: the tie keeps no record of the census, which does not test it, and is to be judged again on held-out runs, whose coverage is written when a sanitizer ends the run. |
| **A leak is placed by a direct record's allocation stack, or by every record's where none is direct; a dropped reference only with valid coverage.** | A block nothing points at any more was lost where it was allocated or further up; an indirect block hangs on another leaked block. Read whole, the records kept the candidate defects whose allocation frame lay past the eighth frame. LeakSanitizer never names the code that dropped the last pointer, so coverage that the candidate ran and its release line did not is that tie. The release line is found by code: a landmark line that calls `free`, `realloc` or a function the API roles give a releasing role. A landmark is where the claim says its defect is, not a release: read as one, an early exit that did not run would credit with any direct leak, the driver's own among them, the very runs that did not take the claimed path. The tie rests on one judged record, libxml2's, which only main's judge accepts and whose landmark is the release call; that store predates the API roles, so its replay cannot tell that the call releases, and the tie keeps no record of the census: it is to be judged on held-out runs. As stored, it refuses 1 judged candidate defect, a leak that was the footprint of a write in a library built without instrumentation. Of the leaks only main's judge accepts, it refuses 2: a driver that cut its own report, and that dropped reference. |
| **A use after free or a double free is placed by its use, release or allocation stack; a stale pointer only with valid coverage.** | A pointer the candidate leaves stale is used after it returned, so its frame is on none of the three stacks. The link: a function on the use stack reads a member the candidate or a function it calls to depth two writes. Without coverage the link also admitted a use that the driver's own invalid call made. With coverage required it refuses four judged candidate defects as stored and one that only main's judge accepts, whose runs have no such coverage: coverage written on a sanitizer's death is to bring them back. A double free never takes the link: its second free's stack is itself a release, and a release reads each owning member it frees, so the link would hold for any function that writes that member, its constructor or a setter as much as a copy that shares the pointer, and could not tell which wrote it twice. Who may release a block twice is the interface's to say: the census's one judged double free was the driver's own release callback, run twice as the interface documents, and its runs have no coverage, so the exclusion changes nothing there. |
| **A race is placed by the candidate on either access stack of its own report.** | In the two judged races refused, both accesses sat on lines outside the candidate, one under another object's constructor: these were other defects. In two other races the candidate was three and four frames up both stacks, and they were its defect. The accesses must still lie in the candidate's function, its file or on its path. |
| **Valid coverage that says the candidate never ran refuses the run.** | Where coverage was valid it was right in 4 of the 5 judged records it contradicted, and the one it got wrong was filed under a function of another file. Coverage was wrong in three ways, which define validity: a link to the plain build (the dump holds the driver's counters alone), a promoted record's run made for another candidate, and a claim corrected to a function in another file. |
| **A file is the tree's file of its path, never of its name alone**: on a report's stacks, in a race's accesses and in the coverage dump, the longest file of the tree a path names, else the one it ends or that ends it at a directory boundary. A path in the coverage dump is read in the directory its unit was compiled in, which gcov records. A function of the candidate's name is the candidate only in its file. | Compared by the file's name, a fault in another file of the same name at a line of the candidate's range placed a report at the candidate, and that file's counters stood for the candidate's lines, in whichever order the dump listed them. Under the upstream check that is a defect credited to a fix it never touched: the fix moves the candidate's range through its hunks, a line the namesake's fault sits at falls outside it, and the same report reads as silenced. FFmpeg, 137 of the 269 cases of `bench/known.json`, has three `utils.c` and two `options.c`. The name alone had stood in for a path a build or `#line` could spell otherwise; a path that names no file of the tree still meets the candidate's where one ends the other. A build that compiles each unit in its own directory names its source by the name alone, and read as written such a path still stood for its namesakes: two `utils.c` each met either file, and an `xpath.c` compiled in a subdirectory was read as the file of that name at the top of the tree: its counters stood for that file's, and the subdirectory's own file read as never run. |
| **A SEGV on the zero page is no use after free**, for a driver's run as for a campaign's input. A campaign's input is held to more: such a SEGV counts there only for the pointer family. | AddressSanitizer reports a freed block's use as a use after free; a pointer read as NULL is another defect (CWE-476), and a temporal claim it matched was matched by a defect the claim's fix need not touch. For a driver's runs the campaign's rule is too strict: replayed on the six stored scans, it refuses two libxml2 records and no other, a claim of a NULL dereference that discovery filed under the spatial family and an out-of-bounds read of an array whose base was NULL, which the missing bound reaches all the same. Neither is a NULL dereference passing for another defect; the temporal rule refuses no stored record. |
| **A signal is promoted only from a frame of a compiled function in the file the frame names.** | A run that changed the sanitizer's stack format had a word of the format read as a function named `in`. A driver's frame had been matched by name to a program the build never compiles. |

Together, replayed on the six stores with each stored run's coverage dump
read again: of the 48 judged records, the rules refuse 7 that were the
candidate's defect as stored and 3 that only main's judge accepts, 2 that
were another defect and 6 that were none. None of the 201 records not judged
that main's judge accepts (174 as stored, 27 that only it accepts) changes.
Of the 25 judged records still accepted, 15 are the candidate's defect. The
other 10 are five timeouts, which the hang rules below refuse, and five records
the verifier had marked as reachable only by misuse of the interface, which the
intake leaves out of a fresh run.

### Where a hang is placed

A timeout had no frame and no place, and matched any candidate that predicted a
hang. The same census found 7 such records reproduced as stored (3.3% of the 215;
18 runs), cited by 6 advisories, 2 of them High. Five were no defect of the
project: a driver's own loop around a call that returns at once, a client still
waiting on a peer that held three of its six replies, the reproducer's own
`timeout 10`, which the Docker backend read as its 60-second limit because both
exit 124, a build run as the run command, and a driver blocked on its own
semaphore after calling internal functions. The other two were the candidate's
defect, and in neither did the stall show it: in one the evidence was the
library's return codes, and the stall would have come without the defect; the
other needs a control run that differs only by the defect's precondition. These
figures are dev data.

| Rule | Why |
|---|---|
| **A timeout counts as a hang only where a stack taken at the limit places it.** One with no stack is refused with the reason, never accepted unplaced. | No stored run has a stack, so on the stored evidence the rule refuses all 7, the two candidate defects with them. A timeout that matches unplaced is what a patch can never remove: every one of the five was the driver's or the environment's. |
| **Where stacks were taken, the stacks decide.** What code reads of the run's wait (a peer that still held replies, a build in the run command or a script it runs, the reproducer's own `timeout`) is the reason a timeout with no stack is refused, and is added to a refusal the stacks made. | Each says what was waited on and what to change, and with no stack they refuse 3 of the 5 alone. Read before the stacks, the peer's could overrule them: a target that spins on a crafted reply never asks for the next, so the peer still holds the rest of its script, the closing reply a driver routinely scripts among them, and a hang the stacks place would be refused as a wait. A client that does wait on its peer is refused by its stack, waiting in its receive; the one stored record the peer's reading refused has no stack. Exit status 124 is what `timeout` returns, so the Docker backend reads it as its own limit only when the wall clock agrees, as the host backend and the test double already did. |
| **The candidate on the stack of a thread that is running: one that gained at least half the processor time of the window between the stops (the gap, or the time between the stops as seen where that is longer), whatever call a stop caught it in, a spin lock aside.** A thread that gained less and waits in poll, select, read, recv, accept, a sleep, a condition variable, a semaphore, a join or a child, or in a system call, is waiting; one that gained less and waits on nothing ran there for part of the time at most, and is no running thread. | A waiting thread waits on something else: input, a timer, another thread, a peer. Both stored candidate defects stalled in a driver loop that waited in a poll or a sleep between calls. Whether a thread waits is the kernel's to say: a loop that writes each round, or reads at the end of its input, spends most of its time running, and caught at the last stop inside that call it read as waiting by the call's name alone. A spin lock burns its time blocked. An earlier rule counted a thread in no wait as running once it had gained any time at all, and so took a call of under a second, begun after the first stop or run in a thread the program kept from running, for one that never returns. |
| **For a deadlock or improper locking (CWE-833, CWE-667, CWE-764), a thread blocked acquiring a lock.** Elsewhere a lock counts only where the verifier quoted the line that took it. | There the blocked threads are the defect. For any other class, a thread blocked on a lock is waiting for the thread that holds it. |
| **One call of the driver's that did not end between two stops, made by the same frame where it was.** A call ends where it returns, or where the frame that made it makes it again by the same call instruction; a call at the limit is the one followed only where the frame that made it has the stack pointer and the resume address it had then (for a helper that went on by a jump, the frame whose call instruction made the call). A call inlined into the driver that was in no call of its own into the project at the first stop, or whose own such call ended between the stops, a stack with a frame of the driver's own code without line information on it, and a stack the debugger did not read to its end, are refused with what to change. | A driver that calls the target again and again, around a call that returns at once, is in the library most of the time, so one stack has the candidate on it: one of the five was a filter's receive called on an empty buffer in a loop with no wait. The first stop follows each of the driver's calls into the project to its return, so the second can tell one call that never returned from many that did. A driver can also bound each attempt with a timer and jump out of the call (`siglongjmp`), which no return shows, and call again from the same line: checked on the host, two stops then read as one call that never ended. A breakpoint on the call instruction the frame made the call by, for that frame (its thread and stack pointer), sees it make the call again; only that frame runs the instruction while the call runs. The first design watched the function's first instruction instead, which every entry runs: a loop that re-enters the function the driver called (a recursive walk over a cycle, a recursive-descent parser that never advances) stopped there at each round and gained 1 to 3 of 100 ticks of processor time, and once the processor-time rule refused a thread that gained less than half the window, those genuine hangs were refused; watched at the call, the same loop gains all of it. The jump can also land in another frame of the driver's function, a deeper one or one that a variable-length array moved, and the call made from there through the same line read as the call followed (checked on the host, a call of 0.4 s placed at a sixty-second limit): the stacks keep where each frame is, and the call at the limit must be made by the frame that was there. That holds only where the driver's frames are seen: a driver compiled without debugging information has none in the tree, and its calls read as each thread's own start, matched by thread and function alone (checked on the host, the timer-and-jump driver built without `-g` placed). Such a frame is known by the function the driver's sources define, wherever it is on the stack. The first rule looked only at frames outside the frames in the tree, with a list of the runtimes' names set aside: a callback built in a step of its own without the flags sits inside the candidate's frame, and its spin was placed as the library's hang (checked on the host and by three readers); and the list missed the names gdb prints, `asan_thread_start(void*)`, so every thread of a driver linked with clang's own AddressSanitizer runtime read as blind. A call the compiler inlined into the driver has no instruction that made it and no return (gdb 18.1 refuses to follow it, gdb 15.1 traps the loop at each round); where it makes a call of its own into the project's out-of-line code (a `static inline` interface over a function of the project's), that call is followed in its place, as gdb 15.1's breakpoint at the wrapper's resume address, which never fired, let the call-site watch alone do (checked: refusing every inlined call refused that hang under gdb 15.1, which an earlier version placed). One that makes none is refused, saying what to change. A helper of the driver's that ends in a sibling call made no call instruction (gdb shows it as a frame a jump went on from): its caller's is watched, where reading its own fell back to the entry watch, which refused a recursive walk behind it (checked on the host, 2 of 50 ticks). The helper's frame is keyed by the place of that caller: its own, the address after the jump and its callee's frame, is the same whichever line called it, and a timer-and-jump driver's retry from another line read as the call followed (checked by a reader on the host, a call 0.2 s old placed). Its return goes past it to the caller, and is followed there by a breakpoint for the caller's thread and stack pointer: gdb 15.1's own return breakpoint sits where the helper's frame would resume, the address after its jump, which the return never reaches (gdb 18 skips the helper's frame itself), so a driver that loops around calls of 0.7 s through such a helper was placed (checked by a reader against gdb 15.1's source); and so is a callback's whose hook ends in such a jump, past its own frame (gdb 15.1 never reported that return either, and a genuine project loop calling the hook was refused, checked by a reader). Every return is now followed by such a breakpoint of the script's own: gdb deletes its own return breakpoints of the other threads at any stop the program makes in one (checked on the host: a second thread's call of 0.7 s, after a stop in the first, never read as returned). A watch with nothing more to say, and a return once seen, is taken out in its own stop, as gdb takes out its own return breakpoint there, while the thread that hit it is stopped. One taken out from gdb's event loop while the program ran was now and then left in a shared object's code, with no error, and the next call raised it as the program's own SIGTRAP (a project's loop in a shared object around a callback, 3 to 7 runs in 10, checked by two readers; gdb took others out of the running program, so this is a race, not a rule). A return left in the code until the program's next stop held a loop that passed its address again before the call was made again: a project's loop that calls a hook now and then, whose return lands where every round joins, gained 55 of 200 ticks after its hook returned (199 with the return taken out at once, checked in the measurement image), and so would a comparator's return in the C library's sort. The frame's file is its function's own, which its symbol names, wherever that is the program's and the line table names another: clang at -O1 sinks a call several branches make into one with no line, which gdb reads as the line before it, of a C library header, or of the project's header whose inline helper came just before; the driver's main then read as no frame of the program's, or as the project's (checked on the host: a driver's loop around a 30 ms call placed, under the variant's own flags). A frame the compiler inlined keeps the line table's: its symbol names the file it was inlined into; and so does one that went on by a jump from inlined code, which gdb names after the inlined function (a project header's wrapper inlined into a driver helper whose call is the jump was read at the driver's file, its candidate off the stack, checked by a reader under gdb 15.1). Stacks are read past main: where the run's program is the project's own (a tool, a daemon the peer dials), its main is the main thread's outermost call of the project, and gdb refuses to follow a frame it reads as the outermost, so every such hang was refused (checked by a reader). And the script reads each stack 1024 frames deep, a stack deeper than that marked cut and placing nothing: it read 96, unmarked, and a recursion 120 deep lost the driver's frame, so a timer-and-jump driver's short call was placed and a genuine hang refused (checked on the host); walking a thousand frames takes gdb about 30 ms. A walk gdb ends by itself before the stack's end (a frame of no address, a memory error as its reason) is marked cut too: the outermost frame it read stood as the thread's start, and a routine of the project's that runs code on a stack of its own was followed to a return at address 0, which aborted the sampler. The first 1024 threads are read at each stop (reading 300 takes 67 ms, checked on the host), and those past them are counted: it read 64, uncounted, and a thread past them spinning in the candidate read as a run that ran out of time elsewhere. The first stop follows the first 256 calls it finds, and counts the rest, which the refusal they leave names: it stopped at 256 unsaid, which three hundred threads waiting in the project's code reach. Following a thousand took 1.6 s of the first stop and the second was seen 2.6 s late, a thousand breakpoints to take out and put back at each stop (checked on the host), which at a limit of 10 s leaves a running thread too little of the window to be placed anyway. |
| **Not inside a call of the driver's own code that did not end between the stops, nor one that does not return a moment after the limit, nor one both stops caught.** | Every other report the driver's own code raised is the driver's, and a hang is held to the same: a callback of the driver's that spins, or that blocks on the driver's own lock, keeps the candidate's call from returning and is the driver's loop. One stored record was that: a driver blocked on its own semaphore in its lock callback. The first stop follows each call the project makes into the driver's code too; a callback the library calls again and again, returning each time, is the library's loop and still counts. A callback that began after the first stop, or after an earlier call of it returned, followed by nothing, and spun from then on, was placed as the target's hang (checked on the host, a bounded library loop whose driver callback began to spin after the first stop): at the limit the callback running there is followed for a second, and the library's loop is the one whose call returns in it. A bounded library loop that a slow callback of the driver's kept running past the limit read the same way (checked on the host, a handler of 5 ms a call on 1,500 items): where the first stop caught the thread inside a callback under the same call too, the processor time between the stops is the driver's, and the run is refused. A genuine loop whose callback takes most of its time can be refused so as well; a slow callback caught at only one stop is still read as the library's loop. |
| **The timer's stop is a SIGSTOP the debugger sends, at the timer's times; every other signal reaches the program and stops nothing, but a SIGTRAP and a stop that would have held the program (a SIGSTOP the timer did not send, a job-control stop it neither catches nor ignores), at which the sampling stops.** | A job-control stop (SIGTSTP, SIGTTIN, SIGTTOU) is passed on, and gdb resumes the program from the stop it makes: checked on the host, a program that raised SIGTSTP and then spun was placed, where without the debugger it would have stood stopped. Whether the program takes the signal is the kernel's record of its dispositions; one it catches is passed on to its handler, as without the debugger. gdb's `handle` reads `noprint` as `nostop`, so a stop the script must see is set `stop print`. The timer once stopped the program with a SIGINT. Counted as the timer's, a program that interrupts itself twice (`kill`, `raise`) while it runs in the candidate read as stopped at its limit, checked on the host after under three seconds of a sixty-second limit. A SIGINT the program blocks waits for it, so a program that unblocked it when it chose chose when the first stop was seen, and a call of under a second read as a hang. A SIGSTOP can be neither blocked nor caught, and the kernel names who sent a signal: only one the debugger itself sent is the timer's, a SIGSTOP from any other process is not passed on, and a record of stops from a run shorter than the timer's first stop is no timeout. The first stop counts only where it was sent within a quarter of the gap (a second at most) of when it was due, which a timer held back by a paused debugger misses, and each only where it was seen after it was sent, the first within the same bound of when it was due: counted from the send, a timer held back to the edge of its bound and a stop then put off as long again read the first stacks twice that late (checked on the host, 1.8 s at the default limit). The stacks are read when a stop is seen, and a program can put that off with no wait the kernel will not interrupt: by starving the thread the kernel wakes to take a stop sent to the process, by pausing the debugger once the stop is taken while its other threads run on, or by sending itself a SIGSTOP that names the debugger as its sender while the timer's own is lost behind it. With the check off, each was measured to place a call of under a second as a hang. gdb sees the first stop late the first time it reads a large program's symbols: 0.23 s for 46 MB of debug information in one unit under gdb 15.1 on one CPU, 0.3 to 0.4 s for 4 MB in one unit under gdb 18.1 (the cost is the debugger's and the unit's shape, not the size alone), against the bound's second at the default limit; below a limit of 10 s the bound is a quarter second, and such a program's hang is refused there. |

How the stacks are taken was settled on the host (gcc 16, clang 23, gdb 18):

- **The sanitizer's own report at the limit** (`handle_abort=1` with `timeout -s ABRT`)
  was the cheapest, and failed three ways. With the coverage shim linked, as every
  reproducer with coverage is, the shim's own SIGABRT handler replaced
  AddressSanitizer's and no stack was printed (a run now leaves that signal to the
  runtime alone, as above). Without it, AddressSanitizer prints
  the one thread that takes the signal, the main thread: a worker spinning in the
  candidate while main sat in `pthread_join` read as waiting. One report is one
  stop, which cannot tell a driver's loop from a call that never returns.
- **gdb, with the program as its child,** gives every thread's stack, two stops and
  a breakpoint at each call's return. It needs no permission to attach, which
  Yama, as many distributions set it, refuses to any process that is not the
  program's ancestor. gdb's own output goes to a log, the program's where the
  run's goes. The timer is a thread of the script inside gdb's Python, which
  runs while gdb waits on the program (checked on gdb 18 on the host and 15.1 in
  the default image; gdb before 10 holds Python's lock through `continue`, which a
  probe finds, and the program then runs unsampled, with the reason), and stops it
  with a SIGSTOP. A SIGTRAP the program raises is not handed on: gdb keeps that
  signal for its breakpoints (passed on by its signal settings, it ended a program
  that handles it) and reports the program's own as a stop of no signal and no
  breakpoint, which the script counts, and it stops following the program there; the
  execution showed nothing either way. Counted only as a signal stop, which gdb
  never makes of it, the trap was swallowed and the program ran on past it: a
  program that died of it at once without the debugger read as a hang, and an
  observed run as followed to its end. The first design's timer, a
  shell loop beside gdb, sent a SIGINT, which a program can block, from a process
  the program could kill.
- **`/proc`** gives each thread's processor time and the system call it is in. The
  script reads both at each stop: the kernel's word on whether a thread was
  running.

What the choice costs: a sampled run must be the program and plain arguments;
LeakSanitizer cannot run under a tracer, so a sampled run looks for no leak; and
the program is killed at the limit, as a timeout always killed it, or a second
past it where a callback of the driver's was still running there, with no
coverage. Ending it with SIGABRT, so that the shim writes its counters, was tried
while the shim's own handler took the signal: under ThreadSanitizer its dump is a
signal-unsafe call, which ThreadSanitizer reports as a finding, and the process
then stalled. The seven
stored clusters are to be made again with stacks, and the rule judged again on
held-out runs.

### What a run's output goes through

A run is judged on what its program printed, and the harness reads that whole.
A run command could pass the output through another command first: the same
census found 52 stored matched runs, in 28 records, that filtered it through
`grep`, `head` or `tail`, and one judged candidate defect, a leak on an
allocation-failure path, could not be placed because its run had cut the leak
report short. These figures are dev data.

| Rule | Why |
|---|---|
| **The errors of a program the run starts, where its report goes, go to the run's own output, or to `/dev/null`**: never into a pipe, a command or process substitution, `tee`, or a file that another command of the run then reads. Its standard output may feed another program of the run, through a pipe that ends in one or a file, but never a pipe that ends in a tool. | A filter that cuts can leave a report short of the frame that places it, or of its free and allocation stacks; one that rewrites (`sed s/f/candidate/`) can rename frames to the candidate's; and a pipe makes the run's exit status the filter's, so a program that aborted reads as one that exited 0. `/dev/null` only hides a report, which the judge then does not match: it can make none. The harness reads the output whole and shows the agent the report, so a run gives up nothing by leaving it alone. A sanitizer and the C library's assertion write to standard error, and the harness sets their options, so a generator the reproducer compiled can hand the target its input as a script in another language could, and the run's status stays a program's. |
| **A program is named by its path**: a file of the tree or the reproducer's, an output the build names with `-o`, or one a variable holds. A bare name is a tool of the system, and a word that starts the command after it (a time bound, a CPU or memory placement, a limit, a personality, a tracer, a debugger, the dynamic loader) is read past. | A command word with a slash runs that file, and a bare one is looked up on `PATH`, where the build installs nothing. What a pipe feeds a program (`printf … \| ./r`) is its input, which a run needs. Pinning a CPU and turning off address randomization are ordinary in race and hang reproducers, and read as the command those words made the program's pipe invisible; the hang sampler, which starts only a program, reads the same list. |
| **The run is read as a shell reads it**, with the reproducer's shell scripts it runs. | A filter sat inside `sh -c '…'` text, a loop or a script the run hands to a shell as often as in the command itself, and the order of redirections decides which stream a pipe takes (`2>&1 >/dev/null \|` hands it the errors). A loop is read twice, so a file one round writes and the next reads counts. A compound command's input redirection (`while read l; do …; done < F`) is read by every command inside it. A text nested deeper than the reading goes is refused, not passed. |

Replayed with no model over the census's 797 stored matched runs, each with its
record's final files: the run screen as it stood refused 375, the same runs as
the census's own replay of it, and the new rule refuses 62, of which 43 were
refused already for setting the runtimes' options. It refuses 19 more, all of
them pipes, in 11 records; 8 of the 19 are stored matches, and 11 match only
under today's judge. In 12 of the 19 the filter changed what was recorded:
three `grep` runs dropped lines of that leak report, `head -40` cut two
use-after-free reports before their summary, a `sed` rewrote the frames of a
race, and six `head -30` runs ended inside the shadow-byte dump that follows a
summary. Eighteen recorded exit status 0, the filter's, for a program that had
reported or aborted; the nineteenth recorded the 66 its own script wrote. The
rule reads only what the run and its scripts say: a program another tool
starts (`find -exec`, a debugger), and a file a program opens and writes
itself, are not followed, as elsewhere in the screen, and the judge's evidence
holds the line there.

### What a promoted signal carries

A signal the target raised that the run was not judged on is promoted to a
candidate of its own, with a verdict by execution. That verdict carried none
of what the verdict of the candidate being reproduced says of how its defect
is reached, though the signal came from the same reproducer's approach. Of the
47 promoted records the census found reproduced as stored, 12 were raised while
reproducing a candidate the verifier had marked as reachable only by misusing
the interface (1 libexpat, 7 libxml2, 1 curl, 3 zlib), and each was filed
without that mark. The readers judged one of them: the representative's own
race, made by two driver threads that shared one document, which the
representative's verdict calls a misuse; no defect of the project. These
figures are dev data.

| Rule | Why |
|---|---|
| **A promoted candidate carries, from the verdict of the candidate whose reproducer raised its signal, the misuse of the interface: a reason it is a bug.** | The signal was reached by the same driver and its calls, and a driver that misuses the interface is a reason its signal is a bug whatever input could do. |
| **Not the documentation the misuse was quoted from, and not that defect's failing environment or configuration. Its failing environment is its own run's**, read from the files that run built and ran. | A quoted rule governs the call that breaks it, and the signal need not come from that call: one raised in a setup call before the misuse, or in code the misuse does not touch, would be made documented behaviour and go unreported. A failing environment and a configuration are that defect's trigger, not the signal's: a signal raised before the driver armed its injection would be marked all the same. Its own run says what it injected, as any record's does. |
| **Who decides its trigger stays unknown**, and what the verdict says of the defect itself (the policy, the predicted report, whether input reaches it) is not carried. A rejected verdict carries nothing. | The promoted signal is another defect, and nobody asked who can cause it, so the report layer reads the misuse beside the unknown trigger. Layer 4's intake never takes a promoted candidate in, whatever it carries: its record stands. |

On the census only the misuse could be carried, and that is the case the
readers judged: the verdicts that quote a rule, name a failing environment or
a configuration are libXi's, whose six promoted records were raised under
verdicts with none of them.

## Layer 5 · Patch

Of patches that pass build, PoC and the existing tests, 42% fail tests
derived from the PoC: 54% of those fix the right place wrongly and 41%
suppress the symptom at the crash site (PVBench). The accurate AIxCC
patchers analyse the root cause first and refuse hang caps (SoK).

- **Seven criteria, not four.** A regression test that fails before and
  passes after, and landmark reachability after the patch, are added to
  applies, builds, mitigated and suite-green. A path made dead is not a
  fix.
- **A separate root-cause analysis** names the creation and
  manifestation sites as real functions and must justify a fix away from
  the creation site. It can ask who writes a field the faulting code
  trusted: the better fixes are made at the producer of a bad length,
  which is not on the crash stack (Kumushi).
- **Hard refusals by code, judgement by the model.** Deleted asserts and
  guards, removed error paths, hang caps and out-of-scope files are
  refused before any model sees the diff. The judge can only reject: on
  zlib it rejected a fix that changed a documented return value although
  every code criterion passed.
- **Test conventions are their own study, checked against the tree.**
  One agent for style, contracts, history and tests returned a run
  command nobody had executed: on libxml2 all 67 regression tests were
  standalone drivers in a directory the project does not have. A
  dedicated agent records every suite, and code refuses a path the tree
  lacks. A maintainer can merge a test written in their suite; a
  standalone driver is only evidence.
- **The project's test command decides the regression test.** A
  free-form command lets a one-line `cc` satisfy the criterion. With a
  suite that passes unpatched, a failure after adding the test is that
  test's. The standalone fallback opens only after a suite attempt did
  not detect the defect: a race can be beyond a suite, but the fallback
  cannot be taken without trying.
- **The project's documents and its lint, not inferred style.** A
  maintainer reviews against the written style guide and the project's
  own checker. A rule is recorded only with a quoted passage and a lint
  command only after it caught a planted violation, so neither can be
  invented. The lint is compared with its result on the unpatched tree,
  because some projects do not pass their own. Pages outside the tree
  are opt-in and limited to what the project links: a free web search is
  an injectable input.

| Decision | Why |
|---|---|
| **The agent reads a digest of the sanitizer report, and each iteration carries the last diff and its failures.** | Addresses and runtime frames differ on every run and push the allocation and release stacks out of the prompt. Both are measured to matter (PatchAgent). |
| **The suite runs against the build the patch was compiled into**, under the sanitizers, with a baseline per variant. | The test command named the plain build directory, so the criterion checked binaries built before the patch. |
| **A patch may add tests, never alter the project's own.** | An agent whose fix breaks a neighbouring test could rewrite that test and pass. A fix that changes documented output is refused with it, on purpose: that is the maintainer's call. |
| **Build files open only to register a new test file.** | A build file is also where a flag such as `NDEBUG` would silence a reproducer. |
| **A passing validation goes to the judge whether or not the agent submitted it**, and with the judge on, a patch it never reviewed is not accepted. After the model or the scan's token budget stopped the agent, the judge is not asked, and the patch is made again on resume; the cluster's own cap binds the agent alone, and the judge still reviews what it left. | Submitting is the agent saying it is done, not a check. A validation that passed at an iteration's last step, or before a text reply, was recorded as accepted with no judge, and a rejection of the same edits in an earlier iteration was lost. Asked right after the model stopped answering, the judge failed too and abstained, which passed the patch unreviewed under a rationale saying it had been reviewed; asked after the scan's budget ran out, it spends past the budget. The cluster's cap is another matter: the judge's call is not under it, and a cluster that reached it before submitting, made again on every resume, would spend the cap each time and never be decided. |
| **A replay on the patched tree is judged on the lines the patch left the candidate's ties at; the path criterion keeps the scanned tree's landmark lines.** | Several ties place a report by its line number: a caller's use of what the candidate returned, the line that calls it under a null call, a quoted lock line, the landmark line coverage must show ran. A patch to the candidate itself writes lines above its callers, and judged at the old numbers the same fault in the caller read as a further signal in a function the patch did not touch, so a patch that left the defect passed as one that removed it. The upstream check already moved those lines through a fix. The landmark lines of the path criterion stay the scanned tree's: moved, a check the patch inserts just before the faulty line would read as that line no longer running, and refuse a common correct patch. One dump answers both. |
| **A further signal in a function the patch did not touch is a candidate, not a failure.** | Four libxml2 patches were refused because fixing one out-of-memory check let the reproducer reach the next. |
| **A leak on the patched tree is placed by who lost the block.** It is the patch's when a block nothing points at any more was allocated while the patched code ran, whichever helper allocated it. | The frame that allocated a block says little: a patch whose early return dropped what a helper had allocated passed, because the helper was not the patch's; and a patch was counted against for blocks its function hung on a handle the driver never released, because the driver's own allocator was the innermost frame. LeakSanitizer already tells the two apart: the first is a direct leak, the second indirect. Two shapes have no such record: a cycle the patch left behind is all indirect, and a free the patch deleted leaks a block allocated wherever its member was written, so a cycle counts when every block was allocated under the patch, and a release taken away counts for the blocks it would have freed. An early return before a release that stays, or an overwritten last pointer, still goes by the direct rule alone. Deleting the second free of a double free is no exception, though on the reproduction's path that call freed a block already freed: the line runs for every object its function is given, and for the others it freed what nothing else frees. The report says where a block was freed twice, not that the line ran only then, and exempting the line let the leak of every other object's member through as the driver's. Clearing the pointer after the first free takes nothing away and passes; a deletion that in fact freed nothing more is charged with whatever the driver leaked under a writer of the member. Where a block is tied by the line its frame stands on, that line is read back to the scanned tree first: the facts number the tree as scanned, the frames the tree as patched, and a hunk above the setter moved the line off its touch, so the patch's own leak passed. A release rewritten as another release of the same pointer, a cast, a comment or string that names one, and a call over two lines were all read as releases taken away. A free is put back only by a call that frees the pointer, so the patch layer is given each releasing function's role: one that clears frees what its argument owns and leaves the argument valid, and a free rewritten as such a call read as nothing taken away while the object it freed leaked. |
| **What a patch changed is its changed lines, not its hunks.** | A hunk carries three lines of context each way, which is enough to take in the one-line function above. |
| **Each sanitizer variant keeps its validated commands.** | Thread-sanitizer clusters rebuilt the plain tree and their reproducers never saw the patch. |
| **A reproducer is linked as Layer 4 linked it**: the coverage shim only where the image has coverage and the shim compiles. | The shim names a symbol only the coverage runtime defines. Linked into every reproducer, it left an image kept without coverage with no reproducer that built: no patch could be validated, and the upstream check could silence nothing. |
| **Only the coverage dump says the defect's lines ran.** | A signal's frame in the function was read as its landmark lines running, so a run on an image without coverage that ended on another report in that function counted as silenced by the fix. |
| **The flags reach the compiler wherever the build sets them.** They go into the environment and into the `CFLAGS=…` and `-DCMAKE_C_FLAGS=…` arguments that would take its place, a recorded variant's as well as a derived one's, in a build command as in a configure one, and a variant without coverage notes is repaired before it is used. The profile records the flags each image was made for, and that record decides its reuse. | A build agent declared an autotools variant as `configure CFLAGS='-g -O0 -fsanitize=…'`. The coverage flag travelled in the environment, which that argument overrides: the variant had the sanitizer and no coverage, and none of the libXi scan's 59 clusters (held out then, dev data for reproduction since) knew what its runs reached. The same argument with the flags in it gives 115 coverage notes. CMake ignores the environment's flags once `-DCMAKE_C_FLAGS` is given, so a recorded variant rebuilt with a new flag in its environment alone stayed without it; and an image kept from a repair's proposal without coverage, judged by its commands, was rebuilt and repaired on every scan. A repair's plan needs only build commands, so a CMake configure may sit among them: with the flags written into configure commands alone, its argument kept the old flags while the image was recorded as made for the new. |
| **The alignment check is the one a run goes past.** Every other check of the address and undefined build ends the run where it fires; a misaligned access is reported, the run goes on, and the report that ended it is the run's, with the misaligned accesses kept beside it. A run that matches on one is recorded with that access's own report, and the report it ended on is promoted; one that only went past them is repeated and observed as a silent run is, and when the state observed holds, the access it went past is promoted. On a patched tree every access the run showed is read. | Code that reads a wire format through cast pointers misaligns on every message. An aborting check stopped the run before the defect it was after: 20 runs of the libXi scan (held out then, dev data for reproduction since) ended on a misaligned load, and none of them could show the overflow it was written for. Turned off, the check would lose the defects that are misaligned accesses (2 of libxml2's 94 matched reproductions). A run that goes on is not done where the access was: stopping its repetition or its observation there would do again what the aborting check did. Recorded by the state alone, such a run dropped the access, which was promoted as a signal of its own while the check still ended the run. On a patched tree only the first access was read: a patch's own access after one it did not write, or before a further signal that ended the run, was waved through. |
| **Semantics are mined once per tree, at Layer 5 start.** | The orchestrator is sequential and nothing earlier consumes them. |
| **The regression test is required when the test conventions are known**, best-effort otherwise, with the status in the record. | A requirement the project gives no way to meet would lose correct fixes. |
| **Unreproduced clusters are skipped; edits stay in inventory sources and tests; nothing is applied to the checkout.** | A patch without a reproducer has no oracle, and applying a diff is the operator's act. |
| **Exit codes 126 and 127 mean "could not run", never mitigation, and a run that did not end on its own is no silence.** An execution no report ended whose own `timeout` ended it (exit status 124 before the harness's limit), that a signal no report names and no fault raises ended (128 + the signal), or that left no exit status, is recorded so (`unfinished`), and the patch layer and the upstream check read it as a run that could not be made. No exit status is no crash, whatever the output says: nothing says what ended the process. The host backend reports a signal's death as a shell does, 128 + the signal. | A run with an empty build command read "not found" as "no signal" and accepted vacuously. Once exit status 124 counted as the harness's own limit only where the wall clock agreed, a reproducer that bounds itself (11 of the 39 that fire in the check of the libXi scan, which held out then and is dev data for reproduction since, by a `timeout` in their run or an `alarm`) and blocks until its bound with a fix in read as silenced by that fix, and so did one the container's memory limit killed: the same hang was could not run where it reached the harness's limit. A run that left no exit status was read as a crash of no known signal, which no rule places: it ended its execution as a report does, so nothing recorded it as unfinished, and the check read it as silenced. |
| **Reproducers are replayed on the unpatched tree first**, and the agent is shown the compiler's output. One that does not fire there is left out of the patch work, and a cluster with none that fires is not patched. | Four stored curl drivers no longer compiled (a glob in a recorded command had closed the header comment, which code now prevents); the agent was told only that they could not run. A reproducer silent before any patch is silent after every patch: where the suite runs only on the plain build, its directory stays in the patch layer's containers, and a reproducer that finds its library by search (as three of the libXi scan's records do) links the uninstrumented one there; with it, a change of a comment passed every check of code and only the judge stood between it and acceptance. |
| **Every container of a cluster's patch work is laid out as the reproduction's was**: the plain build's own directory dropped unless the suite runs only on the plain build, which then needs it, and each reproducer replayed alone from an emptied directory, on the unpatched tree first as after a patch. The suite's baseline and the lint's are measured in the layout they are held in. | The upstream check was fixed for both and the patch layer was not: in the held-out libXi scan the patches of four clusters whose reproducers had found the uninstrumented library with `find` applied and compiled, and none could be accepted, since no patch reaches a library the sanitized build does not rebuild. With every record of a cluster in one directory, a record whose build makes nothing runs the binary a sibling built, and reads as that binary does. A replay on the unpatched tree read one way and the validation's another would spend every iteration on a cluster no patch could pass. Moving the plain build aside would not do: two of those four reproducers searched the whole filesystem for it. A baseline measured in another layout than the one a patch is held in decides nothing: a lint that reads the plain build (its directory, the compile database Layer 1 writes there) would catch its probe where the directory is and fail on every patched tree, where it is not, so no patch of the variant could be accepted; measured where it is held, it is left out. |
| **The sanitizer's whole report travels with the reproduction.** | A race cannot be fixed from one stack. |
| **The lint is looked for in the CI configuration too.** | 32 accepted curl patches passed 1,776 tests; one carried a test the project's own style checker rejects, and a second linter is mentioned only by CI. |
| **In a project's own tests its name is not a denied word.** | A curl test case was refused for containing "curl", which the reproducer screen lists as a network tool. |

## Layer 6 · Report

What maintainers received from Aisle was a root-cause analysis and a
limited sanitizer-based reproducer, read by a person before it was sent.
Duplicate submissions cost the most triage effort (SoK).

- **Assembled by code, prose by the model.** Only the Description is
  written by a model. Severity, evidence level, identity, timeline,
  proof of concept and remediation are computed from the records, and
  every attached file is a copy of an artifact.
- **A facts screen on the prose.** Function names must exist in the
  facts or the record, the signal named must be the one observed, and
  capability or severity claims are refused; one retry, then a
  code-written description. The screen knows the record's own
  identifiers and matches capability terms on word boundaries, or it
  would refuse honest descriptions.
- **Severity by code, no CVSS.** Nothing in the pipeline establishes
  exploitability, so the rating is a triage rating with the computation
  shown. Critical needs a person. An injected allocation failure steps
  the rating down once: twelve of libxml2's thirty-one findings were
  out-of-memory-path defects the signal alone ranked HIGH.
- **Vulnerability or bug is decided by code, and said first.** A report
  rated HIGH for a crash the caller has to cause costs the next report
  its reading. What makes a defect a bug in a maintainer's eyes is on
  record by then: who decides the trigger, an injected allocation
  failure, how the reproducer reaches the defect, the kind of signal,
  the project's policy by quote. A report is a vulnerability only when
  none of them says otherwise, and a bug is never rated above Medium. A
  bug report is not embargoed and may not call itself a vulnerability:
  it goes to the project as a fix.

| Decision | Why |
|---|---|
| **An advisory layout inspired by AISLE's**: one Description block with metadata around it. Nothing in a report names AISLE. | It is short, and what reviewers are used to. |
| **The fallback text is screened too**: sentences that claim a signal other than the one observed are removed by code. | It was written before anything ran and guessed at outcomes; one report had to be retitled by hand to take out a double free the reproduction had not shown. |
| **Text for a reader is clipped on a sentence, without a marker.** | A "[truncated: N more chars]" marker meant for a model's context went into six advisories. |
| **Duplicate hints always local, upstream opt-in.** CHANGELOG, NEWS and the reflog are only read; GitHub issues and NVD are queried only with `report.check_upstream`. | That query is the one place the pipeline would send the internet anything derived from a finding. Fetching guideline pages sends only URLs the project itself published. |
| **Full reports only for reproduced clusters.** Confirmed but unreproduced candidates are listed in the index as unverified. | An advisory without a reproducer asks the maintainer to do the proving. |
| **Only an accepted patch is shipped.** A patch that did not pass validation is named in the Remediation section with why; its diff, tests and validation log stay in the store, and `report.json` records it without its diff. | A maintainer reads any patch beside an advisory as the proposed fix, whatever the text around it says. libexpat's maintainer received three marked "for reference only": one did not compile, used a type the tree never had and registered its test wrongly, and the other two had never been validated, and the answer was that the patch "does not work on multiple levels". An accepted patch has built in the project's validated configuration, its tests with it. |
| **Documented behaviour gets no advisory, whatever reproduced it.** A representative whose trigger breaks a rule the documentation states is listed in the index as documented behaviour, with the signal where a reproduction showed it, and its record counts no other member of its cluster as reproduced. | The library worked as documented, and the rule the verifier quoted is what a maintainer would answer. Reproduction never takes such a candidate in, but a record made before the verdict quoted the rule, or a signal promoted from such a reproduction, was written up all the same. A record of documented behaviour shows the library working as documented, so it reproduces no other call site's defect. On the census the rule changes no advisory: 49 of its 125 rest on a verdict that marks a misuse, none of them with a rule quoted (those verdicts predate the quotes), and a misuse with no rule against it is still reported, as a bug a step lower. libXi's nine verdicts that quote one were never reproduced. These figures are dev data. |

## Publishing

| Decision | Why |
|---|---|
| **A command, not a layer.** Everything is prepared locally and pushed only on `--push` and a yes. | A scan must never end by pushing. Forking, pushing and what is said to a maintainer are the operator's acts. |
| **Settings in the configuration, intent on the command line.** | Where the fork is and what is withheld are stable; whether to push is decided each time and has no configuration key. |
| **Drafts, not submissions**, with the project's own rules listed beside them. Drafts carry the problem, the change, what was observed and what was tested; commit bodies are bounded by code. | Projects differ on where a finding goes, and often require a report in the reporter's own words with AI use disclosed. A maintainer should hear from a person. |
| **Withholding by severity.** HIGH and above stay off any remote by default. | A fix branch on a public fork is a public description of the defect. |
| **The forge's client makes the fork.** | `gh` and `glab` already hold the operator's login, so nGnomes never reads a token. |
| **Host git, by code**: fixed invocations in a clone under the data directory. No agent runs them and no model text is executed. | Pushing needs credentials that live on the host, so this is the one place commands run outside the sandbox. |
| **File names are reserved across a scan's patches**; a colliding number is replaced by code and only the rename re-checked. | Sixteen new test files in the curl scan were claimed by more than one accepted patch. Having the agent re-type an accepted patch once lost a fix that had passed. |

## Observability and the terminal UI

| Decision | Why |
|---|---|
| **The event stream came first, the screen second.** The UI consumes the same stream as `--verbose`; the plain CLI stays first-class. | The gap was not a missing UI: the pipeline did not narrate itself. |
| **Full model I/O stored by default**, compressed and content-addressed, under a size cap. Redaction cannot be turned off. | It is exactly what the model saw, at about a quarter of a byte per prompt token. |
| **Guidance is concurrent by default, pause when wanted.** A note reaches an agent at its next model turn; a pause holds every agent and spends nothing. | Stopping at layer boundaries for review would have made a 48-minute scan a day-long one. |
| **Guidance informs, never decides.** No API lets a note change a code-decided outcome, and every note is an event. | The provenance of any influence stays visible in the transcripts and the advisory. |
| **Replay rebuilds state from the stream**; inspect and watch execute nothing. | Every view shows the scan as it was at that point, rebuilt in under a millisecond. |

## Deferred and open

| Not built | Where it stands |
|---|---|
| **MongoDB** behind the `Store` trait | The file store serves one operator. |
| **CodeQL and Semgrep adapters** | The static signals and the verifier cover the need. LLM filters over their alerts ([BugLens](https://arxiv.org/abs/2504.11711), [LLM4PFA](https://arxiv.org/abs/2506.10322)) need those adapters, and Evident's rerun shows what a model-only filter costs in missed bugs. |
| **A test baseline after a subset build** | Such a project has none, which leaves Layer 5 without its regression comparison. The patch container should build the test targets first. |
| **Minimum viable build reduction** | Compiling only the translation units one reproducer needs, and linking a harness, needs Layer 2's graph and a concrete candidate. |
| **More than one build configuration per scan** | A defect in a backend the build excludes is not hunted. |
| **Fuzzing beyond reproduction** | libFuzzer's fork mode and going on past a crash; filing what a campaign met elsewhere, even as points for a later scan's verifier; corpora kept across scans; an automatic campaign on a harness the project ships before the agent starts; observing a campaign's finds for a state. |
| **Fuzzing for more classes** | The input family, predicted hangs, assertions, races and uninitialised reads, leaks and the resource classes other than unbounded recursion, logic and property harnesses, defects the caller or a failing environment triggers; campaigns under MemorySanitizer or ThreadSanitizer; the C++-only UndefinedBehaviorSanitizer checks. |
| **Fuzzing a build that will not take clang** | Compiling the project's sources with the harness by hand would compile the project with flags the agent chose; it needs the compile database's per-file flags to keep the program as built. A gcc engine (AFL++'s plugin) is the other way. |
| **Tuning campaigns** | Value profiles, entropic schedules and options the agent supplies. |

| Open | What is missing |
|---|---|
| **Depth where it pays** | Investigations take a fixed number of targets ranked by counts from the facts: on curl's stored scan more than 800 targets, 400 of them decisions that mostly tie. What the per-function passes raised does not yet choose targets, and which kind of question finds most on a given tree is not learned during a scan. |
| **The trigger settled by code** | Who decides a trigger is a model's judgement three times over. Taint from untrusted entry points through call arguments would let code say so; the facts hold calls by name and touches by field, not arguments. |
| **Relationships not yet mapped** | Which check guards a sink and which callers reach it unguarded; functions that implement one interface and should enforce the same rules; a setting kept in another structure than the one a comparison reads. |
| **Rules the tree does not link to** | They stay unread, and a logic point that rests on one stays plausible. |
| **Defects with no signal, no rule and no observable state** | A pointer formed out of bounds and never dereferenced is one. The bench keeps it as a recorded miss. |
| **Variants of what reproduction proved** | A reproduced cluster is a stronger pattern than a confirmed point; using it needs a discovery pass after reproduction. |
| **Recall measured during a scan** | Known-true points from the project's own fixes, slipped into the verifier's queue unlabelled, would give each scan its own recall and a check on the verifier. |

| Read and not adopted | Why not, for now |
|---|---|
| Path conditions that must agree across functions ([RepoAudit](https://arxiv.org/abs/2501.18160)) | Nothing measured here shows confirmations failing on infeasible paths. The wrong ones were about who decides the trigger, which the reproducer's source exposes. |
| Rules placed through the semantic index, and only MUST-level rules confirming ([RFCAudit](https://arxiv.org/abs/2506.00714): precision 81.9% with the index, 51.4% without) | It costs a model walk per rule, and whether placement is what loses rule-governed defects here has not been measured. |
| Recent changes as a lens ([Sashiko](https://lwn.net/Articles/1073583/) found 53% of 1,000 kernel bugs that human review had missed) | It fits, since Layer 3 already reads git, but it asks another question and needs a bench of the commits that introduced defects. |
| A sound analyser behind each dismissal (Evident's Frama-C harness) | New abstract-interpretation infrastructure per target. |
| Assumptions planted as assertions ([Code-Augur](https://arxiv.org/abs/2606.18619)) | Its strength comes from a fuzzer trying to break them; a test suite alone falsifies far less. |
| A second model for the second look ([MDASH](https://www.microsoft.com/en-us/security/blog/2026/05/12/defense-at-ai-speed-microsofts-new-multi-model-agentic-security-system-tops-leading-industry-benchmark/)) | The provider interface allows it; the evidence is a vendor post without an ablation. |
| Debate rounds and majority votes on verdicts | Measured no better or worse (KNighter, VulTrial). |
