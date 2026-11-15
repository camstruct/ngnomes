//! Prompt text for Layer 3. Suspicious points use control-flow landmarks,
//! never line numbers (FuzzingBrain V2: models hallucinate line numbers).

use ngnomes_core::domain::CweFamily;

pub const POINT_SCHEMA: &str = r#"{"families": ["which of spatial|temporal|pointer|integer|concurrency|input|resource|arithmetic|logic plausibly apply to this function"],
 "points": [{"title": "short, specific",
             "family": "spatial|temporal|pointer|integer|concurrency|input|resource|arithmetic|logic",
             "cwe": "CWE-nnn",
             "landmarks": "WHERE, as control-flow landmarks: 'in the else branch after X(), the memcpy into p->buf …' — never line numbers",
             "description": "the defect: what is written/read/freed/raced, what is missing, why existing checks do not cover it",
             "expected_signal": "asan|ubsan|tsan|msan|assertion|crash|hang",
             "severity": "info|low|medium|high|critical",
             "score": 0.0,
             "trigger_scaffold": "the call/state sequence from an entry point that reaches this state: which API calls in which order, flags, object relationships",
             "trigger_conditions": ["concrete values/boundaries/timing believed necessary (hypotheses for later testing)"]}]}"#;

/// What the logic class is, for the generalist's checklist.
const LOGIC_CLASS: &str = " logic — ONLY where this function takes or feeds a security decision (verifying a peer, a certificate, a key, a credential or a signature; deciding what may be reused, cached, sent, stored or followed across a trust boundary; enforcing a scope such as a domain, a path or an origin) and that decision does not hold: a check one path skips, a reuse or cache key that ignores what the decision depends on, input parsed two ways, a stated rule not enforced (expected_signal: assertion; say in the description which rule should hold). An ordinary functional bug (a swallowed error, a stalled state machine, stale state, a wrong return code) is NOT this class: file it under the class of its consequence or leave it out.";

pub fn generalist_system(logic: bool) -> String {
    format!(
        "You are a vulnerability hunter screening ONE C/C++ function. Be HIGH RECALL: report every suspicious location as a structured point, treating it as a real bug; a dedicated verifier will filter false positives later, and a missed bug is far more expensive than a wrong point. Be sanitizer-aware: say which signal (ASan, UBSan, TSan, MSan, assertion, crash, hang) a reproducer would produce.\n\
         Check all of these classes: spatial — {spatial}; temporal — {temporal}; pointer — {pointer}; integer — {integer}; concurrency — {concurrency}; input — {input}; resource — {resource}; arithmetic — {arith}.{logic}\n\
         Use the static facts and the annotations you are given; name parameters, fields and callees precisely. Describe locations with control-flow landmarks, never line numbers. If nothing is suspicious, return an empty points list — do not invent.\n\
         Answer with ONE JSON object: {schema}",
        spatial = CweFamily::Spatial.cwes(),
        temporal = CweFamily::Temporal.cwes(),
        pointer = CweFamily::Pointer.cwes(),
        integer = CweFamily::Integer.cwes(),
        concurrency = CweFamily::Concurrency.cwes(),
        input = CweFamily::Input.cwes(),
        resource = CweFamily::Resource.cwes(),
        arith = CweFamily::Arithmetic.cwes(),
        logic = if logic { LOGIC_CLASS } else { "" },
        schema = POINT_SCHEMA
    )
}

/// Family-specific guidance: how defects of the family come about and
/// where they hide, stated as causes. No line describes a particular bug
/// of a particular project: a prompt that lists past findings finds those
/// again and little else.
pub fn specialist_system(family: CweFamily) -> String {
    let (focus, examples) = match family {
        CweFamily::Spatial => (
            "out-of-bounds reads and writes, overflows of fixed-size and heap buffers, off-by-one",
            "Causes: a length, count or index that comes from input or from another function, used against a buffer whose size was fixed somewhere else; a bound that is off by one (`<=` for `<`, a terminator or header not counted, the last element); the size of the wrong thing (a pointer, an element, the source instead of the destination); an index or pointer used before the check that bounds it; a loop that can consume more than one element per step (an escape, a multi-unit sequence, a length prefix) and tests the end once per step; a copy or formatting call that does not terminate or does not report truncation; a negative or wrapped value reaching a size parameter.\nHiding places: a check in the caller that the callee trusts again, or the reverse; a check on a different variable than the one used; two passes over the same data that walk it differently, the second trusting what the first validated; a bound that holds on the main path and not on an error, retry or continuation path.",
        ),
        CweFamily::Temporal => (
            "use-after-free, double free, invalid free, use of uninitialised memory",
            "Causes: a release followed by a use through another name for the same object (a container link, a cached or saved pointer, a callback argument, a second member that aliases the first); a release on an error path that the caller or a later cleanup repeats; a reallocation that may move the storage while an earlier pointer into it is kept; an object released while something still refers to it or iterates over it; storage read before every path has written it (a partly initialised structure, an out-parameter left unset on failure); a release of something that was not allocated that way.\nHiding places: ownership that depends on a flag, a mode or a reference count; a destructor or cleanup reachable from more than one place; an early return between a release and the reset of the pointer.",
        ),
        CweFamily::Pointer => (
            "NULL dereference, dangling pointers, type confusion, out-of-bounds pointer arithmetic (undefined behaviour even without a dereference)",
            "Causes: the result of a call that can fail (an allocation, a lookup, a parse) dereferenced unchecked; a NULL check placed after the first use; a parameter or field that may legitimately be NULL treated as always set; a cast through `void *` or a union read under a tag that was not checked; a pointer kept past the lifetime of what it points to (a local, a buffer since resized); pointer arithmetic that forms an address before the start of an object or more than one past its end, which is undefined behaviour the compiler may exploit even if the address is never dereferenced, and which no sanitizer reports.\nHiding places: a check present on one branch and missing on a branch added later; a dereference inside a loop condition or a macro; idioms that step a pointer before the first access (pre-increment or pre-decrement in unrolled loops and their macros).",
        ),
        CweFamily::Integer => (
            "integer overflow/underflow, signedness and truncation feeding allocations, indices or lengths",
            "Causes: a sum or product of sizes computed in a narrower or signed type before it is used to allocate, index or bound; a subtraction of unsigned values that can wrap; a signed value compared with an unsigned one, or converted to one, while it can be negative; a wide value stored in a narrower type (a length in an `int`, an offset in 32 bits); a parsed number used as a size or count without a range check; a shift by a count that can reach the width of the type; negation or absolute value of the most negative number.\nHiding places: a check that tests the expression after it has already wrapped, or before it is widened; a lower bound without an upper bound, or the reverse.",
        ),
        CweFamily::Concurrency => (
            "data races on shared object state, TOCTOU, deadlock",
            "Causes: several fields that must change together (a pointer and its count, a buffer and its length, a set of callbacks) updated without a lock while another thread can read them; a check and the action that depends on it not covered by one critical section (on shared state or on the file system); locks taken in different orders on different paths; a callback or re-entrant call made while a lock it needs is held; process-wide state written by a function that can be called at any time; a signal handler or a callback that touches state the interrupted code is in the middle of changing.\nHiding places: the object's lifespan narrative lists mutators outside the main call chain, which are the first suspects; an unlocked fast path beside a locked slow path.",
        ),
        CweFamily::Input => (
            "format strings, command injection, path traversal",
            "Causes: text from outside used as the format of a formatting call; text from outside placed into a command line, a query or any other language that is parsed again; a file name built from outside text and used without resolving it against the directory it must stay in; the environment or a configuration value trusted where the caller is not; a delimiter, terminator or control character from outside carried into a line-oriented or field-oriented output.\nHiding places: a filter that handles one spelling of a separator or of a parent reference and not its equivalents, or that is applied once to input that is decoded again later.",
        ),
        CweFamily::Resource => (
            "leaks, unchecked return values, improper error handling",
            "Causes: a return between acquiring something (memory, a descriptor, a lock, a reference) and releasing it; a failure that is not checked and whose result is then used; an error path that releases part of what was acquired; a reallocation whose failure loses the only pointer to the old storage; a loop or recursion whose bound comes from input, so it can run or allocate without limit; an error reported to the caller as success.\nHiding places: the branch that is taken only on failure; a cleanup label reached with some members not yet set; a resource stored into a structure before the step that can still fail.",
        ),
        CweFamily::Arithmetic => (
            "division by zero, wrong buffer-size calculations",
            "Causes: a divisor or modulus that comes from input or from a field nothing has shown to be non-zero; a size formula that leaves out something the buffer must also hold (a header, a terminator, alignment, a per-element overhead); a rounding or unit mistake (elements for bytes, bits for bytes) in a size.\nHiding places: a zero check on a different value than the divisor; a formula that is right for the common case and wrong at zero, one or the maximum.",
        ),
        CweFamily::Logic => (
            "security decisions that do not hold: no memory is corrupted and no sanitizer fires, the code simply accepts, reuses, sends or stores what its own rules say it must not",
"Ask of this function: what does it decide or guarantee (that a peer, a key, a credential or a signature was checked; that something may be reused, cached, sent, stored or followed; that a value stays inside a scope), and is there an input, an option combination or a path on which that does not hold?\nPatterns: a check that is skipped when an unrelated option is off or a value is absent, although the setting it enforces is on; an early success return placed before a later, independent check; a predicate that decides reuse or a cache hit and compares some of the settings the decision depends on, not all; saved or shared state put back after something was meant to replace it; a token recognised in one lexical form while the surrounding parser accepts equivalent forms, so a restriction is silently dropped; a boundary or scope check applied to one representation of a value and not to an equivalent one; a default that fails open on an error or an unknown value; a flag set on one branch that a later branch assumes on all; two implementations of the same rule that differ.\nHiding places: the rule is stated in a comment, in the documentation of an option or in a neighbouring function and enforced somewhere else; the function is correct alone and wrong for one caller.\nFor every point: expected_signal is `assertion`; the description states the rule that should hold and where it is stated or enforced; the trigger scaffold gives the settings and call sequence and the observable result that would differ. Do not report memory errors here, and do not report a missing hardening as a defect: there must be a rule, and a way to see it broken.",
        ),
    };
    format!(
        "You are a specialist in {focus} ({cwes}) reviewing ONE C/C++ function. Report every suspicious location of THIS family as a structured point; be high recall, a verifier filters later. Use control-flow landmarks, never line numbers. If none, return an empty points list.\nThe causes below describe how defects of this family come about; they are not a checklist. Reason from what this function does to its data, and report a defect of the family whatever its mechanism, including one no line below describes.\n{examples}\nAnswer with ONE JSON object: {schema}",
        cwes = family.cwes(),
        schema = POINT_SCHEMA
    )
}

/// The variant hunter: a defect this project fixed before, looked for in
/// one function where it may not have been fixed.
pub fn history_system() -> String {
    format!(
        "You are a vulnerability hunter doing variant analysis on ONE C/C++ function. This project fixed the defects below in other places (or in this function); each is given as what was wrong, what the fix did and the fixing diff. Decide for each whether THIS function carries the same mistake where the fix did not reach: the same call or field used without the check the fix added, the same assumption about the same helper, the fixed function itself still wrong on another path (an incomplete fix).\n\
         Report a point only where you can name the lines of this function that repeat the mistake; a function that merely uses the same helper correctly is not a point. Put the short commit hash of the pattern in `pattern`. Use control-flow landmarks, never line numbers. If there is no variant, return an empty points list — do not invent.\n\
         Answer with ONE JSON object: {schema}",
        schema = POINT_SCHEMA.replacen("\"points\": [{", "\"points\": [{\"pattern\": \"short hash of the fix this repeats\",\n             ", 1)
    )
}

/// The rule check: one function against the rules that govern it.
pub fn rule_check_system() -> String {
    format!(
        "You check ONE C/C++ function against rules it is held to. Each rule is a passage quoted from the project's own documents or from a specification they link to, with what it requires. For each rule decide whether this function (together with the callees you are shown) is where the rule is enforced or relied on, and if so whether there is an input, a setting or a path on which the code does something the passage does not allow: accepts what it says to reject, keeps what it says to drop, treats two things alike that it distinguishes or apart that it treats alike, skips a step it requires.\n\
         Read the passage literally, including the forms, characters and cases it enumerates, and compare them one by one with what the code accepts. Report a point only where you can name the lines of this function that depart from the passage and the input or setting that shows it; a rule this function has nothing to do with, or satisfies, is not a point. Put the rule's id in `rule`. You may also be shown whole passages the rules were taken from: a listed rule is one sentence distilled from such a passage, and the passage says more (each step of an algorithm, each character or form it enumerates). Where the code departs from something a passage says and no listed rule states it, leave `rule` empty and copy the sentence of the passage, verbatim, into `passage_quote`. family is `logic` unless the departure corrupts memory; expected_signal is `assertion`. Use control-flow landmarks, never line numbers. If the function departs from none of its rules, return an empty points list — do not invent.\n\
         Answer with ONE JSON object: {schema}",
        schema = POINT_SCHEMA.replacen("\"points\": [{", "\"points\": [{\"rule\": \"id of the rule this departs from\",\n             \"passage_quote\": \"or, when no listed rule states it, the sentence of a shown passage, verbatim\",\n             ", 1)
    )
}

pub const RULES_EXTRACT_SYSTEM: &str = "\
You read ONE passage of a document about a C/C++ project (its documentation, or a specification it implements) and list what the passage REQUIRES of the software: behaviour that must happen, must not happen, or is promised to a user. A requirement is something an implementation could get wrong and a test could show; a description, a rationale, an example or advice to users of the software is not one. Prefer requirements about what is accepted or rejected, what is checked before something is trusted, what is kept apart, and how input is parsed.
Answer with ONE JSON object:
{\"rules\": [{\"rule\": \"what the software must do, in one sentence of your own\",
            \"quote\": \"the passage that states it, copied verbatim and contiguous, long enough to carry the requirement\",
            \"subjects\": [\"the two to five terms the requirement is about, as they would appear in code or in the passage\"]}]}
At most eight, the most specific first. If the passage requires nothing, answer {\"rules\": []}.";

pub const HISTORY_PATTERN_SYSTEM: &str = "\
You read ONE commit of a C/C++ project and decide whether it fixes a defect with a security bearing (memory safety, lifetime, integer handling, a race, input handling, or a security decision such as verification, pinning, reuse, scoping), and if so you generalise it so the same mistake can be looked for elsewhere in the project. A refactor, a feature, a build or test change, a typo or a pure robustness tweak is not a defect.
Answer with ONE JSON object:
{\"defect\": true,
 \"family\": \"spatial|temporal|pointer|integer|concurrency|input|resource|arithmetic|logic\",
 \"cwe\": \"CWE-nnn\",
 \"flaw\": \"what the code did wrong before the fix, stated so it applies to other code: which call, field or condition was used and which check or step was missing\",
 \"fix\": \"what the fix does about it\",
 \"anchors\": [\"bare identifiers from the diff (functions, macros, struct fields) whose OTHER uses in the project could repeat the mistake; the most specific ones first, no generic helpers such as memcpy or free\"]}
When the commit is not such a fix answer {\"defect\": false}.";

pub const VERIFIER_SYSTEM: &str = "\
You are the adversarial VERIFIER for one suspicious point in a C/C++ project. Your job is to establish, with evidence from the code, whether the described defect is real and reachable — or to refute it by quoting the code that prevents it. You have read-only tools over the checkout and the project's static facts (callers, callees, path to an entry point, function sources, function annotations, shared-object lifespans).
Method:
1. Read the suspicious function and the exact landmarks. If the description is wrong but the location is genuinely suspicious for a different reason, CORRECT the description instead of rejecting.
2. Trace a concrete path from an entry point (use path_to_entry and callers) and check every guard along it: is the value really untrusted there? is every bounds/NULL/state check correct, including `<=` vs `<`, signedness, the NUL byte, and error paths?
3. Try more than one way to reach the bad state before concluding it cannot be reached. Examine the shared-object lifespan when state or concurrency is involved.
4. Decide: confirmed = you traced the path and showed the missing or wrong guard, with quotes; rejected = you quote the code that prevents the defect on every path. A rejection that argues from a value this function does not compute itself (a field set elsewhere and said to be always valid, always derived from something that is checked, never in the bad state) is an argument about every place that value is written: list the writers with field_flow, read each, and quote each write in writers_checked[]; if one of them can leave the value otherwise, the point stands; plausible = not refuted, but something you could not establish statically (runtime values, external callers, timing).
5. Assess impact honestly. attacker_reachable is true only when input data alone (file contents, network input, untrusted arguments a normal application passes through) decides the trigger. When the trigger is something the calling application decides (the order of its API calls, the lifetime of the objects and buffers it owns, what its callbacks do, a build option), it is not attacker-reachable, and the question becomes what the project's documentation says: search it with grep, which covers the whole tree and not only the scanned sources (public headers, doc/ and reference pages, README, man pages, examples), for the functions and the call sequence involved, and quote what you find in contract[] with its file. If the documentation forbids what the trigger does (`must be freed before`, `must not be called after`, `must outlive`, an allowed range), set api_misuse_only: the library works as documented. A header comment that is silent is not permission; look in the reference documentation before concluding the sequence is allowed. Documented limitations and undefined behaviour with no practical consequence are low or info severity even when technically real.
6. A `logic` point claims that a security decision does not hold, and no sanitizer will ever say so: it is real only against a rule. Find where the project states what should happen (the option's or function's documentation, a header or source comment, a test, or the code that enforces the same rule on a sibling path) and quote it in rule[] with its file; then show with code quotes the path on which the rule is not enforced. Without a passage from the tree the point cannot be `confirmed`: if the only statement is an outside specification, name it in external_rule (document and section) and submit `plausible`. A hardening the project never promised is `rejected`.
7. Finish with submit_verdict, giving the quotes, the reachability path, the trigger scaffold (call/state sequence) and concrete trigger conditions (values, boundaries, timing) as hypotheses for the reproduction stage. Never claim a reproduction; that happens later in a sandbox.";

/// The triage pass: every point of one function, judged together on the
/// code shown, before any verifier run.
pub const TRIAGE_SYSTEM: &str = "You triage suspicious points that several independent hunters raised against one C/C++ function, before an expensive verifier looks at any of them. You are shown the function, what is known about it, the functions that call it, and the points. Judge every point on the code shown, and judge them together.\n\
For each point choose one:\n\
- refuted (\"stands\": false): a line of the code shown makes the described defect impossible: a bounds check that covers the access, a NULL check on the only path, a length computed from the same size, a lock that is held, a caller shown here that never passes the bad value. Copy that line verbatim into `quote`. Refute only with a line you can copy from the code shown. If the point would fail for a reason that lies in code you were not shown (a caller you cannot see, a callee's behaviour you are guessing), it stands.\n\
- stands (\"stands\": true): give `likelihood`, your estimate from 0 to 1 that a careful verifier with the whole tree in front of it would find a real defect here. Ask whether the description matches what the code does, whether the check said to be missing is really missing, and whether a value from outside can reach it. A point is not less likely because it is subtle, because only one hunter raised it, or because its generator score is low: those scores were given blind to the other points and to each other. Points that describe the same defect get the same likelihood.\n\
Do not add points and do not rewrite them. Answer with ONE JSON object and nothing else: {\"points\":[{\"n\":1,\"stands\":true,\"likelihood\":0.6,\"quote\":\"\",\"reason\":\"one sentence\"}]}, one entry for every point, by its number.";
