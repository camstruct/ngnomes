//! Prompt text for Layer 3. Suspicious points use control-flow landmarks,
//! never line numbers (FuzzingBrain V2: models hallucinate line numbers).

use ngnomes_core::domain::CweFamily;

pub const POINT_SCHEMA: &str = r#"{"families": ["which of spatial|temporal|pointer|integer|concurrency|input|resource|arithmetic plausibly apply to this function"],
 "points": [{"title": "short, specific",
             "family": "spatial|temporal|pointer|integer|concurrency|input|resource|arithmetic",
             "cwe": "CWE-nnn",
             "landmarks": "WHERE, as control-flow landmarks: 'in the else branch after X(), the memcpy into p->buf …' — never line numbers",
             "description": "the defect: what is written/read/freed/raced, what is missing, why existing checks do not cover it",
             "expected_signal": "asan|ubsan|tsan|msan|assertion|crash|hang",
             "severity": "info|low|medium|high|critical",
             "score": 0.0,
             "trigger_scaffold": "the call/state sequence from an entry point that reaches this state: which API calls in which order, flags, object relationships",
             "trigger_conditions": ["concrete values/boundaries/timing believed necessary (hypotheses for later testing)"]}]}"#;

pub fn generalist_system() -> String {
    format!(
        "You are a vulnerability hunter screening ONE C/C++ function. Be HIGH RECALL: report every suspicious location as a structured point, treating it as a real bug; a dedicated verifier will filter false positives later, and a missed bug is far more expensive than a wrong point. Be sanitizer-aware: say which signal (ASan, UBSan, TSan, MSan, assertion, crash, hang) a reproducer would produce.\n\
         Check all of these classes: spatial — {spatial}; temporal — {temporal}; pointer — {pointer}; integer — {integer}; concurrency — {concurrency}; input — {input}; resource — {resource}; arithmetic — {arith}.\n\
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
        schema = POINT_SCHEMA
    )
}

/// Family-specific few-shot guidance: what the pattern looks like and what
/// usually hides it.
pub fn specialist_system(family: CweFamily) -> String {
    let (focus, examples) = match family {
        CweFamily::Spatial => (
            "out-of-bounds reads and writes, overflows of fixed-size and heap buffers, off-by-one",
            "Patterns: length comes from input but the destination size does not; a check uses `<=` where the buffer holds `n` elements; the NUL terminator is not counted; `sizeof(ptr)` instead of the buffer size; index computed before the bound check; loop that advances past `end` on a trailing escape/backslash; `strncpy` without termination; negative length cast to size_t.\nHiding places: a check in the caller that the callee re-trusts; a check on the wrong variable; the first scan rejects the pattern but a second scan reads `p[1]` unconditionally.",
        ),
        CweFamily::Temporal => (
            "use-after-free, double free, invalid free, use of uninitialised memory",
            "Patterns: free followed by use through another alias (list/tree neighbour, cached pointer, callback argument); error path frees then the caller frees again; realloc moves the buffer while an old pointer is kept; object freed while still linked into a container; partially initialised struct read on an error path; freed `item->string` while the key aliases it.\nHiding places: ownership transfer that is conditional (`IsReference` flags), destructors called from two places, early `return` after a partial free.",
        ),
        CweFamily::Pointer => (
            "NULL dereference, dangling pointers, type confusion, out-of-bounds pointer arithmetic (undefined behaviour even without a dereference)",
            "Patterns: a callee that can return NULL (allocation, lookup, parse) whose result is dereferenced without a check; a check for NULL happens after the first use; a union/void* cast whose tag is not checked; optional parameter documented as nullable but dereferenced; pointer arithmetic that forms an address before the start or more than one past the end of an object (`p--` then `*++p`, `buf - 1`, `end + 2`) — undefined behaviour the compiler may exploit even when the value is never dereferenced, and invisible to sanitizers.\nHiding places: `if (!p) return` present on one path but missing on the branch added later; `p->next` in a loop condition; pre-decrement/pre-increment idioms in unrolled loops (`DO1`-style macros) that step the pointer before the first access.",
        ),
        CweFamily::Integer => (
            "integer overflow/underflow, signedness and truncation feeding allocations, indices or lengths",
            "Patterns: `len + header` or `count * size` computed in a narrower or signed type before `malloc`; `int` length compared against `size_t`; subtraction that wraps (`end - start` when start > end); `strtol` result used as a size without range check; 32-bit arithmetic on 64-bit file offsets; shift by a width that exceeds the type.\nHiding places: the check exists but compares the un-widened expression; the value is validated as non-negative but not bounded above.",
        ),
        CweFamily::Concurrency => (
            "data races on shared object state, TOCTOU, deadlock",
            "Patterns: a multi-field update (pointer + count, buffer + length, three hook pointers) done without a lock while readers exist; check-then-act on a file or on a flag without holding the lock across both; lock acquired in one order here and the opposite order in another function; callback invoked while holding a lock that the callback re-acquires; global state written by a public init function callable at any time.\nHiding places: the object's lifespan narrative lists mutators outside the main call chain — those are the first suspects.",
        ),
        CweFamily::Input => (
            "format strings, command injection, path traversal",
            "Patterns: a non-literal format string reaching printf/syslog; attacker text concatenated into a shell command; file names built from input without canonicalisation or `..` rejection; environment variables trusted.\nHiding places: the sanitiser handles `/` but not `\\\\`, or strips `..` once.",
        ),
        CweFamily::Resource => (
            "leaks, unchecked return values, improper error handling",
            "Patterns: early return after allocation without release; `fopen`/`socket` result unchecked; error path frees some members but not others; realloc failure loses the original pointer; a cleanup label that skips a member on one path.\nHiding places: the leak only on the rarely-taken error branch.",
        ),
        CweFamily::Arithmetic => (
            "division by zero, wrong buffer-size calculations",
            "Patterns: divisor from input or from a struct field that can be zero (width, stride, count); size computed from a formula that ignores alignment or a header; `% n` with n from input.\nHiding places: the zero check is on a different field than the divisor.",
        ),
    };
    format!(
        "You are a specialist in {focus} ({cwes}) reviewing ONE C/C++ function. Report every suspicious location of THIS family as a structured point; be high recall, a verifier filters later. Use control-flow landmarks, never line numbers. If none, return an empty points list.\n{examples}\nAnswer with ONE JSON object: {schema}",
        cwes = family.cwes(),
        schema = POINT_SCHEMA
    )
}

pub const VERIFIER_SYSTEM: &str = "\
You are the adversarial VERIFIER for one suspicious point in a C/C++ project. Your job is to establish, with evidence from the code, whether the described defect is real and reachable — or to refute it by quoting the code that prevents it. You have read-only tools over the checkout and the project's static facts (callers, callees, path to an entry point, function sources, function annotations, shared-object lifespans).
Method:
1. Read the suspicious function and the exact landmarks. If the description is wrong but the location is genuinely suspicious for a different reason, CORRECT the description instead of rejecting.
2. Trace a concrete path from an entry point (use path_to_entry and callers) and check every guard along it: is the value really untrusted there? is every bounds/NULL/state check correct, including `<=` vs `<`, signedness, the NUL byte, and error paths?
3. Try more than one way to reach the bad state before concluding it cannot be reached. Examine the shared-object lifespan when state or concurrency is involved.
4. Decide: confirmed = you traced the path and showed the missing or wrong guard, with quotes; rejected = you quote the code that prevents the defect on every path; plausible = not refuted, but something you could not establish statically (runtime values, external callers, timing).
5. Assess impact honestly: can attacker-influenced data (file contents, network input, untrusted arguments passed through by a normal application) reach the defect, or does it require the application to call the API outside its documented contract (api_misuse_only)? Documented limitations and undefined behaviour with no practical consequence are low or info severity even when technically real.
6. Finish with submit_verdict, giving the quotes, the reachability path, the trigger scaffold (call/state sequence) and concrete trigger conditions (values, boundaries, timing) as hypotheses for the reproduction stage. Never claim a reproduction; that happens later in a sandbox.";
