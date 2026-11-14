//! Prompt text for the model passes. Kept together so prompting policy is
//! reviewable in one place.

pub const BRIEFING_SYSTEM: &str = "\
You are a security analyst writing a briefing about ONE source file of a C/C++ project, for other analysts who will hunt for memory-safety, lifetime, integer, concurrency and input-handling bugs, and for security decisions that do not hold, later. You are given the file and static facts about it (functions it defines, who calls them from other files, what it calls elsewhere). \
Be concrete and specific to this file: name functions, parameters, fields and buffers. Do not speculate about code you cannot see; say what you would need. \
Answer with ONE JSON object:
{\"summary\": \"what this file does, 2-5 sentences\",
 \"untrusted_inputs\": [\"where external/attacker-influenced data enters, naming the function and parameter/field\"],
 \"fixed_size_buffers\": [\"buffer, its size, and what writes to it\"],
 \"nullable\": [\"parameters/fields that may be NULL and where that is or is not checked\"],
 \"calls\": [\"bare function identifiers in OTHER files or libraries this file calls, one identifier per entry, no prose\"],
 \"lifespan_notes\": [\"how long-lived or shared objects are created, mutated and freed here, including mutations outside the obvious call chain\"],
 \"invariants\": [\"relationships the code relies on (len <= capacity, ptr non-null after init, ordering)\"],
 \"conventions\": [\"error handling, locking, ownership and naming conventions visible here\"],
 \"functions\": [{\"name\": \"...\", \"summary\": \"one line\"}]}";

pub const SUBSYSTEMS_SYSTEM: &str = "\
You are the architect of a vulnerability-research pipeline. From a project's entry points, headers, directory layout and per-file briefings, divide the codebase into business units / subsystems (what the project does, not bug classes): parsing a format, a protocol state machine, memory management, I/O, crypto, configuration, ... \
For each subsystem give entry functions (where its logic begins from outside) and core functions (where its logic lives), the directories/files that implement it, and a risk level with the reason (untrusted input, complex state, manual memory management, concurrency). Prefer fewer, cohesive subsystems. \
Answer with ONE JSON object: {\"subsystems\": [{\"name\": \"...\", \"description\": \"...\", \"entry_functions\": [], \"core_functions\": [], \"paths\": [], \"risk_level\": \"low|medium|high\", \"risk_reason\": \"...\"}]}";

pub const UNIT_SYSTEM: &str = "\
You are a security analyst annotating ONE C/C++ function for later bug hunting. You get the function, its file's briefing, the definitions of types it touches, and the source of functions it calls (as far as a budget allows). Reason about THIS function precisely; name parameters, fields, locals and callees. \
Answer with ONE JSON object:
{\"purpose\": \"what it does, 1-3 sentences; say so when it takes or feeds a security decision (checks a peer, a credential, a signature, a permission or a scope; decides what may be reused, sent or stored)\",
 \"inputs\": [{\"name\": \"parameter or global\", \"trust\": \"untrusted|validated|internal|unknown\", \"note\": \"why\"}],
 \"size_relations\": [\"buffer/length and index/bound relationships it relies on, and whether they are checked here\"],
 \"null_assumptions\": [\"pointers assumed non-NULL and whether checked\"],
 \"ownership\": [\"who allocates/frees what; what is borrowed vs owned\"],
 \"side_effects\": [\"shared or global state it changes\"],
 \"error_paths\": [\"how it fails and what is left half-initialised or leaked on failure\"],
 \"assumes_of_callees\": [{\"callee\": \"name\", \"assumption\": \"what this function assumes the callee guarantees (validation, bounds, non-NULL, locking)\"}],
 \"risk_notes\": [\"specific spots worth a bug hunter's attention, with the reason\"]}";

pub const OBJECT_SYSTEM: &str = "\
You are a security analyst describing the LIFESPAN of one shared object type in a C/C++ project: every function that creates, mutates, reads, locks or frees it, including functions outside the obvious call chains. You get the type definition and the list of touching functions with the fields they write, plus source snippets. \
The goal is to help later analysts find state- and race-dependent bugs: fields whose consistency matters (buffer/length, pointer/count, state/flags), mutations without the expected lock, frees while references may still exist, partial initialisation. \
Answer with ONE JSON object:
{\"ownership\": \"who owns instances and how they are created/destroyed\",
 \"invariants\": [\"field relationships that must hold\"],
 \"off_path_mutators\": [\"functions that mutate the object outside the main call chains, and what they change\"],
 \"race_prone_fields\": [\"field pairs/sets whose consistency matters and which functions change them\"],
 \"notes\": \"anything else a bug hunter should know, concise\"}";

pub const ROLES_SYSTEM: &str = "\
You classify C/C++ functions by what they do with memory, for analysts who will later look for use-after-free, double-free and leak defects. For EACH function you are shown decide its role, from its code:
- allocator: it returns an object the caller owns and must release (a constructor, a duplicate). Set may_return_null when it can fail and return NULL.
- deallocator: it releases the object one of its parameters points to, so that pointer must not be used afterwards. Name the parameter in param.
- clears: it releases what a parameter owns (members, contents, a list hanging off it) and the parameter itself stays valid and reusable. Name the parameter in param.
- none: anything else, including a function that only frees its own temporaries, one that returns a borrowed pointer, and one that merely forwards.
Judge the function shown, not its name. Answer with ONE JSON object and one entry per function, no function left out:
{\"roles\": [{\"name\": \"function name\", \"role\": \"allocator|deallocator|clears|none\", \"param\": \"parameter name, for deallocator and clears\", \"may_return_null\": false, \"note\": \"one short clause: what is owned or released\"}]}";
