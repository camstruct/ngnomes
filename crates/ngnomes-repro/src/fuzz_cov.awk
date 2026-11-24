# nGnomes: libFuzzer's coverage listing for the files whose base name is f
# (-v f=NAME): their functions' lines, and each UNCOVERED_PC line of such a
# file after the line of the function it is listed under, whichever file
# that function is in (a static the compiler inlined has no line of its
# own). The listing's first line says the pass got to print it.
function base(p,   k, parts) { k = split(p, parts, "/"); return parts[k] }
function file_of(loc) { sub(/:[0-9]+$/, "", loc); return loc }
/^COVERAGE:/ { print; next }
/^(UN)?COVERED_FUNC: / { head = $0; shown = 0; if (base(file_of($NF)) == f) { print; shown = 1 }; next }
/^[ \t]*UNCOVERED_PC: / { if (base(file_of($2)) == f) { if (!shown && head != "") { print head; shown = 1 }; print }; next }
