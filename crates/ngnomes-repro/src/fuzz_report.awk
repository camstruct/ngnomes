# nGnomes: what is read of a campaign's log, without its input. libFuzzer
# prints the input it stopped on between `MS:` and `Test unit written to`,
# as hex and as escaped text, and after it as Base64; at a normal end it
# prints the byte strings the target compared its input with, as a
# dictionary. Those lines are dropped before a line is read for anything
# else: the escaped text spells the input's bytes as they are, and can
# look like any line of the log (a status line, an INFO line). What is
# kept is what follows the last status line, each line cut at 4 KiB and
# the whole at 64 KiB; with -v sections=1, before it the first 40 INFO
# lines (4,000 bytes), and after it the last two status lines without the
# mutations and dictionary entries they name, each part after its marker.
BEGIN { n = 0; b = 0; h = 0; hb = 0; s = 0 }
skip { if ($0 ~ /Test unit written to/) skip = 0; next }
/^MS: [0-9]+ / { skip = 1; next }
/^Base64: / { next }
dict { if ($0 ~ /^###### End of recommended dictionary\. ######/) dict = 0; next }
/^###### Recommended dictionary\. ######/ { dict = 1; next }
/^INFO: / { if (h < 40 && hb < 4000) { head[h] = substr($0, 1, 4000 - hb); hb += length(head[h]) + 1; h++ } }
/^#[0-9]+[ \t]/ { t = $0; sub(/ MS: .*/, "", t); last1 = last2; last2 = substr(t, 1, 4096); s++; n = 0; b = 0; next }
{ if (b < 65536) { l[n] = substr($0, 1, 4096); b += length(l[n]) + 1; n++ } }
END {
    if (sections) { print "NGNOMES-FUZZ-HEAD"; for (i = 0; i < h; i++) print head[i]; print "NGNOMES-FUZZ-REPORT" }
    for (i = 0; i < n; i++) print l[i]
    if (sections) { print "NGNOMES-FUZZ-STATUS"; if (s > 1) print last1; if (s > 0) print last2 }
}
