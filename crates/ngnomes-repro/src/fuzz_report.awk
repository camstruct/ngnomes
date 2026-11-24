# nGnomes: what follows a campaign's last status line, without its input.
# libFuzzer prints the input it stopped on as hex, as escaped text and as
# Base64, between `MS:` and `Test unit written to`, and after it; at a
# normal end it prints the byte strings the target compared its input
# with, as a dictionary. Each line kept is cut at 4 KiB, the whole at 64 KiB.
BEGIN { n = 0; b = 0 }
/^#[0-9]+[ \t]/ { n = 0; b = 0; next }
/^MS: [0-9]+ / { skip = 1 }
skip { if ($0 ~ /Test unit written to/) skip = 0; next }
/^Base64: / { next }
/^###### Recommended dictionary\. ######/ { dict = 1; next }
dict { if ($0 ~ /^###### End of recommended dictionary\. ######/) dict = 0; next }
{ if (b < 65536) { l[n] = substr($0, 1, 4096); b += length(l[n]) + 1; n++ } }
END { for (i = 0; i < n; i++) print l[i] }
