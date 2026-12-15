# M16 checkpoint on this branch

The branch root contains the verified M16 source plus the matching vendored
build inputs. These evidence files come from the original M16 source ZIP.
The archived staging scripts expect the original ZIP layout; run them from
the extracted standalone ZIP, not from this evidence directory. GitHub does
not contain the Mozilla installer, its signed binaries, firmware dumps, or
generated disk images.

M16 ran the three signed Microsoft runtime DLLs in an isolated diagnostic.
It did not run Firefox.exe or render a browser window. One additional UEFI
rerun after packaging intermittently stopped during runtime shutdown; the
packaged evidence records the original passing runs.
