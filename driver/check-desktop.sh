#!/bin/sh
# Inspect a clean, read-only lab image after exactly one Explorer and 7zFM run.
set -eu
cd "${1:?supply the read-only lab mount path}"
set -- NixMountXfer-*
test "$#" -eq 1
folder=$1
test -d "$folder/SubDir"
test "$(ls -A "$folder" | wc -l)" -eq 4
test -z "$(ls -A "$folder/SubDir")"
set -- Seven-*
test "$#" -eq 1
test -d "$1"
test "$(ls -A "$1" | wc -l)" -eq 1
sha256sum -c - <<EOF
a53fce3a0878c2793fa5490b27a39bcddf14270a35d91f9be11fc171917577f5  $folder/Alpha-Case.txt
c086f034a708f261b3f43555742a7c26a1a012827e14c6a1b58903800a0317f9  $folder/bravo-MIXED.bin
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  $folder/Empty.DAT
0222599051cd0ddb84a6b47e4e988dab9473182dd5741f0350a8944ec3815cb9  $1/Copy-Test.bin
EOF
