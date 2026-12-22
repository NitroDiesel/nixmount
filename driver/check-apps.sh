#!/bin/sh
# Runs on Linux against a mounted lab image: $1 is the mount point. Each tree
# that apps-check.ps1 left must hold what Windows wrote.
set -e
found=0
for t in "$1"/nixmount-apps-*; do
    found=$((found + 1))
    test "$(cat "$t/document.txt")" = 'version 5 in place'
    test "$(cat "$t/document.bak")" = 'version 1'
    test "$(printf 'first\r\nsecond\r\n' | sha256sum)" = "$(sha256sum < "$t/cmd/sub/moved.txt")"
    test "$(printf 'saved\r\n' | sha256sum)" = "$(sha256sum < "$t/fso/Final.txt")"
    test "$(printf 'one\r\ntwo\r\nthree\r\n' | sha256sum)" = "$(sha256sum < "$t/ps-moved.txt")"
    # The untouched copy, one with four bytes appended, and its archive.
    test "$(sha256sum < "$t/cmd/tree/deep/big.bin")" = "$(head -c 700001 "$t/untar/one/big.bin" | sha256sum)"
    test "$(tar -xOf "$t/tree.tar" ./one/big.bin | sha256sum)" = "$(sha256sum < "$t/untar/one/big.bin")"
    test "$(tail -c 4 "$t/untar/one/big.bin")" = more
    test "$(wc -c < "$t/cmd/tree/deep/Grün 日本.txt")" -eq 70000
    test -d "$t/cmd/tree/empty"
    test "$(wc -c < "$t/cmd/tree/deep/er/zero")" -eq 0
    # Nothing temporary, moved or deleted may remain.
    test "$(find "$t" | wc -l)" -eq 23
    test "$(ls "$t")" = "$(printf '%s\n' cmd document.bak document.txt fso ps-moved.txt tree.tar untar)"
done
test "$found" -ge 1
echo "NOTE $found application tree(s) match"
