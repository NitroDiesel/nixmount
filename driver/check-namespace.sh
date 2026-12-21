#!/bin/sh
# Read-only validation inside the offline Linux guest. The caller mounts the
# captured image with replay disabled and provides a trusted checksum list.
set -eu
mountpoint=${1:?expected absolute mount point}
manifest=${2:?expected absolute checksum list path}
case "$mountpoint" in /*) ;; *) exit 2 ;; esac
case "$manifest" in /*) ;; *) exit 2 ;; esac
mode=${3:-namespace}
case "$mode" in
    namespace) set -- "$mountpoint"/nixmount-lab-ns-* ;;
    shell) set -- "$mountpoint"/nixmount-lab-shell-* ;;
    *) exit 2 ;;
esac
test "$#" -eq 1
test -d "$1"
test ! -L "$1"
cd "$1"
# Count the complete tree, including the test root. Reject links or device
# entries before reading any contents, even when their names look correct.
test "$(find . ! -type d ! -type f -print | wc -l)" -eq 0
if test "$mode" = shell; then
    test "$(find . -type f | wc -l)" -eq 4
    test "$(find . -type d | wc -l)" -eq 4
    sha256sum -c "$manifest"
    # The Shell chooses a localized collision name. The moved original and
    # the sole remaining copy must be equal, under different names.
    set -- in/*.bin
    test "$#" -eq 1
    test -f "$1"
    test "$1" != in/source.bin
    cmp "$1" moved/renamed.bin
    exit 0
fi
test "$(find . -type f | wc -l)" -eq 9
test "$(find . -type d | wc -l)" -eq 5
test -d from
for old in from/moved.bin olddir doomed.txt cancel.txt NAME-A.txt shared-renamed.txt save.tmp from/save.tmp; do
    test ! -e "$old"
done
sha256sum -c "$manifest"
