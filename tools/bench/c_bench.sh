#!/bin/sh
set -eu

dir=$(realpath "$1")
for binary in "$dir"/*; do
    "$binary" | awk -v name="$(basename "$binary")" '
        /PASSED/ { ok = 1 }
        /^Key generation/ { keygen = $5 }
        /^KEM encapsulate/ { encaps = $5 }
        /^KEM decapsulate/ { decaps = $5 }
        END {
            if (!ok) { print name " FAILED"; exit 1 }
            printf "%-18s keygen %9.1f us  encaps %9.1f us  decaps %9.1f us\n", name, keygen, encaps, decaps
        }'
done
