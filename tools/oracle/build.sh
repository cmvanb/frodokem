#!/bin/sh
set -eu

ref=$(realpath "$1")
out=$(realpath -m "$2")
here=$(dirname "$(realpath "$0")")
mkdir -p "$out"

for variant in FrodoKEM eFrodoKEM; do
    case $variant in
        FrodoKEM) prefix=frodo lib=frodo flags= ;;
        eFrodoKEM) prefix=efrodo lib=efrodo flags=-DEPHEMERAL ;;
    esac
    for prg in AES128 SHAKE128; do
        case $prg in
            AES128) suffix=aes ;;
            SHAKE128) suffix=shake ;;
        esac
        make -C "$ref/$variant" -s clean
        make -C "$ref/$variant" -s ARCH=x64 CC=gcc OPT_LEVEL=FAST USE_OPENSSL=FALSE \
            GENERATION_A=$prg lib640 lib976 lib1344 lib640_for_KATs lib976_for_KATs lib1344_for_KATs
        for level in 640 976 1344; do
            gcc -O2 $flags -DLEVEL=$level -include "$ref/$variant/src/api_$prefix$level.h" \
                "$here/driver.c" -L"$ref/$variant/$prefix$level" -l${lib}_for_testing \
                -o "$out/$prefix${level}_$suffix"
        done
    done
done
