#!/bin/sh
# What a built binary is protected by, read off the file, as checksec does:
#
#   scripts/hardening-check.sh build/amd64/logagent build/arm64/logagent
#   scripts/hardening-check.sh build/logagent
#
# Two kinds of line for each binary. "ok" and "FAIL" are what every binary
# this tree ships has to be, and a FAIL fails the script:
#
#   - position independent, so that the kernel loads it at a random address;
#   - a stack that is not executable, and no segment both writable and
#     executable;
#   - no relocation against its code (TEXTREL), no library search path baked
#     in (RPATH, RUNPATH);
#   - what the loader has to write once is read-only afterwards (RELRO); a
#     dynamically linked binary also binds every symbol at start, so that the
#     table of them is part of that (BIND_NOW);
#   - a static binary needs no interpreter and no shared object, and carries
#     no symbol table or debug information.
#
# "on", "few" and "off" say which further protections the compiler was asked
# for. They do not fail: they are flags a build chooses, each at a cost, and
# the lines are there so that the choice is visible.
#
# readelf is binutils' or LLVM's; the lines read from instructions need
# llvm-objdump, which disassembles either architecture on either.
set -u
readelf=$(command -v readelf || command -v llvm-readelf) || {
    echo "hardening-check.sh: no readelf" >&2
    exit 2
}
objdump=$(command -v llvm-objdump) || objdump=""
[ $# -gt 0 ] || {
    echo "usage: scripts/hardening-check.sh BINARY..." >&2
    exit 2
}

failed=0
must() { # must TEXT CONDITION...
    text=$1
    shift
    if "$@"; then
        echo "  ok      $text"
    else
        echo "  FAIL    $text"
        failed=1
    fi
}
state() { # state TEXT on|few|off|unknown
    echo "  $(printf '%-7s' "$2") $1"
}
has() { grep -qE "$1" "$2"; }
hasnt() { ! grep -qE "$1" "$2"; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/hardening.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

for bin in "$@"; do
    [ -f "$bin" ] || {
        echo "hardening-check.sh: $bin: no such file" >&2
        exit 2
    }
    "$readelf" -hW "$bin" > "$tmp/header" 2>/dev/null
    "$readelf" -lW "$bin" > "$tmp/segments" 2>/dev/null
    "$readelf" -dW "$bin" > "$tmp/dynamic" 2>/dev/null
    "$readelf" -SW "$bin" > "$tmp/sections" 2>/dev/null
    "$readelf" -nW "$bin" > "$tmp/notes" 2>/dev/null
    "$readelf" -sW "$bin" > "$tmp/symbols" 2>/dev/null
    machine=$(sed -nE 's/^ *Machine: *(.*)$/\1/p' "$tmp/header")
    if has '^ *INTERP ' "$tmp/segments"; then kind=dynamic; else kind=static; fi
    echo "$bin ($machine, $kind)"

    must "position independent" has '^ *Type: +DYN' "$tmp/header"
    must "the stack is not executable" has '^ *GNU_STACK .* RW  *0' "$tmp/segments"
    must "no segment is writable and executable" hasnt '^ *LOAD .* [R ]WE ' "$tmp/segments"
    must "no relocation against code" hasnt 'TEXTREL' "$tmp/dynamic"
    must "no library search path" hasnt '\((RPATH|RUNPATH)\)' "$tmp/dynamic"
    must "read-only after relocation" has '^ *GNU_RELRO ' "$tmp/segments"
    if [ "$kind" = dynamic ]; then
        must "every symbol bound at start" has '(BIND_NOW|Flags:.* NOW)' "$tmp/dynamic"
    else
        must "no shared object needed" hasnt '\(NEEDED\)' "$tmp/dynamic"
        must "no symbol table, no debug information" hasnt ' \.(symtab|debug_[a-z_]+) ' "$tmp/sections"
    fi

    # The rest is read from instructions and notes: a static binary has no
    # symbol to go by. What is counted is functions, against the returns in
    # the binary: a handful among thousands is a library's start code that
    # was compiled otherwise, and is said as "few".
    if [ -n "$objdump" ]; then
        "$objdump" -d --no-show-raw-insn "$bin" > "$tmp/code" 2>/dev/null
    else
        : > "$tmp/code"
    fi
    counted() { # counted TEXT PATTERN
        if [ -z "$objdump" ]; then
            state "$1" unknown
            return
        fi
        n=$(grep -cE "$2" "$tmp/code")
        returns=$(grep -cE '[[:space:]]ret[a-z]*([[:space:]]|$)' "$tmp/code")
        if [ "$n" -eq 0 ]; then
            state "$1" off
        elif [ $((n * 50)) -lt "$returns" ]; then
            state "$1 ($n places, $returns returns)" few
        else
            state "$1 ($n places, $returns returns)" on
        fi
    }
    case "$machine" in
    *X86-64*)
        # The canary is read from the thread's block: %fs:0x28.
        counted "stack protector" '%fs:0x28|fs:\[0x28\]'
        if has 'IBT' "$tmp/notes" && has 'SHSTK' "$tmp/notes"; then cet=on; else cet=off; fi
        state "control-flow enforcement marked (IBT, shadow stack)" "$cet"
        ;;
    *AArch64*)
        counted "return addresses signed (PAC)" '[[:space:]](paciasp|pacibsp)([[:space:]]|$)'
        if has 'BTI' "$tmp/notes"; then bti=on; else bti=off; fi
        state "branch targets marked (BTI)" "$bti"
        if [ "$kind" = dynamic ]; then
            if has '__stack_chk_fail' "$tmp/symbols"; then sp=on; else sp=off; fi
            state "stack protector" "$sp"
        else
            # The canary is a global here, and nothing in a stripped static
            # binary names it.
            state "stack protector (as the x86-64 binary of the same build)" unknown
        fi
        ;;
    esac
    if [ "$kind" = dynamic ]; then
        if has '_chk(@|$)' "$tmp/symbols"; then fortify=on; else fortify=off; fi
        state "checked libc calls (_FORTIFY_SOURCE)" "$fortify"
    fi
done
exit "$failed"
