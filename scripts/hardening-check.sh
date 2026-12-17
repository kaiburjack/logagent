#!/bin/sh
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
must() {
    text=$1
    shift
    if "$@"; then
        echo "  ok      $text"
    else
        echo "  FAIL    $text"
        failed=1
    fi
}
state() {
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

    if [ -n "$objdump" ]; then
        "$objdump" -d --no-show-raw-insn "$bin" > "$tmp/code" 2>/dev/null
    else
        : > "$tmp/code"
    fi
    counted() {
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
