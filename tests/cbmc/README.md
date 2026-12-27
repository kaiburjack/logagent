# Bounded proofs

`scripts/cbmc.sh` runs every file here through [CBMC](https://www.cprover.org/cbmc/), a
bounded model checker. A proof is a small `main` that calls one function of `src/` with
*every* input up to a size: the bytes are not chosen, they are all values at once. CBMC
either shows that no such input reads or writes outside an object, overflows a signed
number, shifts too far, divides by zero or breaks one of the proof's assertions, or it
prints the input that does.

A test checks the inputs someone thought of and a fuzzer the ones it happened to reach.
A proof covers all of them, up to its bound and no further.

## What is proved

| Proof | Function | For | Statement |
|---|---|---|---|
| `varint.c` | `pb_varint_size`, `pb_varint_put`, `read_varint` (`src/proto.c`) | every 64-bit value | written in as many bytes as it was measured at, one to ten, into a buffer of exactly that size; read back, it is the value written, and the reader ends on the last byte |
| `pb_read.c` | `pb_read` (`src/proto.c`) | every message of up to 20 bytes | reads nothing outside the message; a field it hands back moved the cursor on by at least two bytes, has a field number and a wire type the format has, and a length-delimited value ends where the cursor is; a refusal marks the reader bad. A walk is this call repeated on what is left, so it holds for every call of a walk, and the walk ends |
| `mem_find.c` | `mem_find` (`src/util.c`) | every buffer of up to 40 bytes, every byte looked for | reads nothing outside the buffer, and answers what a loop over the bytes answers: through the byte loop, the word-at-a-time path and the sixteen-at-a-time path |
| `utf8.c` | `utf8_seq_len`, `utf8_cut` (`src/util.c`) | every 6 bytes or fewer; every text of up to 12 bytes and every cap | no byte past what is there is read; a sequence length is one seen in full; a cut is no longer than the text or the cap and at most three bytes short of the cap |
| `base64.c` | `base64_decode`, `base64_encode` (`src/util.c`) | every text of up to 12 bytes into up to 9; every 6 bytes or fewer into up to 12 | nothing outside either buffer is read or written; what was encoded decodes to the same bytes; an encoding is refused only for want of room |
| `label_copy.c` | `label_copy` (`src/util.h`) | every text of up to 33 bytes | nothing outside the text is read and nothing outside a buffer of its length is written; ASCII letters and digits stay, every other byte and a digit at the start become an underscore: through the three paths for short texts and up to two rounds of sixteen bytes before the last sixteen |

`must-fail/` holds claims that are false -- a buffer one byte shorter than the function is
told, a varint said to fit nine bytes. A run in which CBMC does not refute one of them
fails: it is how a change to the options that stopped the checks from seeing anything
would show.

## What is not

- Anything about longer inputs than the bound in the table.
- `cri_parse` and the timestamp parser under it. The proof was written and CBMC did not
  answer within the time limit: the calendar arithmetic makes the formula too large.
  The fuzzers and the unit suite are what cover them.
- Everything else in `src/`. Functions that allocate, keep state between calls or do
  I/O need a model of what they call before a proof of them says anything.
- Unsigned wrap-around and conversions that narrow a value are not reported: both are
  defined, and the hashing and encoding code uses them on purpose.

## Writing one

Include the source file itself (`#include "proto.c"`), so that static functions are in
reach; only what `main` reaches is analysed. Take the input from `malloc` of exactly the
size under test, so that one byte past the end is outside an object, and return when it
gives null. State what the function promises with `__CPROVER_assert`. The first lines
carry the options:

```c
// cbmc: --unwind 12
// expect: failure        (only under must-fail/)
```

`--unwind` is how often a loop may run; a proof whose loops run further fails rather than
passing on a part of the executions. A proof without a `// cbmc:` line fails at once, because
without a bound CBMC unrolls the loops until the time limit. Where one bound for every loop costs too much, give
each its own with `--unwindset` (`cbmc --show-loops` names them). Prefer one call on any
input over a loop of calls: the reader's proof took minutes as a walk and seconds as one
step.

CBMC takes an operator on vectors apart into one operation per lane, and does so again for
every operator nested in it: sixteen times the work for each level. Four levels do not finish.
Code that a proof reaches therefore gives the steps names, as `label_block` in `src/util.h`
does, and compares a vector with a vector, not with a number.

## The dialect

CBMC's parser reads C17 and part of C23. The sources are written in C2y, so it reads a
copy that `dialect.py` rewrites (`constexpr` constants become typed enumeration constants,
`[[gnu::...]]` attributes become `__attribute__`, a label before a declaration gets an
empty statement). `tools/perf/cbmc-dialect-check.sh` builds that copy with the project's
compiler and runs the unit suite on it, which is the evidence that the rewritten text
means what the original does.
