# Fuzz regressions

One file per input that once found something. They are committed, they are
small, and `make fuzz-regress` replays every one of them in about a second --
so a bug found in June does not need a fuzzing run to catch again in July.

The working corpus lives in `../corpus/`, is twenty-odd megabytes of whatever
libFuzzer decided was interesting, and is not committed: it regenerates, and a
repository is not a cache.

| input | what it found |
|---|---|
| `yaml/nul-byte` | a NUL in the document left every scalar's length and its terminator describing different strings, and `map_put` compares keys with `strcmp` while the binder reports unknown ones by length |
| `yaml/nul-escape` | the same split, reached through the `\0` escape after the literal byte was refused |
| `parse/huge-exponent` | `(uint64_t)6.6e86` -- converting a double that does not fit is undefined, not merely lossy |
| `parse/huge-exponent-2` | the same, through a different magnitude |
| `parse/empty-name-beside-a-remembered-layout` | a member with an empty name after the ones that match a remembered key layout: the bit for the name came from its length minus one, an index of −1 |
| `json/bad-unicode-escape` | `hex4`'s result went unchecked in the unescape pass, so a `\u` the measuring pass had rejected would have been a read of an uninitialised codepoint |
| `json/lone-surrogate` | the surrogate-pair path, which the above sits in the middle of |
| `json/bare-null` | when nodes stopped being zeroed at birth, a null's union arm became undefined -- and the fuzz walk was reading `u.b` for null and bool alike |
| `json/null-member` | the same undefined arm, reached through an object member |
| `httplog/gate-leaves-slots-filled` | a record with a `path` and no method or status filled the URL slot on the way through, and the gate returned "not a request" without taking it back -- so "zero means nothing was taken" was true of the answer and false of the slots |
| `redact/armor-eats-the-next-begin` | the search for a PEM block's END armor ran past the next block's header and took its `PRIVATE KEY-----` as its own terminator, consuming the `-----BEGIN ` that would have been recognised and leaving the key under it in the clear |
| `redact/doubled-scheme-under-a-key` | `token: Bearer Bearer <credential>` -- the value walk took one token after the scheme, masked the two words, and resumed past the second scheme word so the standalone shape never saw it either |
| `redact/pem-as-a-keyed-value` | a PEM block as the value of a configured key: the value ended at the first space, inside the header line, so what got masked was the marker and what shipped was the key |
| `text/postgres-zone-sign-ends-the-line` | a PostgreSQL stamp whose line ends on the sign of a numeric zone: the two digits of the hours were read without asking whether the line reached that far -- and where the bytes behind it happened to be digits, the zone ended past the line and the search for the tag ran on four hundred bytes beyond it |
| `httpresp/body-past-the-framings-end` | a streaming reader was handed everything buffered past the head, whatever the framing said its body was: a 204 carries none and a Content-Length says how many, and past either the bytes are the next response's -- so how much of one a watch received depended on where the network split the read |
| `httpresp/streamed-chunk-counted-with-the-read-ahead-of-it` | a streamed chunk was held to the cap together with the chunks decoded ahead of it in the same read, which its reader already had by then -- so a chunk under the cap was refused when a short one shared its read, and taken when the read ended between them |
| `tailer/both-streams-cut-short` | two CRI fragments open, one on each stream, when their file went away: both were flushed with where the file had been read to as their end offset, and an end offset is a record's identity -- the second create was "already there" |
| `tailer/lines-after-a-fragment-of-the-other-stream` | a fragment flushed from a closing file ends where its own last piece did, behind lines of the other stream shipped before it: end offsets are identities, unique but not in order, and the target held them to an order |
| `tailer/a-torn-line-after-a-fragment` | a torn line held as a group after a fragment on its own stream, flushed in front of the fragment as the file went away: it took the closing entry's exemption from the fragment's start, and its acknowledgement could settle the fragment before anything had shipped it |

To add one: drop the reproducer libFuzzer wrote (`corpus/<target>/crash-...`)
in here under a name that says what it is, and fix the bug.
