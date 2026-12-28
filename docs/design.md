# Design

One process and one `epoll` loop, on one thread. inotify, timers, signals, the metrics listener
and every sink socket run on it. A second thread only looks up host names (see below).

The Prometheus renderer writes sample values directly as decimal digits.
It copies runs of valid text together, escaping quotes in label values,
escaping backslashes and newlines in both labels and help, and replacing
each invalid UTF-8 byte with the replacement character.

Regular files are the exception. A file with unread bytes is *always* readable, so readiness
cannot drive tailing without spinning. Instead, the tailer is a **work function**: the loop calls
it once per iteration with a byte budget. It reads round-robin across files and reports whether
more is pending. One chatty container cannot starve the others or the sockets.

```
watcher ──> tailer ──> pipeline ──> queue ──> sink_loki ──> http ──> conn ──> TLS
  │           │           │            │        │                        ↑
  │           │           │            │        ├─ group by stream labels │
  │           │           │            │        ├─ protobuf, then snappy  │
  │           │           │            │        └─ retry until acknowledged
  │           │           │            ├──────> sink_es   ──> http ───────┤
  │           │           │            │          │                       │
  │           │           │            │          ├─ ECS fields, NDJSON   │
  │           │           │            │          └─ settle each document │
  │           │           │            ├──────> sink_gcp  ──> http ───────┤
  │           │           │            │          │                       │
  │           │           │            │          ├─ one JSON entry each  │
  │           │           │            │          └─ gcemeta: oauth token │
  │           │           │            └──────> sink_otlp ──> http ───────┘
  │           │           │                       │           or grpc
  │           │           │                       ├─ group by resource
  │           │           │                       ├─ protobuf, then gzip
  │           │           │                       └─ semconv attribute names
  │           │           ├─ parse    event → message, timestamp, severity, fields
  │           │           ├─ redact and edit
  │           │           └─ route    ordered rules, first match wins
  │           ├─ cri      CRI P/F tags → one entry per application write
  │           └─ multiline           → one entry per logical event
  └─ filter   include/exclude, before a descriptor is ever opened
```

The agent supports both native modes and a
[local parser library](config.md#local-parser-library). The
[parser design](parser-design.md) describes the implementation and its limits.
The [offline trace](config.md#testing-a-parser-locally) runs a CRI fixture through
the tailer and parser without starting sinks.

Understand these rules before you change anything:

**Files are identified by (device, inode), never by path.** Rotation reuses paths, not inodes.
When the kubelet renames `0.log` aside and creates a new one, the agent keeps reading the old
inode through the descriptor it holds, even after unlink. The new inode is a separate source.

When all current files have reached EOF and there are no pending joins, rotations,
or retries, an inotify event can identify the only writer directly. The watcher
updates the index of a source when it moves into a vacated slot. A second writer,
a directory scan, a termination update, or a drain restores the full read pass.

The agent opens rotated names (`0.log.20260821-120000`, `*.gz`) only for what a position says is
still unread: a rotation not read to its end when the agent stopped, or the kubelet's `*.gz` copy
of one. At each rotation, the kubelet compresses the previous rotation and deletes the plain file.
A copy that was read keeps a mark among the positions while it is on the node. So at startup, a
copy that no entry names was written while the agent was down, and is read from its first byte.
A copy is decompressed into an unlinked file beside the positions and read from there.
The size in the final gzip trailer covers only the last member. If that size alone
cannot prove that bytes remain, the agent decodes until it passes the saved position
or reaches the end of the archive. It checks the saved guard in the same pass.
The decoder also checks the remaining disk budget before writing each chunk.
The checkpoint probe and decoder each walk the archive forward. Both mark their
mapping with `MADV_SEQUENTIAL` so Linux can reclaim pages as the reader moves on.
The private decoded file has no writer once reading starts. The agent skips the
inotify watch and closes it at EOF, keeping the source and its position until
buffered lines and outstanding acknowledgements have cleared. A buffered final line
still waits for any pending filter decision after the file closes.

**A container's files go out in the order they were written.** A container writes one `N.log` per
instance, plus that instance's rotations. A destination that keys streams on the workload sees
them all as one stream. A file is read only after the container's previous file is read to its
end and all its records are acknowledged. Otherwise, after an outage, the next instance's first
lines would overtake the old backlog, and Loki would refuse the backlog as too far behind.

**At-least-once is enforced by an in-flight ring per file.** Records enter the ring in
delivery order. A record can go to two sinks with different speeds, so acknowledgements
can arrive out of order. Each record takes a ring slot. Acknowledging the head retires it immediately
along with any consecutive slots already marked done. Only out-of-order acknowledgements need
to set that marker. The *safe offset* is the end of the longest fully acknowledged prefix.
It is the only thing written to the position file. A restart replays from the last byte
every sink confirmed so it can duplicate records without losing any.

The ring starts with eight slots. A full ring doubles in size up to the file's allowance.
The low bits of the sequence number index the ring. Doubling adds one bit to that index,
so just one contiguous part of the old ring moves into the upper half. The slots keep their
offsets and acknowledgement flags. The tailer sizes reads against the file's allowance,
independently of how many slots it has allocated so far.

Each slot starts at two bytes. One bit tracks acknowledgement and the
other 15 bits store the increase in the safe checkpoint position for that
record. The largest value is reserved for a dropped line that extends the
last slot without an allocation. A larger step, a backwards step or an
append after such an extension converts the ring to absolute offsets in
four or eight bytes. The conversion keeps out-of-order acknowledgements.
The tailer only looks up the last two positions, so it needs at most one
subtraction from the stored tail position.

After collecting stale positions, the checkpoint table shrinks when at
most a quarter of its slots are occupied. It keeps at least 64 slots once
allocated. A failed resize leaves all surviving positions in place.

Between pushes, the tailer can borrow the empty compression window used by
Snappy, gzip and LZ4. It must fit a full read and be at most 256 KiB. The
tailer detaches it during the read so an emitter can allocate its own window.
It copies any pending input before returning the buffer. If an emitter has
installed a replacement, the tailer frees the borrowed buffer instead.

Growable byte buffers double up to 256 KiB. Above that size, they can also grow
to the midpoint between successive powers of two. For example, a compressed
batch just over 256 KiB can fit in 384 KiB. A buffer that grows in small steps
may need one extra resize per doubling.

**Backpressure is a refusal, not a buffer.** When a sink queue or the in-flight ring is full, the
pipeline refuses the record. The tailer stops mid-file and keeps its read offset. The kubelet's
log files become the buffer: already sized, already rotated, and not the agent's memory.

**Lines held in a multiline group are safe.** Interleaved stdout and stderr fragments
can finish in a different order than they began. The safe offset stays behind unfinished
records, including an open group. If an empty fragment or the discarded tail of a long
line follows that group, its position waits for the group's acknowledgement. At EOF
the tailer retries a refused fragment before switching streams, even if the group
that determined their order has already been accepted.

The tailer counts accepted lines in each input chunk, including a partial chunk when a sink
blocks. Only the group still open at the end of the chunk needs a timer. Opening or extending
a group marks its timer for an update. A refused line restores the previous deadline, and a
group already at its limit stays due immediately.

Each file allocates fragment state only when a stream needs reassembly.
Unfinished and refused records retain their own buffers for the next read.
After delivery the tailer keeps at most one spare across all files and streams.
It limits the spare to 256 KiB and releases it at the next checkpoint. The
file's pod field indexes also live with the optional field data. These changes
reduce the fixed part of a source from 904 to 768 bytes on 64-bit Linux.

**Parsing has two decision points.** Once CRI fragments form an application
line, the tailer applies the selected [join program](join.md). It can start
or extend a group, close it on the current line, or send an independent
event. A local `single` glob takes priority over the join program and its
mode selection. Built-in modes run their native classifiers directly.

The multiline timestamp classifier remembers the last valid ten-byte date.
Even on an exact match it checks the next byte so an identifier such as
`2024-02-2900` cannot start a new event on the strength of the date alone.

At emission the pipeline selects a [format](format.md) independently of
the join program. The default order tries whole-event JSON lifting first,
then the selected text program. A format with `json: explicit` chooses the
position of a JSON scan itself. Disabling JSON turns off both mechanisms.
The first successful rule supplies the message and fields. A miss preserves
the original event. Inference, timestamp checks, redaction, edits and
routing work on the resulting record. Each attempt resets the scratch
arena, including retries of synthetic events that bypass application
parsing. The third checkpoint tick after the last emission attempt frees
the arena and the JSON rendering and redaction buffers. Queued records own
their data, so delivery can continue while those buffers are absent.

An edit rule is assembled in temporary storage during configuration binding.
The configuration retains only the actions the rule uses.

Each decision follows the same [selector precedence](config.md#parser-precedence).
An explicit pushed mode wins. Pushed `auto` defers to the first matching
local file rule and wins over the local default. When no pushed rule applies,
the local rules and default decide. The selectors can therefore choose a
native join mode and a custom format for the same source.

**Programs compile on configuration load.** The version 1 library resolves
[scan patterns](scan.md), joins and formats in separate namespaces. Shipped
YAML definitions are embedded at build time. The compiler loads a preset
namespace on demand, expands includes, binds capture names to slots and
compiles conditions to forward branches. It rejects cyclic references and
checks the expanded plans against the step and storage limits before the
configuration can replace a live one.

The tailer can pass captures directly to the pipeline during synchronous
emission. Reuse requires the same pattern and input span, and a scan whose
result is independent of group context. Earlier rules and the JSON check
retain their priority. The pipeline can also borrow slices from a raw access
log. The record writer verifies field offsets before storing them relative
to the retained message. Decoding, clipping or editing a value can require
an owned copy instead.

When a join rule recognises a complete logfmt map but its guard declines the line,
the next rule can reuse that map. The scratch arena keeps it through synchronous
emission of a single line. Each rule still checks its own field limits and leading
space policy. A different input span, a different grammar or a failed scan requires
a fresh scan. Truncation and retries discard the borrowed map.

The native and configurable logfmt scanners share one fixed table of up to
64 plain field names. The names and their equals signs must fit in 512 bytes.
The scanner learns layouts with at least six fields, verifies the exact bytes
of each name and delimiter on the next line, and reads all values afresh.
The table holds no values or configuration references. Any difference in
the layout sends the whole line through the usual scanner. After two misses
in a row, the scanner pauses learning for 16 eligible scans.

For inputs of 16 to 1,024 bytes the scanner can also remember one set of field
positions. A byte pattern distinguishes literal names and punctuation from bare
and quoted value bytes. Each use checks the whole input, including delimiters,
before taking fresh slices. A width change or an escape can fall back to scanning
the values with the same names. Only a verified layout gets a nonzero ID. The
writer can reuse the checked lengths for that ID while the complete message and
its fields remain unchanged.

A multiline probe can pass this ID to the text parser. The parser can reuse
the field positions if the input span and layout still match and the current
field limits and role settings allow it. Flushing a preceding group may have
displaced the layout in the meantime.

Automatic detection tries the previous format first. For lines of 16 to 256
bytes starting with an ASCII letter, it can then rule out all remaining probes
in one pass if the line contains no colon, hyphen or equals sign. Positional
Envoy logs use a fixed list of distinct field names. When all fields fit the
configured limits, the parser can copy the slices without duplicate checks.

For distinct names the table also remembers a Bloom filter of all keys
and one for the keys after the first. The native parser can write fields
directly into the result when a 128-bit mask of initials and lengths modulo
four rules out message, time and severity roles. It checks the first key
separately so a leading message such as `msg="GET /items"` can be selected
without using a field slot. The key must match a configured message name
exactly and have no time or severity role. The second Bloom filter preserves
other names that share a bit with the message. Any possible role in a later
field, duplicate, escape or exceeded limit uses normal role assignment.
Reindexing the configuration rebuilds the role mask.

When a record keeps the original line, the writer can store offsets into that
copy. This covers logfmt access logs and JSON objects without a separate message.
Every key and value must lie inside the retained bytes. Decoded escapes and
replacement values outside the line require separate storage. For short offsets a pair has at most 123
bytes in total and at most 63 bytes in either key or value. When all pairs
are short and each span follows the previous one by at most three bytes,
each field takes two bytes. Each byte stores a two-bit gap and a six-bit
length. The first gap starts at the beginning of the message. Larger gaps
and reordered spans can use four bytes per short field when the message
fits in 1,023 bytes. Other layouts can use eight bytes per field with
16-bit offsets and lengths. All three forms add a four-byte header with
the total key and value byte count for sizing outgoing requests.

Rows that fit the 95-byte value table still get a chance to share their
values. The writer also allows for sharing a last value of at least 16 bytes
when this would make a row fit or cost less than the offsets. If the table
is already in use, both the field names and the last value must match.
For logfmt, when the values and lengths alone exceed even the eight-byte
offset format, the writer keeps offsets. This leaves the table available
for other files when a long final field prevents packing.

**Recovery keeps only acknowledged decisions.** Native automatic joining
uses the checkpoint's `.voices` file. Custom remembered join modes use
`.joins`, with file identity, program fingerprint and per-stream evidence.
Neither saves captured message text. Replaying from the safe offset rebuilds
an open group. A changed join program closes the old group before the next
line, while a format change applies when an event is emitted. See
[reload and recovery](join.md#reload-and-recovery).

**Repeated JSON keys need no second look.** The pipeline remembers up to 64 key layouts of
complete objects with at most 31 members, counting null members that are not lifted. For each
lifted member it keeps the exact bytes between the previous lifted value and this one: the comma
or opening brace, any whitespace, the quoted name and the colon. The bytes after the last value
complete the layout. The texts share 12 KiB, and a single text takes at most 255 bytes a member
and 1,536 bytes in total. A null member that is not lifted belongs to the text, so an object with
and without a null has two layouts.

The scanner compares each text as a whole and parses every value anew. For texts up to 16 bytes,
two word comparisons cover everything, overlapping when necessary. Each container remembers, for
stdout and stderr, which layout the last line compared this way had, and the next line starts
there. At a mismatch the scanner looks for a layout that has the members so far in common and
continues like the line. The layouts are kept in order of their texts, so those with the same
first members are neighbours and a binary search finds the one that fits. In this order whitespace
and the letter `n` come after every byte that can start a lifted value. Otherwise `"ok":null,"x":`
would sort between `"ok":` and a line with `"ok":true`, and the search would miss the layout. If
none fits, ordinary scanning resumes at that member. This also handles escaped keys and unusual
whitespace.

After 16 lines in a row that no layout describes, the scanner searches only on every 16th line
of that container and stream, until a line has a known layout again. It still compares each line
with the last layout. This limits the cost of objects whose names never repeat, such as counters
with an ID as the name.

The message, severity and timestamp keys must match in order and the values must still qualify.
Other candidates for these roles, such as `message` beside `msg`, are fields of the layout.
When the first member and the number of members fit a layout, ordinary field names can still
change. The parser checks each changed name against the configured roles, updates whether the
names need sanitising, and rebuilds the key filter from the current names. If two names set the
same bit, normal field selection checks for duplicates.

A line that no layout describes is a candidate for a new one, unless two of its fields share a
name, it exceeds a limit, it holds a nested value that is parsed into a tree (see below), or it
has a preferred key for the message, severity or time whose value does not qualify. The pipeline
learns from every 7th such line. It waits for the 67th after a line that yields no layout, for
example because of an escaped name, and once it has to give up the least recently used layout to
make room. Both numbers are prime, so containers that write in turns all get their layouts.
Reloading the configuration discards them.

A full match with field values of at most 255 bytes gives the line a layout ID.
The scanner records the sum and maximum of the current decoded field lengths.
Restoring an implausible timestamp as a field clears that ID for the event.
Verified JSON and logfmt layouts identify the range of fields that could supply
a severity or HTTP status. Default severity inference reads their values in the
original order. A changed projection uses the full field list.

JSON objects of 16 to 1,024 bytes can also reuse field positions. The scanner
keeps two patterns per process, one for even lengths and one for odd lengths.
This lets a counter change width by one digit without displacing the previous
pattern. Each pattern is tied to a layout ID and checks the whole line,
including whitespace, punctuation, digit ranges, unescaped strings and skipped
nulls. The parser reads levels and timestamps from the current input and checks
the current field limits. A mismatch falls back to the key layouts. Another
layout takes over a pattern after 16 lines in a row, or when the pattern has gone unmatched for
up to 128 lines.

**A nested value becomes text without a tree.** The parser lifts an object or array as compact
JSON text. When the line already holds that text, without whitespace and with no escapes other than
`\"`, `\\`, `\b`, `\f`, `\n`, `\r` and `\t`, one pass checks the grammar and the depth, a second one
checks the UTF-8 encoding, and the field borrows the bytes. A value that differs only in whitespace
or other escapes is copied to scratch memory in one more pass, which drops the whitespace and
decodes those escapes. A line with such values can use a remembered layout. If a pass ends at a byte
that no JSON value can have there, for example because the line is cut or contains `NaN`, the line is
not JSON and nothing is read again. Only a value with invalid UTF-8, or one in a line longer than
the free part of the scratch block, is parsed into a tree and written anew.

**Redaction can skip short strings.** A key in a message needs room for a separator
and at least one byte of value. The shortest token shape is `Basic ` followed by four
encoded bytes, and the shortest URL with a password is `x://:p@`. The redactor computes
a minimum length from the configured rules. Even when the message is too short to scan,
the redactor checks structured field names so a secret field with a one-byte value is
still masked.

On arm64, when every key and token prefix is at least three bytes long,
the vector scan can skip checking the high bits of the second byte. This
can admit extra candidates. The redactor still checks each candidate
against the full key or prefix before accepting a match.

The redactor remembers whether any field name matches a rule for every verified
JSON layout and for the four fixed Spring fields. Changing the rules clears these
decisions. If the names are clear and all JSON values are shorter than the minimum,
only the message needs scanning. When a verified JSON layout places all the
values inside the original message and the names are clear, a negative scan
of that message also clears the values. A possible match, a separately
decoded escape or a separate message still requires the usual checks.
For a Spring header of up to 256 bytes from the PID
to the message, a single pass can screen the original field values and message
together. A possible match still requires the individual checks.

For logfmt messages starting with the first field's key, the redactor can check the
message and fields together. It must have searched the whole message and found no
possible secret key, token prefix or URL with a password. Each key and value must also
lie entirely inside those bytes. A possible match or a separately decoded field requires
individual checks.

**Queued records keep only the origin data their destinations need.** On a 64-bit build the
header occupies 32 bytes. The field count and reference count each fit in one byte. The pipeline
can attach up to 128 fields and send the record to eight sinks. Two more bytes hold the stream,
severity, flags and the number of bytes used for each field length. The last selected sink
takes the original reference. Each additional sink needs one more reference.

Cloud Logging and Elasticsearch with document IDs need the original end offset and a hash
of the input timestamp to distinguish entries across restarts. The pipeline checks the selected
destinations on each record. If any needs an ID, a single line retaining its input timestamp
stores just the four-byte offset when it fits. The encoder derives the hash from the record
timestamp. If parsing or restamping changed the timestamp, a second four-byte word holds
the original hash. Larger offsets and multiline records use a 16-byte block
after the fields for the offset, hash and line count. Multiline records keep this block
even when the offset is absent. Loki and OTLP estimate request sizes independently of it.

On reload, a replacement sink may need IDs for records queued without file positions.
The offset in the acknowledgement ring marks a safe checkpoint and can be the same
for several records. Instead, the replacement uses the full source sequence and a
process-local timestamp mixed with the record's read time. A leading `q` distinguishes
these IDs from file positions. They survive retries within the process.

The header reserves 24 bits for the difference between the source sequence number
and a per-source base. At a difference of 16,777,215 or more, the next record starts
a new base if no live record still uses the old one. Otherwise it stores the full
64-bit sequence at the end. These full sequences stay valid as the base moves.
Seeking the file leaves the base and its reference count intact, so an older record
can never acknowledge a new entry with the same low bits. The remaining byte
stores the size of everything after the message. At 255 bytes or more, a four-byte
size immediately after the message includes its own length. The queue can therefore
account for a record without walking its fields or consulting the current routes.

**Small records from busy files can share an allocation.** On any route,
records that fit in 240 bytes can share 1,624-byte pages. A source may open a
page at 32 references. If the last burst grew the acknowledgement ring to at
least 128 slots, four references suffice until the ring shrinks again. A page
with space left can accept more records even as the queue drains.

A byte after each record locates its page. Each record keeps its own source
reference and acknowledgement. The last release returns the page, even if
records drain out of order or a replacement sink expands a record. The pool
holds up to 2 MB. That bounds what a destination that is down can keep
resident when its few records share pages with many that another destination
has taken. No page opens while more than 64 KiB and more than an eighth of
the pool lie outside live, aligned slots. That counts gaps left by released
records. Separate allocations do not increase the budget.

The page size keeps these short-lived blocks apart from long-lived ones. musl
places groups of small blocks, such as file paths and names, inside blocks of
496, 1,008 and 2,032 bytes. Pages of 2,032 bytes would come from the same
memory, and one name still in use would keep a whole run of empty pages
resident. No group of small blocks lands among blocks of 1,632 bytes.

Once 4,096 records are live, messages of 16 to 251 bytes without fields can
share a prefix and suffix. A 2 KiB table holds eight example lines across all
sources. A second occurrence of the first 16 bytes can claim an unused slot.
The record stores a three-byte slot and length header followed by the differing
middle bytes. Only exact byte matches can be omitted. The slot stays immutable
until its last reference drains, including across a sink replacement. Batch
limits still use the full message length.

**Queued records can share field names, values and message prefixes.** Each pipeline allocates
up to five tables on demand. Logfmt, the fixed four-field Spring layout,
large raw JSON objects and JSON objects with mixed names each have their own table.
Other records use the general table. This lets a Spring batch share repeated fields
even while another file's queued JSON records use the general table. Each table holds
up to 512 bytes of length-prefixed names. A plain name has at most 64 bytes, starts with
a lower-case letter and continues with lower-case letters, digits and underscores. Names
such as `log.level`, `statusCode` or `_id` make an object mixed, and it uses a table only
if its layout is verified. Encoders still convert such a name for every record where the
destination requires it.

Records with at least two keys and one-byte field lengths can use a table through their
source. The source holds one pointer and counts its queued records using the table.
The table counts those sources. The first such record from a file connects the two and
the last one released disconnects them, even if the file was removed or its read position
reset in the meantime.

The table keeps the total number of name bytes used when sizing outgoing requests. Every
name and length must match in order. The Spring parser can identify the fixed sequence
`pid`, `application`, `thread`, `logger`. When both the table and the record have that
layout, the sizing pass only needs to check the value lengths. For an exact JSON layout
match it can use the sum from the scanner. Editing or masking clears the JSON ID.
For other layouts it checks each name as it goes. At the first mismatch or wide value it
continues counting from that field. A different set of names stays in its own record while the
table is in use. The same fallback handles large fields, allocation failure and a source still
using a previous pipeline's table.

For a JSON object without a separate message, the original line can repeat
almost exactly except for values such as a request ID. Once a source has at least
32 references, the writer can keep one such line in the raw JSON table. It
uses the space normally reserved for 32 value rows. The line must be 128 to
1,024 bytes with 2 to 20 lifted fields. Each value must be within the original
line and at most 95 bytes. The values plus their length bytes must exceed 95 bytes.

The first matching object with different values determines which fields later
records store inline. Earlier records still refer to the unchanged original.
The writer checks the verified layout ID, every value's position and length,
and every byte outside the varying fields, including whitespace. A mismatch
or a separately decoded value falls back to storing the line in the record.
Encoders restore the exact line by copying it and replacing the inline values.

If there is space after the names, the table can hold the last field's value too, between
16 and 255 bytes. In Spring logs this is often the same logger name on every line. A record
with an exact match stores just its length. When the iterator reaches the end of the values
immediately after a nonzero length, it finds the value just past the last name in the table.

When the values and their lengths take 6 to 95 bytes, the record can hold a one-byte
index instead. Once four slots are in use the minimum rises to 16 bytes.
If the last value already lives with the names, only its length counts
toward that limit. The table has 32 slots of 96 bytes each, including one byte for the
size of the packed values. A hash selects the first slot to try. An empty slot takes a
copy. A populated slot requires an exact match including the lengths. On a mismatch the
agent tries the next slot and then the slot halfway around the table from the first.
If all three probes miss, the record keeps its own copy. Occupied slots, names and the last value stay fixed
until all records using the table are released.

After eight consecutive collisions where no slot fits, the agent stores the next
120 eligible combinations directly in their records. This limits the cost for logs with
unique request IDs. Four-field combinations up to 32 bytes with a shared last value
use a separate fast path and keep checking the table during this pause.

Combinations up to 79 bytes leave at least 16 bytes free in the slot.
This space can hold 16 to 56 bytes of the message
in eight-byte increments. When at least 48 bytes are available, the agent waits
for a message at least that long before setting the prefix. This keeps a short
first message from limiting the saving for every subsequent record.

Each later record can reuse as many complete blocks as match, with a minimum
of two. The low five bits of the index select the slot. The high three bits count
the blocks this record shares. A count of one selects an alternate 56-byte prefix,
kept in spare space after the names and last value. The table stores the available prefix length
once per slot. The prefix can end inside a UTF-8 character since the encoder
reassembles the two parts before interpreting them.

All destinations can share prefixes on messages up to 4,064 bytes, including
across a sink replacement. Loki writes directly into the push. Other encoders
reuse their logfmt buffer and clear its cached layout before restoring a prefix.
Elasticsearch, Cloud Logging and OTLP count the restored prefix against the
batch limit. Longer messages can share a prefix only with a single Loki sink.
On reload, the agent expands those messages before handing them to any other
type of sink.

A logfmt line of at least 128 bytes with 2 to 32 pairs can store just the
values, their lengths, the line length and a quote mask. All destinations can
read the same packed record, including after a sink replacement.
Each key and value together must fit in 123 bytes. The writer
first verifies that the keys, separators and values reconstruct the exact message.
Repeated columns can occupy free slots when they save at least 64 bytes together.
An occasional different value stays inline. Two consecutive differences retire that
column from future comparisons. With verified field positions another slot can hold
the lengths, column references and quote mask, even when every value changes.
A one-byte index then replaces those per-record tags. A four-byte word holds both
the line length and the total size of the keys and values for request sizing.
Queued records keep their original slots through layout changes.

Elasticsearch, Cloud Logging, OTLP and stdout restore one line at a time in a
4,064-byte buffer. The bound includes the equals signs, quotes and separators.
Within a network batch, another record with the same immutable tag row can
reuse the line by replacing just the inline values. OTLP uses the full line
for UTF-8 validation and the original field sizes to estimate request space.

The table remains valid through configuration changes and pipeline shutdown until the last
record releases it. Live record bytes count the table once while in use. Queues charge each
record for its own storage. For packed logfmt and raw JSON, Elasticsearch, Cloud Logging
and OTLP count at least the header and restored line against the active batch
limit. This keeps small references to repeated columns from creating large
request buffers. Loki and OTLP include the full names and values when sizing requests.
The table also records which key lengths occur, modulo 16. Loki can skip a search for label
fields when no length matches. Any overlap still requires comparing the names.

When a Loki sink promotes a single field such as `response_code`, it can keep up
to 16 bytes of its raw value alongside the last stream index. A repeated value
can reuse that stream within the batch if the source, source serial and output
stream still match. Loki checks the first eligible field in each record before
reusing the index. Changes to pod metadata advance the source serial.

The Spring parser reuses the last timestamp with a time zone when every byte matches and the
next byte is a space. It recognises a single-digit PID and the usual ` ---` separator together.
It also remembers the span from the PID through the first closing bracket
and a padded logger column ending in a colon. Each span must match byte for
byte before the parser can reuse its field boundaries. All values come
from the current line.
It can copy the four standard fields together when they fit the configured
limits. Shorter layouts and fields that need truncation take the ordinary path. Searches
for closing brackets and the logger separator stop at the first newline so that a joined
stack frame cannot complete a malformed header.

When a sink queue drains, its read and write positions return to the start of the pointer
array. Repeated short bursts reuse the same pages even if the configured queue is much deeper.
While any record remains queued the positions still wrap around the array in order.

**Loki can size a short entry before writing it.** A metadata pair with at most 123 bytes of
key and value needs six bytes of protobuf framing. Compact logfmt and the two- and four-byte
offset forms guarantee that bound for every pair. A packed raw JSON layout records
whether every pair fits. Other records qualify when all fields together fit that bound.
If names need no changes and no fields can be omitted, the record already gives their total size.
With identity and severity available in the sink cache and no extra record markers, the encoder
can reserve the entire entry once and write the final length up front. It can do the same when
structured metadata is off. Other entries still have their length filled in after encoding.

Within one push, Loki can reuse up to 128 bytes of encoded metadata for each indexed set of
values on the short path. It saves the encoded length with each set so the next matching
entry can reserve space without counting the fields again.
The general encoder also keeps one set of up to 256 encoded bytes
for an indexed row whose field names need no changes. Both check the table address and row
index so different tables can use the same index. Identity, severity and record markers still
come from the individual record. Loki uses the running size estimate for a whole batch and
counts cut fields once when a push settles. Splitting a push starts a fresh count for the
smaller request.

Compact logfmt and raw JSON can reuse the short encoder's scratch space for one message and
its structured metadata, up to 2,048 bytes together. An identical immutable row of
tags guarantees the same names, quotes, field lengths and shared values. The encoder
overwrites each inline value in both copies. Switching to indexed metadata clears
the shared scratch space's lookup table. Consecutive entries in the same second
can also reuse the encoded seconds. The encoder updates the nanoseconds and the
timestamp length when the timestamp changes.

Loki uses Snappy to compress the protobuf request. After a match the encoder
looks for the next match immediately or one literal byte later. When table slots
overlap or positions wrap, it performs the lookups in order.

For filtered Elasticsearch bulk replies with `errors: false`, the agent can
check an array of identical create statuses (201) directly in the response
buffer. It verifies the complete reply before accepting it. Other shapes and
partial failures go through the full JSON parser.

The gzip encoder keeps four recent positions together in each bucket of its
64 KiB match table. LZ4 uses a 16 KiB table of 16-bit positions. Both encoders
verify the candidate bytes in the current window before emitting a copy.

**The network never blocks, and never buffers without a bound.** A sink hands its batch to a
non-blocking connection and gets "not now" until epoll reports it ready. A TLS handshake that must
read during a write suspends itself instead of spinning. Failed batches are retried indefinitely
with backoff. That is safe only *because* of backpressure: the data waits on disk, not in
memory.

The only blocking call, `getaddrinfo`, runs on a thread of its own. Meanwhile its connection is
connecting, against its connect timeout, and the loop goes on. All connections to one name share
one lookup. Before the cluster's DNS responds, a lookup takes ten seconds per name. On the loop,
that would mean ten seconds with nothing read, nothing sent and no probe answered. Answers are
cached for a minute and failures for ten seconds, so a down resolver does not delay every
reconnect on a sink's backoff. Where the thread cannot run, lookups run on the loop, and
`logagent_dns_block_ms_total` measures the cost.

A connection tries every address of an answer. Refused at one, it goes straight to the next.
After a timeout, the next attempt goes to the next address. The address last connected to is tried
first. Wherever IPv6 is configured, `localhost` is `::1` and then `127.0.0.1`, and a server bound
to `0.0.0.0` refuses the first.

The agent keeps connections between requests and closes them itself. It closes a connection idle
for the sink's `idle_timeout`: 30 seconds unless set, and shorter if an HTTP/1.1 server's
`Keep-Alive` header announces less. An HTTP/2 session gets a GOAWAY first. Servers and load
balancers close idle connections on their own schedules, and such a close can cross a request on
the wire. Closing first, below their schedules, prevents that.

A request in flight is quiet only while the server works on it. TCP keepalive probes a connection
after 30 seconds of quiet, 10 seconds apart. So a NAT or load balancer does not forget the
connection, and one whose other end is gone is dropped within a minute.

A kept connection can still close before any of the response arrives, when the server's idle
timeout is shorter than the agent's and unannounced. The request then goes again at once on a new
connection and is not counted as a failure. Any other loss is the destination's, retried with
backoff.

**Enrichment is an enhancement, never a dependency.** Pod labels come from a LIST and then a WATCH
against the apiserver: one connection per node, not a poll per pod. Where one watcher per node is
too many, a control plane watches the whole cluster once and streams each node its own slice.
Both roles are the same binary, and the agent cannot tell them apart: they fill the same cache and
serve the same four queries. When either is unavailable, records still ship with what the file's
path says, and nothing waits or is buffered for it. Only a *filter* on a label waits: "do not
collect this pod" and "cannot tell yet" differ, and only one is safe to guess.

Both watch clients look for newlines only in newly received bytes. They parse
complete events directly from the HTTP input and buffer only events that span
chunks. The frame limit includes the newline and applies across chunk boundaries.
Starting a fresh list discards any partial event. The event handler must copy
anything it needs to keep. When it returns, the reader resets the JSON arena,
releasing oversized allocations even if the watch then stays quiet.

**A change can be made without a rollout, and cannot be made quietly.** The control plane sends
routing *overrides*: rules every agent evaluates before its own table. Stopping a flood or
diverting one workload's logs is then a ConfigMap edit, not a pull request and a rollout to every
node. Three properties keep this safe:

- An override is looked up first and falls *through* to the ConfigMap when nothing matches, so it
  can only redirect what it names.
- No rule may match everything, because it would shadow the configured table entirely.
- An agent that cannot apply a document keeps the rules it already runs.

The overrides are stored in a ConfigMap, edited with kubectl. So they survive a rolling restart,
both control-plane replicas agree without talking to each other, and changing them takes the
Kubernetes permissions to edit that ConfigMap.

An agent keeps the source text, sink names and bound rules for each override
and LogConfig document. This lets rules survive replacement of the base
configuration. The YAML tree and the lists used to exclude resources are
temporary and are freed as soon as binding finishes.

**Credentials are asked for, never assumed.** The Cloud Logging sink gets its access token from
the GCE metadata server. Its own timer refreshes the token at 80% of its lifetime, so an idle node
does not wake up an hour later with expired credentials. Without a token, the sink holds its
records instead of dropping them: a cluster without Workload Identity set up yet backs up and logs
it, but loses nothing. Entries read for this sink carry an `insertId` based on the node,
the file and the record's position. This lets the server deduplicate a record replayed
after a restart. [Records moved on reload](config.md#sinks-1) can have temporary IDs.

**"I don't know yet" is a real answer.** A filter on a pod label cannot be evaluated before the
apiserver watch has seen the pod. The watcher does not guess: it defers the file and records the
offset it *would* have started from. Waiting costs nothing, because the file still starts in the
right place once the answer arrives. Routing does the opposite and never waits; see
[config.md](config.md#metadata-that-is-not-known-yet).

**Once it runs, it can do only what it needs.** After startup, with everything it opens up front
open and every listener bound, the agent applies Landlock and a seccomp filter to itself. From
then on it can read the pods directory, write beside its position file, and re-read its
configuration, secrets and trust anchors. Nothing else. It cannot execute anything, start a
process or thread, bind or listen, or use a handful of kernel interfaces it does not need. When
the agent starts opening something new at run time, the policy in `src/sandbox.c` must grow with
it; see [config.md](config.md#sandbox).
