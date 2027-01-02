# The NeuroMZ protocol 1

How clients talk to a NeuroMZ server: a binary protocol of its own over
one TCP connection, in the family of MySQL's client/server protocol, SQL
Server's TDS and Redis's RESP. This document is the whole protocol, down
to the byte: a client (or a server) can be written from it alone. The
reference server is [neuromz-server](https://github.com/mzprog/neuromz-server);
the reference client is the [`neuromz` program](https://github.com/mzprog/neuromz-cli)
in remote mode, through the C library `nmzp` in this repository. The
[test vectors](tests/vectors/) give canonical bytes for every frame and
payload form described here; the [conformance suite](conformance/) checks
a live server. The models are those of the
[NeuroMZ library](https://github.com/mzprog/neuromz).

This is protocol 1.2 (major 1, minor 2 in the handshake). The protocol's
number is its own, not the version of a program or a repository (§16).

Contents:
[1 conventions](#1-conventions) ·
[2 the connection](#2-the-connection) ·
[3 frames](#3-frames) ·
[4 payloads](#4-payloads-a-messagepack-subset) ·
[5 the handshake](#5-the-handshake) ·
[6 authentication](#6-authentication) ·
[7 requests](#7-requests-and-responses) ·
[8 byte streams](#8-byte-streams) ·
[9 events](#9-events) ·
[10 keep-alive and timeouts](#10-keep-alive-and-timeouts) ·
[11 errors](#11-errors) ·
[12 operations](#12-operations) ·
[13 objects](#13-objects) ·
[14 where models are kept](#14-where-models-are-kept-save) ·
[15 limits](#15-limits) ·
[16 versions and extensions](#16-versions-and-extensions) ·
[17 test vectors](#17-test-vectors) ·
[18 a session, byte by byte](#18-a-session-byte-by-byte)

## 1. Conventions

* **Byte order.** Frame headers (§3), the fixed start of the handshake
  frames (§5) and raw `float32` arrays (§4.4) are **little-endian**.
  Inside payloads, MessagePack's own numbers are big-endian, as the
  MessagePack specification defines them (§4).
* **Notation.** `u8`, `u16`, `u32`: unsigned integers of 1, 2, 4 bytes.
  Bytes are written in hexadecimal (`4e 4d`). In payload descriptions,
  `{"key": type}` is a MessagePack map; `str`, `int`, `float`, `bool`,
  `bin`, `nil`, `array`, `map` are the types of §4; `float` fields accept
  an `int` too (§4.3).
* **Names** of models and datasets: 1 or more characters `A-Z a-z 0-9 . _ -`,
  starting with a letter or digit, not ending in `.`, and not a Windows
  device name (`con`, `prn`, `aux`, `nul`, `com1`–`com9`, `lpt1`–`lpt9`,
  in any case, alone or before a dot). Names are case-sensitive. Anything
  else is the error `invalid_name`: names become file names on the server.
  A name has no fixed length (1.3, capability `no-fixed-limits`; it was at
  most 64 characters): a name that becomes a file name on the server (a
  model, a dataset, a version's `MODEL@LABEL`, a project, a user) is
  bounded by its file system's limit for a file name, less what the server
  adds to it (a model's longest file is `NAME@checkpoint.meta.json`), and a
  longer one is `invalid_name` with a message saying how long it is and how
  long it may be there. Tags, a HELLO's `client` and `version`, and the
  number of tags, validation datasets and an import's files have no fixed
  bound either. A client facing a server without `no-fixed-limits` keeps to
  the bounds of 1.2 itself before it sends: names of at most 64 characters
  (a version's label at most 24, `MODEL@LABEL` at most 64), at most 4 tags
  of up to 24 characters, 1–64 validation datasets and 1–16 files in an
  import; such a server refuses more (`invalid_name` or `bad_request`).
  Its message names what the server lacks, not a version (a 2.3.0-dev
  server may lack it too): "the server does not have the capability
  no-fixed-limits". The other bounds of 1.2 that 1.3 drops are noted where
  they are described ("1.2: at most …": a list's page, a job's datasets, a
  batch's announced jobs, an import's depth, the images of a call, a
  diffusion model's images, a generation's stop texts). A client does not
  keep to those itself: a server that has them (1.2, or a 2.3.0-dev server)
  refuses past them with its own message, which the client shows as the
  server wrote it.
* **Times** are `int` seconds since 1970-01-01 00:00 UTC; sizes are bytes;
  durations are seconds (`float` unless said otherwise). A number that is
  not finite (a NaN loss) is sent as `nil`.
* **Unknown map keys** are ignored by both sides: later additions bring new
  keys (§16).
* **Lists** are maps: `{"items": [...]}`.
* **Samples count from 0.**

## 2. The connection

The server listens on TCP port **6769** by default (N-R-M-Z on a phone
keypad). IANA lists 6769 for another service (ADInstruments GxP Server,
`adi-gxp-srvprt`), so a machine that runs that one configures another port
for the server and its clients. The conversation:

```
client                                  server
  | ---------- TCP connect -------------> |
  | <--------- GREETING (id 0) ---------- |   magic, version, nonce, auth methods, limits
  | ---------- HELLO (id 0) ------------> |   magic, version, client nonce, key id, proof
  |                                       |   (a password login: HELLO names the user, then
  |                                       |    CHALLENGE (salt) <- and PROOF -> , §5.5)
  | <--------- WELCOME (id 0) ----------- |   user, permissions, project, server proof   (or ERROR, close)
  | ---------- REQUEST (id 1) ----------> |
  | ---------- REQUEST (id 2) ----------> |   several requests at once
  | <--------- RESPONSE (id 2) ---------- |   answers in any order
  | <--------- RESPONSE (id 1) ---------- |
  | ---------- PING ---------------------> |
  | <--------- PONG ---------------------- |
  | ---------- TCP close ----------------> |
```

1. On accepting a connection the server sends GREETING at once. If it is
   at its connection limit it sends an ERROR `too_many_connections`
   (request id 0) instead and closes.
2. The client checks the greeting (magic, version, §5.4) and answers with
   HELLO within the handshake timeout (10 s on the reference server).
3. The server checks the hello and the proof (§6) and sends WELCOME, or an
   ERROR with request id 0 and closes.
4. After WELCOME, the client sends requests (§7). Either side may close
   the TCP connection at any time; requests in flight are then abandoned
   (a training job keeps running: jobs belong to the server, not to the
   connection).

Before WELCOME, the only frames are GREETING, HELLO, CHALLENGE, PROOF,
WELCOME and ERROR, each at most 65 536 bytes of payload. Anything else is a
`protocol_error`.

The protocol has no TLS of its own yet (§16.2): use it on a trusted
network, through an SSH tunnel or a VPN. Neither a token nor a password
travels (§6), but the rest of the conversation is readable on the path.

## 3. Frames

Everything after the TCP connect is a sequence of frames, in both
directions. A frame is a 12-byte header and a payload:

| offset | size | field | |
|---|---|---|---|
| 0 | 4 | `length` | `u32`, little-endian: the payload's size in bytes (the header not counted) |
| 4 | 1 | `type` | `u8`: the frame type, below |
| 5 | 1 | `flags` | `u8`: bit 0 = `MORE` (`0x01`); bits 1–7 must be 0 |
| 6 | 2 | `reserved` | must be `00 00` |
| 8 | 4 | `request id` | `u32`, little-endian |
| 12 | `length` | payload | |

Frame types:

| type | name | direction | request id | payload |
|---|---|---|---|---|
| `0x01` | GREETING | server → client | 0 | §5.1 |
| `0x02` | HELLO | client → server | 0 | §5.2 |
| `0x03` | WELCOME | server → client | 0 | §5.3 |
| `0x05` | CHALLENGE | server → client | 0 | a map: a password login's salt (§5.5) |
| `0x06` | PROOF | client → server | 0 | a map: a password login's proof (§5.5) |
| `0x10` | REQUEST | client → server | ≥ 1 | a map with `"op"` (§7) |
| `0x11` | RESPONSE | server → client | the request's | a map: the result |
| `0x12` | ERROR | server → client | the request's, or 0 | a map (§11) |
| `0x13` | DATA | both | the request's | raw bytes of a stream (§8), at least 1 byte |
| `0x14` | END | both | the request's | a map: the end of a stream (§8) |
| `0x15` | EVENT | server → client | the subscription's | a map (§9) |
| `0x16` | ABORT | client → server | the request's | empty |
| `0x20` | PING | both | any | 0–64 opaque bytes |
| `0x21` | PONG | both | the PING's | the PING's payload |

Type `0x04` is reserved for a future STARTTLS (§16.2); all other values are
unknown. CHALLENGE and PROOF appear only in a password login, between
HELLO and WELCOME. Rules for receivers:

* **Size.** A frame whose `length` is over the receiver's limit is an
  error before its payload is read: `frame_too_large`. The limit is
  65 536 bytes during the handshake and `max_frame` after it (§5.3, at
  least 65 536 bytes). The receiver does not read the payload: it sends
  ERROR (request id 0) and closes.
* **Unknown type**: `unknown_frame`, and the connection closes.
* **Flags or reserved bits set** that this version does not define, a
  frame in the wrong direction or out of place (a REQUEST before WELCOME,
  a second HELLO, a HELLO after WELCOME, a PROOF without a CHALLENGE,
  request id 0 on a REQUEST, an id that is already in flight on a
  REQUEST): `protocol_error`, and the connection closes.
* **Truncation.** A connection that closes in the middle of a frame has
  lost that frame; there is nothing to answer.

`MORE` says "more frames of this request follow from the same sender"; the
frame without `MORE` is the sender's last for that request (§7.2).

## 4. Payloads: a MessagePack subset

Structured payloads (every type except DATA, PING, PONG, ABORT, and the
first 12 bytes of GREETING and HELLO) are exactly one MessagePack value —
always a **map** at the top — encoded with the subset below. The
[MessagePack specification](https://github.com/msgpack/msgpack/blob/master/spec.md)
describes the same encodings; any MessagePack library can read and write
these payloads if it keeps to the subset.

### 4.1 The encodings

| first byte | type | then | value |
|---|---|---|---|
| `00`–`7f` | positive fixint | — | the byte, 0–127 |
| `80`–`8f` | fixmap | N = byte & `0f` pairs | map |
| `90`–`9f` | fixarray | N = byte & `0f` values | array |
| `a0`–`bf` | fixstr | N = byte & `1f` bytes | str |
| `c0` | nil | — | nil |
| `c2` / `c3` | false / true | — | bool |
| `c4` | bin 8 | `u8` N, N bytes | bin |
| `c5` | bin 16 | `u16` N (big-endian), N bytes | bin |
| `c6` | bin 32 | `u32` N (big-endian), N bytes | bin |
| `ca` | float 32 | 4 bytes, IEEE 754 binary32, big-endian | float |
| `cb` | float 64 | 8 bytes, IEEE 754 binary64, big-endian | float |
| `cc` / `cd` / `ce` / `cf` | uint 8 / 16 / 32 / 64 | 1 / 2 / 4 / 8 bytes, big-endian | int |
| `d0` / `d1` / `d2` / `d3` | int 8 / 16 / 32 / 64 | 1 / 2 / 4 / 8 bytes, big-endian, two's complement | int |
| `d9` | str 8 | `u8` N, N bytes | str |
| `da` | str 16 | `u16` N (big-endian), N bytes | str |
| `db` | str 32 | `u32` N (big-endian), N bytes | str |
| `dc` / `dd` | array 16 / 32 | `u16` / `u32` N (big-endian), N values | array |
| `de` / `df` | map 16 / 32 | `u16` / `u32` N (big-endian), N key-value pairs | map |
| `e0`–`ff` | negative fixint | — | the byte − 256, −32 to −1 |

**Not in the subset**, and invalid: `c1`, the extension types (`c7`, `c8`,
`c9`, `d4`–`d8`, including MessagePack's timestamp).

### 4.2 Validity

A payload is invalid (`bad_request` for a REQUEST's payload, `protocol_error`
for the others) when:

* it is not exactly one value: trailing bytes after the value, or a value
  cut short by the end of the payload;
* the top value is not a map;
* a map key is not a `str`, contains U+0000, or occurs twice in one map;
* a `str` is not valid UTF-8 (overlong forms, UTF-16 surrogates
  U+D800–U+DFFF, code points above U+10FFFF and stray continuation bytes
  are all invalid; U+0000 is valid);
* containers nest deeper than 32 (the top map is depth 1), or than the
  reader's own depth (below);
* it holds more than 262 144 values (every key, value and container counts
  one; a `str` or `bin` is one value however long), or than the reader's
  own count (below): larger arrays of
  numbers travel as a `bin` of them (§4.4), and a payload larger than a
  frame as a stream (§8.3) under the same rules;
* a `uint 64` is above 2⁶³ − 1 (every `int` fits a signed 64-bit integer,
  as in PHP, Java or JavaScript's BigInt);
* it uses a byte of §4.1's "not in the subset".

**Text that is not whole UTF-8 (1.3, round 6a).** A writer never sends a
`str` that is not valid UTF-8, whatever text it was given: a model's
generation that stops inside a character (a BPE model's tokens are bytes),
a label or a name read from a file, a record kept from an older program.
It sends such text with each maximal bad subpart (Unicode §3.9, "U+FFFD
substitution of maximal subparts") replaced by U+FFFD, and the rest as it
is. The reader stays strict: a payload with a `str` that is not valid UTF-8
is still invalid, so one bad byte would otherwise lose the whole answer or
event (a `jobs.list` of a job with a BPE sample). The C library's writers
(`nmzp_mw_str`, `nmzp_mw_strn`, `nmzp_mw_key`) do this; bytes that must
arrive exactly travel as `bin` (§4.4).

Readers must not trust counts: an array that claims 4 billion values in a
payload of 20 bytes is simply cut short (every value takes at least one
byte).

**Larger payloads (1.3, capability `payload-limits`).** 262 144 values and
depth 32 are the defaults. A server that announces `payload-limits` says
in WELCOME (§5.3) the `max_values` and `max_depth` its requests may hold
(the reference server's `[limits] max_payload_values` and
`max_payload_depth`, the defaults unless its admin sets others); a
request past them is `bad_request` (a client should not send it: the
reference client refuses it itself, `too_large`). A client that reads
more says so in its HELLO (§5.2, `max_values` and `max_depth`, sent only
when above the defaults). The server never sends a client more than the
client said it reads, or the defaults when it said nothing: an answer
past them is `payload_too_large`, saying which limit, so a client that
never heard of this receives what it always could. Asking for less (a
smaller page of a list: `limit`, §7.5) gets the same items in more
answers.

### 4.3 Canonical form

Writers should write, and the reference implementation and the test
vectors do write:

* integers in their shortest form: 0–127 positive fixint; −32 to −1
  negative fixint; otherwise the smallest of `uint 8/16/32/64` for
  non-negative values and of `int 8/16/32/64` for negative ones
  (200 → `cc c8`, −33 → `d0 df`, 65 536 → `ce 00 01 00 00`);
* the shortest header for each `str`, `bin`, `array` and `map`;
* every `float` as `float 64` (readers accept `float 32` as well);
* map members in the writer's order (readers must not depend on order).

A field documented as `float` accepts an `int` (2 is 2.0). A field
documented as `int` accepts a `float` whose value is a whole number. Booleans
are `bool`, not 0 and 1.

### 4.4 Raw arrays of numbers

Large arrays of numbers (model outputs, inputs) may travel as a `bin`
holding IEEE 754 binary32 values, **little-endian**, packed one after
another (4 bytes each, no header, no padding) — the bytes a C `float[]`
has on every common machine. Such fields say `bin (f32)` below and come
with their shape. A PHP client reads them with `unpack('g*', $bytes)`.
Never re-encoded: the bytes are the numbers. Two more are packed the same
way (1.1): `bin (f64)`, IEEE 754 binary64 values (8 bytes each; PHP
`unpack('e*', $bytes)`), for numbers that keep a double's precision, and
`bin (i32)`, two's-complement 32-bit integers (4 bytes each), for the ids
of tokens and classes.

### 4.5 Sizes past 2³¹ − 1 (1.3)

Every `int` is 64-bit (§4.2), and so is every size on the wire. Programs
before NeuroMZ 2.3 kept some sizes of data in 32 bits, though: a
dimension or a shape, a count of rows, samples, elements, values,
parameters or tokens, and an index or offset counted in those. Read by
such a program, a value past 2³¹ − 1 (2 147 483 647) is cut, and one past
2³² can come out as a small number that looks right. So each side says
whether it reads them whole (capability `wide-sizes`):

* A server that announces `wide-sizes` (greeting and
  `server.capabilities`) reads every size of data in a request whole.
* A client says `"wide_sizes": true` in its HELLO (§5.2) to such a server
  when it reads every size of data in answers and events whole.
* Neither side sends a size of data past 2³¹ − 1 (or below −2³¹) to a peer
  that did not say it reads them: a client not to a server without
  `wide-sizes`, a server not to a client whose HELLO had no
  `wide_sizes`. The newer side refuses that one request instead, with
  `payload_too_large` (§11), whose message says which size is too large
  and what the other side lacks, by name, not by a version (a 2.3.0-dev
  program may lack it too): "the server does not have the capability
  wide-sizes" from a client, "the client's HELLO did not say wide_sizes"
  from a server. A client refuses before it sends the request (the server
  never sees it), a server as the request's ERROR (a stream or a subscription that would carry one ends
  with it). The connection stays open, and everything within 32 bits works
  as before. One answer is not refused whole: `jobs.list` (1.3) lists every
  job, and a job with such a size is listed without it (the keys left out,
  as a job without them; a stored result or partial result holding one
  left out whole), its other keys as they are. `jobs.retry` checks the job
  as the retry makes it (from the start), not as it was.
* Byte sizes of streams and files — an upload's or a download's `size`
  and `offset`, `request_size`, `response_size`, END's `size`,
  `max_message` (§8) — and times are not sizes of data in this sense:
  every 2.x reads them in 64 bits, and they need neither side's word.
* The two answers whose bytes hold sizes of data in 32 bits —
  `models.parameters`' stream (§12.2) and `models.survival`'s `n_keep`
  (§12.6) — keep that layout whenever every number in them fits it. Only
  when one does not do they carry 64-bit numbers instead, and the answer's
  map says `"wide": true`; that goes only to a client that said
  `wide_sizes`, and another one gets `payload_too_large` as above. A client
  reads 64-bit numbers there exactly when `"wide"` is true.

Older peers ignore the capability and the HELLO key (§1, §16), so a 2.3
peer and an older one keep to 32 bits between them and say so when
something does not fit.

## 5. The handshake

### 5.1 GREETING (server → client)

The payload starts with 12 fixed bytes, then a map:

| offset | size | field |
|---|---|---|
| 0 | 8 | magic: `4e 4d 5a 50 0d 0a 1a 0a` (`"NMZP\r\n\x1a\n"`) |
| 8 | 2 | `u16` little-endian: the highest protocol major the server speaks (1) |
| 10 | 2 | `u16` little-endian: its minor (2) |
| 12 | … | a map (§4) |

The magic is fixed for every version, so a client can tell a NeuroMZ
server from anything else before it parses a payload whose encoding might
belong to a later major version. The `\r\n` and `\x1a` bytes show a
connection that mangles line ends or stops at a DOS end-of-file byte.

The map:

| key | type | |
|---|---|---|
| `"server"` | str | the server program (`"neuromz-server"`) |
| `"version"` | str | the program's version (`"2.1.0"`), not the protocol's |
| `"min_major"` | int | the lowest protocol major it accepts (1) |
| `"auth"` | str | `"hmac-sha256"` (§6.1) or `"none"` (every client is `anonymous`) |
| `"auth_methods"` | array of str | every method the server takes: `"hmac-sha256"` (a token), `"password"` (§6.2); empty with `"none"`. A client that finds no `auth_methods` reads `auth` alone |
| `"nonce"` | bin | 32 random bytes from the operating system, new for every connection |
| `"max_frame"` | int | the largest frame payload it accepts after the handshake (≥ 65 536) |
| `"capabilities"` | array of str | what it supports beyond the core (§16.1) |
| `"status"` | str | `"ok"`, or `"stopping"` when it is shutting down |

The greeting is all an unauthenticated peer learns: a health probe
connects, reads it, checks `status` and closes. Devices and
limits are told only after authentication (`server.capabilities`).

### 5.2 HELLO (client → server)

The same 12 fixed bytes (magic, then the protocol major and minor the
client will speak), then a map:

| key | type | |
|---|---|---|
| `"client"` | str | the client program (`"neuromz-cli"`); any length (1.3; at most 64 bytes before: an older server cuts a longer one in its log) |
| `"version"` | str | its version; any length (1.3; at most 32 bytes before) |
| `"auth"` | str | `"hmac-sha256"`, `"password"` or `"none"` |
| `"key_id"` | bin (8) | with `hmac-sha256`: which token (§6.1) |
| `"nonce"` | bin (32) | with `hmac-sha256` or `password`: 32 random bytes of the client's |
| `"proof"` | bin (32) | with `hmac-sha256`: the client's proof (§6.1) |
| `"user"` | str | with `password`: the user name (the rules of names, §1) |
| `"max_frame"` | int | optional: the largest frame payload the client accepts (≥ 65 536); the server's frames stay within it and its own `max_frame` |
| `"max_message"` | int | optional (1.1): the largest answer the client takes as a stream when it does not fit a frame (§8.3); sent to a server that announces `large-messages` |
| `"wide_sizes"` | bool | optional (1.3): `true` = the client reads sizes of data past 2³¹ − 1 whole, so the server may send them (§4.5); sent to a server that announces `wide-sizes`. Without it the server sends none |
| `"max_values"` | int | optional (1.3): the most values the client reads in one payload, when more than 262 144 (§4.2); sent to a server that announces `payload-limits`. Without it the server sends at most 262 144 |
| `"max_depth"` | int | optional (1.3): the deepest nesting the client reads, when more than 32 (§4.2); as `max_values` |
| `"split"` | bool | optional (1.3, round 6a): `true` = the client sends and reads messages split (§8.4), so nothing is refused for its size; sent to a server that announces `split-messages`. Without it the server keeps the limits above |

### 5.3 WELCOME (server → client)

A map:

| key | type | |
|---|---|---|
| `"protocol"` | str | the version both now speak, `"MAJOR.MINOR"` (`"1.2"`; `"1.1"` with a 1.1 client, `"1.0"` with a 1.0 one) |
| `"user"` | str | the user: the token's or the password's (`"anonymous"` without authentication) |
| `"permissions"` | array of str | the session's scope: `"read"`, `"train"`, `"admin"` (§6.5) |
| `"proof"` | bin (32) | with `hmac-sha256` or `password`: the server's proof (§6) |
| `"session"` | str | the connection's id, as the server's log names it |
| `"auth"` | str | the method used: `"hmac-sha256"`, `"password"`, `"none"` |
| `"project"` | str | the user's default project: requests without `"project"` act in it (§7.1) |
| `"max_frame"` | int | the limit for frames the client sends (as in the greeting) |
| `"max_frame_out"` | int | the limit the server keeps to in what it sends (the smaller of both) |
| `"max_message"` | int | with `large-messages` (1.1): the largest request the client may send as a stream (§8.3) |
| `"max_message_out"` | int | with `large-messages`, to a client that gave `max_message`: the largest answer the server sends as a stream (the smaller of both) |
| `"max_inflight"` | int | requests the client may have in flight at once (§7.3) |
| `"idle_timeout"` | int | seconds without frames, and nothing in flight, before the server closes (§10) |
| `"heartbeat_s"` | int | the server answers a PING within this many seconds while the connection lives (§10) |
| `"max_values"` | int | with `payload-limits` (1.3): the most values a request may hold (§4.2) |
| `"max_depth"` | int | with `payload-limits` (1.3): the deepest nesting a request may hold (§4.2) |
| `"split"` | bool | `true` (1.3, round 6a) when the HELLO said `split` and the server has `split-messages`: from now on a message past the other side's limits goes split, both ways (§8.4) |

### 5.4 Versions

The handshake carries a major and a minor version. The major is the
protocol's number (1 here), and majors are incompatible with each other.
The minor counts the additive releases of a major: 0 for 1.0 (NeuroMZ
2.0), 1 for 1.1 (NeuroMZ 2.1), 2 for 1.2 (NeuroMZ 2.2). It gates nothing: additions within a major
come as capabilities and as operations, map keys and error codes that
older peers ignore (§16), and the minor only says which release both
peers share. The rules below say what a peer does with a minor it does not
know.

* The **client** reads the greeting's magic first: anything else means the
  peer is not a NeuroMZ server (one that sends nothing first, an HTTP
  server for one, makes the client's wait for a greeting time out). It then
  chooses a major in
  [`min_major`, the greeting's major] that it speaks — the highest one — and
  the minor: the smaller of its own and the server's when the majors are
  equal, its own otherwise. If there is none, it closes and says so ("the
  server speaks protocol 1.0 to 2.1; this client speaks 3").
* The **server** checks the hello's magic (`bad_magic` otherwise) and its
  major (`unsupported_version` unless it is in [`min_major`, its major]),
  answering with ERROR, request id 0, and closing. The error's `details`
  carry `{"min_major": int, "major": int, "minor": int}`. WELCOME confirms
  the version both now speak. A hello whose minor is higher than the
  server's is accepted at the server's minor.
* A server that receives `GET `, `POST`, `PUT `, `HEAD`, `DELE` or `OPTI`
  as its first four bytes (an HTTP client) answers with ERROR
  `protocol_error` saying that it speaks the NeuroMZ protocol, not HTTP, and
  closes.

### 5.5 A password login: CHALLENGE and PROOF

A client that logs in with a password (`"auth": "password"` in HELLO, with
`"user"` and `"nonce"`, without `key_id` and `proof`) needs the user's salt
before it can prove anything, so this login takes one more round trip:

```
S: GREETING   {"auth_methods": ["hmac-sha256", "password"], "nonce": Ns, ...}
C: HELLO      {"auth": "password", "user": "alice", "nonce": Nc, ...}
S: CHALLENGE  {"salt": bin (16), "iterations": 600000}
C: PROOF      {"proof": bin (32)}
S: WELCOME    {"user": "alice", "proof": bin (32), "project": "alice", ...}   (or ERROR, close)
```

* **CHALLENGE** (`0x05`, server → client, request id 0): `{"salt": bin,
  "iterations": int}`, the user's salt (16–64 bytes) and PBKDF2 iteration
  count. A client refuses a challenge outside 16–64 bytes of salt or
  4 096–10 000 000 iterations (fewer than RFC 7677's minimum would make a
  recorded login cheap to attack), and closes.
* **PROOF** (`0x06`, client → server, request id 0): `{"proof": bin (32)}`,
  `proof_c` of §6.2.
* An unknown user name gets a CHALLENGE as well — with a salt derived from
  the name and a secret of the server's, the same at every attempt — and
  its PROOF fails like a wrong password: the answers do not tell which
  names exist.

## 6. Authentication

Two methods, each a challenge and response in which the secret never
travels: tokens (`hmac-sha256`, §6.1) and passwords (`password`, §6.2). A
server announces in `auth_methods` which it takes: a server with only a
tokens file takes tokens, one with user accounts takes passwords and its
users' API tokens (which are tokens of §6.1), and one may take both.

### 6.1 Tokens: challenge and response

Tokens are strings (the reference server makes `nmz_` and 48 hexadecimal
digits: 192 random bits). The server does not keep tokens: it keeps
`SHA-256(token)`. That hash is the key of a challenge and response, so the
token never crosses the network:

```
K        = SHA-256(token)                                       32 bytes; token = its bytes (UTF-8)
key_id   = first 8 bytes of HMAC-SHA256(K, "neuromz key id")
proof_c  = HMAC-SHA256(K, "neuromz client proof" || Ns || Nc)  32 bytes
proof_s  = HMAC-SHA256(K, "neuromz server proof" || Ns || Nc)  32 bytes
```

`Ns` is the greeting's `nonce`, `Nc` the hello's, `||` concatenation; the
labels are their ASCII bytes, without a terminating NUL. HMAC-SHA256 is
RFC 2104 with SHA-256 (block size 64 bytes); the vectors of RFC 4231 test
it (and [`tests/vectors/auth.json`](tests/vectors/auth.json) the whole
derivation).

1. The client computes `K`, `key_id`, draws `Nc` (32 bytes from the
   operating system's random generator) and sends `key_id`, `Nc` and
   `proof_c` in HELLO.
2. The server looks `key_id` up among its tokens' keys (comparing with
   every entry, without stopping at a match), computes `proof_c` with the
   key it found and compares it with the client's in constant time. A
   wrong key id and a wrong proof get the same answer: ERROR
   `unauthorized` ("the token is not valid"), request id 0, and the
   connection closes.
3. Otherwise the server sends WELCOME with `proof_s`. The client checks it
   (constant time) and closes the connection if it is wrong: the peer is
   not the server that holds its token.

With `"auth": "none"` in the greeting, the server accepts every client as
the user `anonymous` with every permission. A client that was given a
token must refuse such a server unless its user asked for it: an attacker
on the path could otherwise rewrite the greeting and pose as the server
(the reference client says so and stops).

A user's **API token** is a token like any other (§6.1); the server keeps
its `K` with the user it belongs to, its scope (`read`, `train` or `admin`,
never more than its user's) and an optional expiry. A client may draw the
token itself and send only `K` when it creates one (`tokens.create`,
§12.7), so the token never travels at all.

### 6.2 Passwords

The server keeps, per user, a salt, an iteration count and two keys
derived from the password — never the password, never what a client
needs to log in:

```
SaltedPassword = PBKDF2-HMAC-SHA256(password, salt, iterations, 32)   RFC 8018; password = its UTF-8 bytes, not normalised
ClientKey      = HMAC-SHA256(SaltedPassword, "neuromz client key")
StoredKey      = SHA-256(ClientKey)                                       the server keeps StoredKey
ServerKey      = HMAC-SHA256(SaltedPassword, "neuromz server key")        ... and ServerKey
AuthMessage    = "neuromz password" || Ns || Nc || u8 len(salt) || salt || u32 le iterations || user
proof_c        = ClientKey XOR HMAC-SHA256(StoredKey, AuthMessage)        PROOF
proof_s        = HMAC-SHA256(ServerKey, AuthMessage)                      WELCOME
```

This is SCRAM's construction (RFC 5802, as SCRAM-SHA-256 of RFC 7677 uses
it) with the protocol's own labels and framing. The client runs PBKDF2 (the
slow part) and sends `proof_c`; the server computes `HMAC(StoredKey,
AuthMessage)`, recovers `ClientKey = proof_c XOR` that, and checks in
constant time that `SHA-256(ClientKey)` is its StoredKey; then it sends
`proof_s`, which the client checks: the server proves it holds ServerKey.
The server never runs PBKDF2 to log anyone in. A wrong password, an
unknown user and a user without a password get the same ERROR
`unauthorized` ("the user name or the password is not valid"), and the
connection closes. [`tests/vectors/auth.json`](tests/vectors/auth.json)
has the whole derivation for a test user, and PBKDF2's own vectors (RFC
7914 §11, and RFC 6070's inputs with SHA-256).

**Setting a password.** `users.create` and `users.passwd` (§12.7) take the
**verifier** — salt, iterations, StoredKey and ServerKey — computed by the
client, not the password. The iteration count must be at least what the
server asks for (`server.capabilities` → `authentication` →
`password_iterations`; 600 000 on the reference server).

### 6.3 Failures and locks

A server counts failed logins per user name — existing or not, so a lock
tells nothing either — and per address. After too many (the reference
server: 5 for a name, 20 for an address, within twice the lockout) it
refuses further attempts for a while, doubling for each lockout in a row:
ERROR `too_many_failures` (109, request id 0, the connection closes) with
`details`: `{"retry_after_s": int}`, sent before anything is checked, so
a locked name cannot be tried at all. A server may keep its locks in
memory only.

### 6.4 What it protects, and what not

* **The token is never sent.** A passive eavesdropper sees `key_id`, the
  nonces and two proofs: not enough to compute a proof for another
  connection, whose server nonce will differ.
* **No replay.** Both nonces are fresh for every connection; a recorded
  HELLO is worthless against a new greeting.
* **Mutual.** The server proves it holds `K` (`proof_s`), so a client can
  tell when it reached the wrong server.
* **The tokens file is the secret.** `K` is what a client needs: whoever
  reads the server's tokens file (`sha256:` lines) can authenticate as any
  of its users with this protocol. It cannot recover the tokens themselves
  (a SHA-256 preimage), so a token used elsewhere is not exposed. Keep the
  file readable by the server's account only.
* **Guessing offline.** A recorded handshake lets an attacker test
  candidate tokens at the speed of SHA-256. Against the reference server's
  192-bit random tokens that is hopeless; a short hand-written token
  (the tokens file accepts 16 characters and more) could fall. Use
  generated tokens.
* **Sessions are not protected.** After the handshake nothing is encrypted
  or authenticated: an attacker who can change traffic on the path can
  read models and data, alter answers, or take over the connection after
  WELCOME. `key_id` is constant for a token, so a passive observer can
  tell connections of the same token apart from others. TLS (§16.2) will
  close these gaps; until then, a trusted network, an SSH tunnel or a VPN.
* **Passwords: the password never travels, and neither does ClientKey.**
  An eavesdropper sees the salt, the iterations and both proofs; each
  guess of the password costs it the full PBKDF2 (600 000 HMACs on the
  reference server), so a good password holds, a weak one does not. An
  attacker on the path can lower the iterations it sends to 4 096 (the
  client's floor) to make its offline guessing cheaper; it still cannot
  log in.
* **The accounts file is not password-equivalent** (unlike the tokens
  file): StoredKey and ServerKey do not log anyone in. Whoever reads it can
  pose as the server to the clients (ServerKey) and guess passwords
  offline at PBKDF2 cost. Whoever reads it **and** records a login can
  recover that user's ClientKey from the proof and log in as them, as in
  SCRAM. Keep it readable by the server's account only.
* **A verifier travels when a password is set.** `users.create` and
  `users.passwd` carry StoredKey and ServerKey in the clear: on an
  untrusted path, set passwords through an SSH tunnel, or on the server's
  machine (`neuromz-server --create-admin` never uses the network).
* **API tokens** have the properties of the tokens above; an expired or
  deleted one fails like a wrong one.

### 6.5 Permissions, projects and roles

Models, datasets, jobs and batches live in **projects**, namespaces of
their own: a name is unique within its project. Every user has a default
project (WELCOME's `project`); a request names another with `"project"`
(§7.1). A user's **role** in a project decides what they may do there:

| role | allows |
|---|---|
| `reader` | every listing and description; `predict`, `test`, `generate`, `trace`; downloading files; subscribing to jobs |
| `trainer` | `reader`, and creating, uploading, overwriting and deleting **one's own** models and datasets, starting, cancelling and retrying **one's own** jobs |
| `owner` | `trainer` on everyone's things in the project, its settings (§12.9), its members, deleting it |

The session's **scope** (WELCOME's `permissions`) caps the role: `read`
reads in every project, whatever the role; `train` gives the role in full;
`admin` (an administrator of the server) is owner of every project and
manages users. A project one is no member of does not exist as far as one
can tell: `not_found`, never `forbidden`. A role or scope that is too low:
`forbidden`. A server with a tokens file and no accounts has one project,
`"default"`, and each token's permission is its role there (`read` →
reader, `train` → trainer, `admin` → admin).

## 7. Requests and responses

### 7.1 A request

A REQUEST frame's payload is a map with the operation's name and its
arguments:

```
{"op": "models.describe", "name": "xor"}
```

`"op"` is a `str` (§12 lists them); unknown arguments are ignored; a
missing or mistyped argument is `bad_request`; an unknown operation is
`unknown_operation`. Every operation on models, datasets, jobs and
batches takes an optional `"project"` (str): the project it acts in,
the session's default project (WELCOME) without it (§6.5). The client chooses the request id: any `u32` but 0
that is not in flight on this connection. Clients should not reuse ids on
a connection (a counter from 1 does).

### 7.2 Its answer

For every request the server sends one or more frames with the request's
id; the last one has `MORE` clear and **ends the request**:

| the request | the server sends |
|---|---|
| most operations | RESPONSE |
| a download (§8.2) | RESPONSE (`MORE`), DATA (`MORE`) …, END |
| a subscription (§9) | RESPONSE (`MORE`), EVENT (`MORE`) …, EVENT without `MORE` |
| an answer larger than a frame (§8.3) | RESPONSE (`MORE`), DATA (`MORE`) …, END |
| any of them, on failure | ERROR — at any point, always the last frame |

An ERROR never has `MORE`. After the last frame the id is free.

### 7.3 Several at once

A client may send further requests without waiting: up to `max_inflight`
(WELCOME) at once; one more gets ERROR `too_many_requests` on its id and
the connection stays open. Answers come in whatever order the work
finishes, and frames of different requests interleave (a large download
does not hold up a small answer: it travels in DATA frames). A request is
in flight from its REQUEST until the server's last frame for it.

### 7.4 ABORT

ABORT (empty payload) with a request's id asks the server to stop it: an
upload that the client gives up, a download it no longer wants, a
subscription it is done with (that is how one unsubscribes). The server
ends the request with ERROR `cancelled` — unless its last frame was already
on the way, in which case the ABORT is ignored. A client that sent ABORT
keeps reading until the request's last frame. An ABORT of an inference
request that is already computing may only take effect when it finishes.
(Stopping a training job is the operation `jobs.cancel`: a job is not a
request.)

The server ignores DATA, END and ABORT frames whose id is not in flight:
they may have crossed the request's last frame on the wire.

### 7.5 Lists in pages

Every listing (`models.list`, `datasets.list`, `jobs.list`,
`batches.list`, `projects.list`, `users.list`, `tokens.list`) answers
with a page:

```
C: {"op": "jobs.list", "limit": 1000}
S: {"items": [...1000 jobs...], "next": "j2417", "total": 3416}
C: {"op": "jobs.list", "limit": 1000, "cursor": "j2417"}
S: {"items": [...], "next": "j1417", "total": 3416}
```

`limit` (int, 1 or more) is the most items in the
answer (default: 1 000 for models and datasets, 100 for the others);
`cursor` (str) is the previous
answer's `next`; `next` is nil on the last page; `total`, where given,
counts every item that matches. A cursor is opaque to the client. A
`limit` below 1 is `bad_request`. A `limit` above the server's page
limit gets a page of the page limit, with `next` for the rest (1.3,
capability `no-fixed-limits`; before, a larger `limit` was `bad_request`
"limit is 1 to 1000"): a client follows `next` until it is nil, and a
page may hold fewer items than it asked for. `server.info`'s
`limits.max_page` (1.3) says the page limit for the client that asks.

The page limit is 1 000 unless the server's admin sets another (1.3: the
reference server's `[limits] max_page`, 1 or more; 1.2: always 1 000).
A client that does not send `wide_sizes` in its HELLO (§5.2: every
client of 1.2, the reference programs of round 4a or older) asks for
1 000 items in one request and may read one page only: for it the page
limit is never less than 1 000, whatever the setting. A page of 1 000 short objects
stays far below a payload's 262 144 values (§4.2), so a list can always
be read, however long it grows; a much larger page of large objects
may not be. (`tokens.list`
answers with every token of the user in one page, `next` nil: a user has
few.)

## 8. Byte streams

Model files, datasets and traces travel as streams of DATA frames, so
that a large file never needs a large frame and other requests keep
moving between its chunks.

* A **DATA** frame's payload is raw bytes, at least one, at most the
  receiver's `max_frame`. The reference implementations send 256 KiB
  chunks.
* An **END** frame closes the stream: `{"size": int, "sha256": bin (32)}`
  — the number of bytes in all the stream's DATA frames and their SHA-256.
  The receiver checks both.

### 8.1 Uploads (client → server)

```
C: REQUEST  MORE   {"op": "datasets.upload", "name": "xor", "format": "csv", "size": 24}
C: DATA     MORE   30 2c 30 2c 30 0a ...            (24 bytes in all, in one or more frames)
C: END             {"size": 24, "sha256": <32 bytes>}
S: RESPONSE        {"dataset": {...}, "created": true}
```

The REQUEST has `MORE` set and gives the stream's `size` in advance, so
the server can refuse a file it will not take before it arrives: one that
does not fit the user's or the project's storage quota, or the server's
disk, is `quota_exceeded` before its first byte, with the size, the use
and what is free in the message (§15). The server may answer with ERROR
before END (`quota_exceeded`, `forbidden`, `conflict`, …); the client then stops sending DATA for that
request (frames already sent are ignored, §7.4). A size or hash that does
not match END is `integrity_error`. A `datasets.upload` may name its file's
`"sha256"` (str, 64 lowercase hex digits) without a resume too: the server
checks the stored file against it at END (`integrity_error` otherwise,
nothing stored), so a file that changed between the client's hashing and
its sending is refused (1.1; a 1.0 server checks it only for a compressed
or resumed upload). An operation that takes a stream sent
without `MORE`, or one that takes none sent with it (but as a request
larger than a frame, §8.3), is `bad_request`.

**Resuming** (capability `upload-resume`). A `datasets.upload` with
`"resume": true` names the whole file — `"sha256"` (str, 64 lowercase hex
digits) and `"size"` (its bytes) — and says where its stream starts:
`"offset"` (int, default 0). The stream carries the file's bytes from
`offset` on; END's `size` and `sha256` are the stream's, as always. The
server writes the bytes as they arrive, so when the link goes it keeps what
arrived, for 24 hours, by project, user, dataset name, SHA-256 and size;
`datasets.upload_offset` (§12.3) says how many. A client that lost its
connection asks for the offset and sends the rest:

```
C: REQUEST         {"op": "datasets.upload_offset", "name": "m", "size": 80000000, "sha256": "9f2c..."}
S: RESPONSE        {"offset": 31457280, "size": 80000000}
C: REQUEST  MORE   {"op": "datasets.upload", "name": "m", "format": "csv", "size": 80000000,
                    "resume": true, "offset": 31457280, "sha256": "9f2c..."}
C: DATA     MORE   ... (the 48542720 bytes from offset 31457280)
C: END             {"size": 48542720, "sha256": <the stream's>}
S: RESPONSE        {"dataset": {...}, "created": true}
```

At END the server checks the whole file against `sha256` (`integrity_error`
otherwise: the kept bytes go and the upload starts again from 0). An
`offset` beyond what it holds is `conflict` (its message says how many it
holds). A resumed upload takes the file over from any connection still
writing it (one the server does not know to be lost yet): that one's next
DATA ends its request with `conflict`. ABORT gives the bytes up. A server
without the capability ignores `resume` and takes the stream as the whole
file, so a client checks the capability first.

**Compressed** (capability `upload-zstd`). A `datasets.upload` with
`"encoding": "zstd"` carries one zstd frame (RFC 8878) instead of the raw
bytes: the frame of the file's bytes from `offset` on (from 0 without a
resume). Every number of the upload still counts the original bytes:
`size` is the file's size (as above), `offset` and
`datasets.upload_offset` are offsets in the original file, and
`"sha256"` (optional without a resume; checked when given) names the
original file. END's `size` and `sha256` are the stream's, the
compressed bytes on the wire, as always. The server decodes as the DATA
frames arrive and keeps the decoded bytes; a resumed upload sends a new
frame of the rest. The stream must decode to exactly `size - offset`
bytes, in one frame with nothing after it (`integrity_error` otherwise,
also for a damaged frame; the server stops decoding at that size, so a
small stream cannot make it write more), and the frame's window may not
exceed the server's limit (`payload_too_large`; the reference server
takes up to 128 MiB, what `zstd --long=27` writes, and says so in the
error). `encoding` other than `"zstd"` is `bad_request`, and so is any
encoding on a server that announces no `upload-zstd`. Dedup, the
dataset's SHA-256 and every cache stay keyed on the original bytes: a
file sent compressed and the same file sent plain are one content.

### 8.2 Downloads (server → client)

```
C: REQUEST         {"op": "models.download", "name": "xor"}
S: RESPONSE MORE   {"name": "xor", "version": 3, "size": 1404}
S: DATA     MORE   89 4e 4d 5a ...
S: END             {"size": 1404, "sha256": <32 bytes>}
```

The RESPONSE says what follows and how large it is; the client checks
END's size and hash against what it received, and refuses the file if they
differ.

### 8.3 Messages larger than a frame (1.1)

A request or an answer whose map does not fit one frame travels as a
stream of its encoded bytes (capability `large-messages`): a text, a
sample or a prompt as long as the model takes, an answer as large as it
gives.

```
C: REQUEST  MORE   {"op": "models.predict", "request_size": 9437283}
C: DATA     MORE   <the request's map, encoded: 9437283 bytes in frames of at most max_frame>
C: END             {"size": 9437283, "sha256": <32 bytes>}
S: RESPONSE MORE   {"response_size": 5243021}
S: DATA     MORE   <the answer's map, encoded>
S: END             {"size": 5243021, "sha256": <32 bytes>}
```

* **A request** larger than `max_frame` goes this way to a server whose
  WELCOME gives `max_message`, the largest it takes. The head is
  `{"op", "request_size"}`: the operation and the size of the encoded
  map. The server checks the operation, the permission, the size and the
  memory it needs before the first byte (`payload_too_large` over
  `max_message`, `out_of_memory` beyond the memory available, as an ERROR
  that ends the stream, §8.1), checks END as for an upload
  (`integrity_error`), and then takes the map as a REQUEST of its own:
  the same rules (§4.2: many numbers still travel as a `bin`), its `"op"`
  the head's (`bad_request` otherwise). An operation that takes a file
  (§8.1) has a stream of its own and cannot be sent this way
  (`bad_request`).
* **An answer** larger than `max_frame_out` comes this way to a client
  that gave `max_message` in HELLO, up to WELCOME's `max_message_out`:
  RESPONSE `MORE` with `{"response_size"}`, the encoded map in DATA
  frames, END; the client checks END and reads the map as the RESPONSE.
  A larger answer, or one to a client that gave no `max_message`, is
  `payload_too_large`. The head of a download or a subscription, an
  EVENT and an ERROR always fit a frame.

With a server that does not announce the capability, a client keeps its
requests within a frame, as in 1.0.

### 8.4 Messages past the other side's limits: split (1.3, round 6a)

When both sides say `split` (HELLO and WELCOME, capability `split-messages`), a message that one frame
or one payload's limits (`max_frame`, `max_values`, §4.2) cannot hold is **split**: its encoded map goes as
§8.3's stream, and the other side joins the parts and reads the whole. Nothing is cut and nothing is refused for
its size; the only bound is the memory the reader has (`out_of_memory`, said before the first byte when the head's
size cannot fit). A list of jobs with one of 300 000 tags, a request of a million values, a subscription's head
with a job too large for one payload, all arrive whole.

```
S: RESPONSE MORE   {"response_size": 2900011}                 (an answer; a request's head is {"op", "request_size"})
S: DATA     MORE   <the encoded map, in frames of at most max_frame>
S: END             {"size": 2900011, "sha256": <32 bytes>}
```

* **Which messages**: a REQUEST (head `{"op", "request_size"}`), a RESPONSE (head `{"response_size"}`: a whole
  answer, or the head of a download or a subscription, §8.2, §9), and an EVENT (head `{"event_size"}`; the joined
  bytes are the whole event, `{"event", "seq", "data"}`). The parts are DATA frames, of at most the receiver's
  `max_frame`; END has `size` and `sha256` of the joined bytes, as a stream's (`integrity_error` when they differ).
* **What follows**: END of a split answer is the end of the answer, without `MORE`. END of a split head of a
  download or a subscription, and of a split EVENT that is not the last, has `MORE`: the frames of that request go
  on after it (the download's DATA, the next EVENT) as they would after the head.
* **The limits that stay**: a joined message is read as one payload with no bound on its values, and still at most
  `max_depth` deep (`payload_too_large` deeper: the reader's stack). `max_message` (§8.3) does not bound a split
  message.
* **Old programs**: without `split` in both the HELLO and the WELCOME nothing is split, and a message past the
  limits is `payload_too_large` as before (1.3's round 5e). A program that splits sends nothing split to a server
  without the capability, and a server sends nothing split to a client that did not say `split`.
* An ERROR always fits a frame.

## 9. Events

Training progress is pushed by the server on the same connection.

```
C: REQUEST         {"op": "jobs.subscribe", "id": "j12", "after": 0}
S: RESPONSE MORE   {"job": {...the job object...}}
S: EVENT    MORE   {"event": "state", "seq": 1, "data": {...the job object...}}
S: EVENT    MORE   {"event": "batch", "seq": 0, "data": {"epoch": 1, "batch": 20, "batches": 127, "loss": 2.31, "learning_rate": 0.01}}
S: EVENT    MORE   {"event": "epoch", "seq": 2, "data": {"epoch": 1, "loss": 2.05, "accuracy": 0.41, ...}}
S: EVENT           {"event": "end", "seq": 9, "data": {...the final job object...}}
```

An EVENT's payload: `{"event": str, "seq": int, "data": map}`.

| event | `seq` | `data` |
|---|---|---|
| `state` | ≥ 1 | the job object (§13.3), when its state changes (held, queued, preparing, running with its device and configuration, queued again after running out of GPU memory) |
| `epoch` | ≥ 1 | `{"epoch": int, "loss": float, "accuracy": float, "val_loss": float\|nil, "val_accuracy": float\|nil, "learning_rate": float, "clipped_batches": int, "improved": bool, "elapsed_s": float, "done": int, "total": int, "val_auc": [float\|nil]?}`: `psnr` and `val_psnr` (float or nil, capability `image-output`) for an image-output model, in dB; `val_auc` (capability `job-metrics`) with a validation split and bce outputs, one per output, nil for another loss's output or one class only; `val_output_accuracy` (capability `output-accuracy`) beside it, each output's accuracy (p >= 0.5), nil for another loss's output: `val_accuracy` is their mean; `warnings` (capability `job-warnings`): the collapse warnings found at this epoch (below); `measured_in_training`: true (1.3.0) when loss and accuracy were measured as the epoch trained (a job of one epoch; see `result`, §13.3); `val_losses` and `val_accuracies` (capability `val-per-file`, 1.3, round 6a): with several validation datasets (`validations`), each one's loss and accuracy (float or nil), in the order of `validations`, from the one validation pass; `val_loss` stays the joined set's |
| `batch` | 0 | `{"epoch": int, "batch": int, "batches": int, "loss": float, "learning_rate": float, "done": int, "total": int}`: live only, at most 4 a second. A job of another type (round 6d): `{"done": int, "total": int, "unit": str}`, its object's `done`, `total` and `unit` (a predict's rows, an importance's passes, a collect's bytes; before round 6d such events carried a train's keys, 0), a collect job's with `chunks` (cut so far) and `added` (items added so far) |
| `sample` | ≥ 1 | `{"epoch": int, "text": str}`: a training job's `sample` continued after an epoch (capability `train-sample`, §12.4) |
| `note` | ≥ 1 | `{"note": str}`: something the job says once, in plain words (1.3, round 5e, capability `weights-only-versions`: its model's file held no optimizer state, so the state starts from zero, §12.2); the job object's `notes` has it too |
| `end` | ≥ 1 | the final job object; the last event, without `MORE` |

**Collapse warnings** (capability `job-warnings`): a training job
checks its net after the first epoch and every tenth of the run, on the
first rows of its training data. Each warning is found at most once a run;
the `epoch` event at which it is found has `"warnings": [warning]`, and the
job's object (§13.3) has `warnings` with every one found so far. A warning
is `{"code": str, "epoch": int, "message": str, ...}`: `dead_units` (with
`units`, `relu_units`, `layer`: at least half, and at least 2, of the
units after relu activations are 0 for every row checked), `constant_output`
(every output the same for every row, from epoch 2), `large_preactivation`
(`value`, `layer`: an activation's input above 1000 in magnitude); `layer`
counts from 1. A client ignores a code it does not know.

* `state`, `epoch` and `end` are **numbered** (`seq` 1, 2, 3 … per job) and
  kept with the job: a subscriber that arrives late, or comes back with
  `"after": N`, first gets every numbered event after N, then the live
  ones. `batch` events are not kept and carry `seq` 0.
* A finished job's subscription replays its events and ends at once.
* Several subscriptions (to the same or other jobs) may be open on one
  connection, each under its own request id. ABORT ends one (§7.4).
* `after` is optional (default 0).
* `done` and `total` count batches over the whole run (`total` = epochs ×
  batches per epoch, 0 until it is known); a run that stops early ends
  with `done` below `total`. A predict job counts rows, an importance job
  passes over the data (the job object's `unit`, §13.3).
* A job interrupted by a restart of the server (`interrupted`, §13.3)
  ends its subscription with its last `state` event, without `MORE`. When
  it runs again it is the same job (the same id, `attempt` + 1) and its
  events start again from `seq` 1.

## 10. Keep-alive and timeouts

* **PING / PONG.** Either side may send PING (0–64 bytes, any request id)
  after the handshake; the other answers with PONG carrying the same id
  and payload, promptly. A PING and its PONG are not requests and never in
  flight. The reference server pings a connection that has a subscription
  open and has sent nothing for 30 s, so dead clients and stale NAT
  entries show.
* **The heartbeat.** A server promises (WELCOME's `heartbeat_s`, 5 s on
  the reference server) to answer a PING within that time while the
  connection lives, however busy its work is: requests run apart from the
  connection's reader. So a client that waits for an answer — a long
  `models.test`, a subscription — tells a slow server from a dead link:
  it sends a PING after a few seconds of silence, and when nothing at all
  arrives, not even the PONG, for a few times `heartbeat_s`, the
  connection is lost. The reference client pings after 2 s of silence and
  gives up after 10 s, instead of waiting out its request timeout. Both
  ends also turn on TCP keepalive (probes after 10 s of silence, every
  5 s, 3 unanswered = dead, as far as the system allows), which finds a
  dead peer when neither side has anything to send. A job is the
  server's, not the connection's: after a lost connection, `jobs.status`
  tells what became of it.
* **A held reader** (1.1). A server reads a connection's frames in order
  and writes an upload's bytes as they arrive (§8.1): on a disk that holds
  back writes a DATA frame can keep its reader for seconds, and an END that
  checks the stored file for longer. Meanwhile it reads nothing, not even
  PING, and the client's sends wait. So while a frame holds its reader for
  more than a second, the server sends PING every second. A client counts
  a connection lost only when nothing goes out and nothing comes in for its
  limit (the reference client: 10 s): while it waits to send, it reads what
  arrives, and answers those PINGs later (a frame is never cut by another).
  A client that only waits to send cannot tell a busy server from a lost
  link, and a 1.0 server sends no such PING: an upload that its disk holds
  up for that long is lost.
* **Idle.** A connection with nothing in flight that receives no frame for
  `idle_timeout` seconds (WELCOME; 300 on the reference server) is closed
  by the server, after an ERROR `timeout` with request id 0. A client that
  wants to keep an idle connection sends PING now and then.
* **Handshake.** A client that has not sent a complete HELLO within the
  server's handshake timeout (10 s on the reference server) gets ERROR
  `timeout` and the connection closes. A client that receives no complete
  greeting within its own timeout gives up (it is probably not talking to
  a NeuroMZ server).
* **Requests** have no time limit: inference is bounded by the size of its
  request (samples, characters to generate, trace events), training runs
  as a job.

## 11. Errors

An ERROR frame's payload:

```
{"code": 203, "name": "invalid_argument", "message": "--lr needs a positive number, got '-1'", "details": {}}
```

`code` (`int`) and `name` (`str`) are stable — `name` is the code in words,
for people and logs; `message` is for people (the library's own message
where the library refused); `details` (a map, optional) carries specifics.
An ERROR with request id 0 is about the connection: the server closes it
after sending (codes 100–199). Any other ERROR ends one request and the
connection stays open.

| code | name | when |
|---|---|---|
| 100 | `protocol_error` | a malformed frame, a frame out of place, flags or reserved bits set, an invalid payload outside a REQUEST, a request id already in flight, an HTTP client |
| 101 | `bad_magic` | the hello does not start with the magic |
| 102 | `unsupported_version` | the hello's major is not one the server speaks (`details`: §5.4) |
| 103 | `frame_too_large` | a frame over the limit (§3) |
| 104 | `unknown_frame` | an unknown frame type |
| 105 | `timeout` | the handshake did not finish in time, or the connection was idle (§10) |
| 106 | `too_many_connections` | the server is at its connection limit: try again later |
| 107 | `shutting_down` | the server is stopping |
| 108 | `unauthorized` | the token, or the user name and password, are not valid, or authentication is required (§6) |
| 109 | `too_many_failures` | too many failed logins for this name or address: `details` `{"retry_after_s": int}` (§6.3) |
| 200 | `bad_request` | an invalid REQUEST payload, a missing or mistyped argument, a stream where none belongs |
| 201 | `unknown_operation` | `op` names no operation |
| 202 | `invalid_name` | a model or dataset name breaks §1 |
| 203 | `invalid_argument` | well-formed but refused: a layer spec, an option, data that does not fit the model |
| 204 | `payload_too_large` | an upload or answer over a limit (§15), or a size of data past 2³¹ − 1 for a peer that does not read them (§4.5) |
| 205 | `integrity_error` | an upload whose size or SHA-256 does not match its END |
| 206 | `too_many_requests` | more than `max_inflight` requests at once |
| 207 | `cancelled` | the request was ended by ABORT |
| 300 | `forbidden` | the token lacks the permission, the resource is someone else's, or the server disables the feature |
| 301 | `save_not_allowed` | `save` asks for a place the server does not allow (§14) |
| 400 | `not_found` | no such model, dataset or job |
| 401 | `conflict` | the name exists (without `"overwrite": true`), the job already finished, the model is busy |
| 402 | `queue_full` | the job queue is full: try again later |
| 403 | `quota_exceeded` | the project's or the user's storage quota would be exceeded (§12.9) |
| 404 | `budget_exceeded` | the day's GPU minutes are used up and the request asked for `cuda` (§12.9) |
| 500 | `internal` | a bug in the server |
| 501 | `unavailable` | the requested device is not available |
| 502 | `out_of_memory` | the model and batch do not fit the device: try a smaller batch |
| 503 | `numeric` | the loss became NaN or infinite |

`details` keys the protocol defines: `job` (str) — the job an error is
about (a refused `jobs.train` that already had an id, `jobs.status`,
`jobs.cancel`, `jobs.retry`, a subscription), so a client can name it and
ask about it later; `retry_after_s` (int) with `too_many_failures`;
`min_major`, `major`, `minor` with `unsupported_version` (§5.4). A job
that fails reports the same three fields in its `error` (§13.3).
Clients must handle codes they do not know by their range: 1xx the
connection, 2xx the request, 3xx permission, 4xx the state of things, 5xx
the server.

## 12. Operations

Each operation lists its arguments (the REQUEST map besides `"op"`), the
permission it needs, and its result (the RESPONSE map). `device` is
`"auto"`, `"cpu"` or `"cuda"`, optional; without it the server's default
applies. Operations that compute say in their result which device they
used (`"device"`). `gpu_driver` (capability `gpu-driver`) is `"native"` or
`"cudnn"`, optional, in every operation and job that takes `device`: which
GPU code computes it (cuDNN for the convolutions where the server has it;
elsewhere the native code); without it the server's default. An older
server ignores it.

### 12.1 The server

| op | arguments | permission | result |
|---|---|---|---|
| `health` | — | any | `{"status": "ok", "protocol": "1.2"}` (`protocol`: the version this connection speaks, as WELCOME says it; `server.info` and `server.capabilities` give the same) |
| `server.info` | `project`? | any | `{"name", "version", "build", "protocol", "library", "library_build", "protocol_build", "started": int, "uptime_s": int, "session", "mode": str, "user": {"name", "permissions": [str], "auth": str, "token": str\|nil, "project": str, "admin": bool, "role": str, "role_project": str, "usage": int}}` (`mode`: `tokens`, `users`, `both` or `none`; `project`? names the project `role` is for, else the user's default) |
| `server.capabilities` | — | any | below |
| `server.release` | — | `admin` | `{"freed_mb": float, "held_mb": float, "context_released": bool}`: the GPU's memory given back now; `conflict` while a job or request computes on it or a chat session holds it, `unavailable` without a usable GPU |

`server.capabilities`, enough to choose a device, a batch size and a save
policy before sending work:

```
{"protocol": "1.0", "version": "2.0.0", "build": "23ef77c 2026-11-29", "library_build": "4f9caa1 2026-11-29", "auth": true,
 "authentication": {"mode": "users", "methods": ["hmac-sha256", "password"], "password_iterations": 600000,
                    "max_failures": 5, "lockout_s": 300},
 "backends": [
   {"name": "cpu", "available": true, "device": "host CPU (6 threads)", "threads": 6},
   {"name": "cuda", "available": true, "device": "NVIDIA GeForce GTX 1660 Ti",
    "compute_capability": "7.5", "memory_total_mb": 6144, "memory_free_mb": 5120,
    "memory_limit_mb": 4096, "memory_used_mb": 0.0, "memory_peak_mb": 0.0, "jobs_running": 0,
    "thread_states": 2, "thread_states_busy": 0, "thread_states_mb": 8.0,
    "holding": {"released": false, "idle_release_minutes": 5, "in_use": 0, "sessions": 0, "idle_s": 42.0,
                "release_in_s": 258.0, "keep_alive_s": nil, "released_mb_total": 0.0}}],
 "default_device": "cuda",
 "model_cache": {"limit_mb": 2048, "idle_minutes": 30, "models": 1, "in_use": 0, "mb": 482.6, "hits": 14,
                 "misses": 1, "evicted": 0},
 "save": {"default": "server", "allowed": ["server", "client"]},
 "limits": {"max_frame_mb": 4, "memory_available_mb": 7010.6,
            "max_epochs": 1000, "max_concurrent_jobs": 2, "queue_size": 16, "quota_per_user_mb": 2048,
            "keep_finished_hours": 0, "max_inflight": 8,
            "idle_timeout_s": 300, "max_connections": 64, "heartbeat_s": 5, "gpu_minutes_per_day": 0,
            "max_page": 1000, "max_payload_values": 262144, "max_payload_depth": 32},
 "settings": {"project": "alice", "values": {...the settings in force for the caller, as settings.show (§12.9)...}},
 "trace": {"enabled": true, "max_events": 2000},
 "dataset_formats": ["csv", "nmzd", "text", "idx-images", "idx-labels"],
 "capabilities": ["events", "generate", "trace", "server-paths", "f32", "paging", "heartbeat", "settings",
                  "retention", "persistent-jobs", "batches", "datasets-nmzd", "data-columns", "data-windows",
                  "train-datasets", "predict-jobs", "importance-jobs", "gpu-release", "jobs-delete", "job-preparing",
                  "upload-resume", "importance-outputs", "data-windows-2", "train-curriculum", "model-queue", "build-id",
                  "queue-hold", "gpu-driver", "nmzd-f64", "upload-zstd", "generate-2", "generate-stream",
                  "model-cache", "model-structure", "users", "projects",
                  "api-tokens"]}
```

`limits.max_page` (1.3, round 5e): the most items of a list's page for
the client that asks (§7.5); `max_payload_values` and `max_payload_depth`:
what one request may hold (§4.2, `payload-limits`). `server.info` has the
same three in its own `limits` (1.3, round 5e), and `storage`:
`version_optimizer_state`, `"newest"` or `"every"` (§12.2, the saved
versions that keep their optimizer state, capability
`weights-only-versions`), and `left_bytes`, the bytes of files the server
deleted but could not remove yet (another program holds them open: it
tries again at every sweep).

`version`, `build` and `library_build` (capability `build-id`): the
server's version and the builds of the server and of its library, each
`"SHA DATE"` — the git short SHA of the source (`-dirty` for a modified
tree) and the build date, UTC; `server.info` has the builds too, and
`protocol_build`. A client that finds a server older than itself names the
build it talks to. An older server has none of them.

The CUDA backend also says its GPU driver: `"gpu_driver"` (the
server's default), `"cudnn"` (cuDNN's version, or nil with
`"cudnn_reason"`) and `"cudnn_convs"` (the convolution calls cuDNN computed).

The CPU backend may also say which CPU code runs: `"cpu_kernels"`
(`"fast"` or `"reference"`, the server's `[compute] cpu_kernels`) and
`"cpu_isa"` (the fast kernels' instruction set, `"avx2+fma"` or
`"portable C"`; `"reference loops"` with the reference kernels). Clients
show them when present.
An unavailable backend has `"available": false` and `"reason": str`. A
usable GPU has `holding`: whether the server has given its memory
back (`released`: then the memory figures are the last ones seen before
the release, `memory_free_mb` is nil, and nothing on the GPU was started
to answer; with `release_reason`, `"idle"` or `"request"` for
`server.release`, and `released_s`, how long ago), how many jobs or requests use it, how many chat
sessions hold it (`sessions`, capability `chat`; while one is open it is
not idle), how long it has been idle and when it will be released (nil
with `idle_release_minutes` 0), and for how long a `keep_alive` keeps it.
`memory_*` are MiB (`memory_used_mb` and `memory_peak_mb` are `float`).
A GPU may also have `thread_states`: the per-thread states the
server's GPU library keeps (a stream, a math-library handle and buffers
each), `thread_states_busy` of them held by a thread now, and
`thread_states_mb` (`float`) the memory they hold, part of
`memory_used_mb`. They are as many as threads compute at once; a number
that grows with the requests is a leak. Clients show them when present.
`model_cache` (capability `model-cache`): the models the server keeps
loaded for inference — the bound (`limit_mb`; 0 = no cache) and the idle
time after which one is freed (`idle_minutes`; 0 = none), how many it holds
now (`models`, `in_use` of them computing), their memory (`mb`, `float`),
and the lookups since the start (`hits`, `misses`; `evicted`: freed for the
bound). Counts only: no model names (they may be other projects').
`limits` are the server's own (the system level of §12.9); `settings` are
what applies to the caller in its default project, each with the level it
comes from.

### 12.2 Models

| op | arguments | permission | result |
|---|---|---|---|
| `models.create` | below | `train` | `{"model": model, "explanation": [str], "created": bool}` |
| `models.list` | `limit`?, `cursor`? | `read` | a page (§7.5) of `[model]`, sorted by name (without `layers` and `config`) |
| `models.describe` | `name` | `read` | the model object (§13.1) |
| `models.delete` | `name`, `latest`?, `dry_run`? | `train` (its owner, the project's owner) or `admin` | `{}`; `conflict` while a job trains it. With `model-delete`: `{"deleted": [str], "restored_from"?: str, "model"?: model}` (below); with `delete-preview`, `listed`, `freed`, `kept` too, and `dry_run` (below) |
| `models.rename` | `name`, `new_name`, `save`? | `train` (its owner, the project's owner) or `admin` | `{"renamed": [{"from": str, "to": str}], "model": model}`: the model and every saved version of it under the new name (capability `model-rename`, below) |
| `models.copy` | `name` (a model or `MODEL@LABEL`), `new_name`, `overwrite`?, `save`? | `train` | `{"copied_from": str, "created": bool, "model": model}`: a new, writable model, its file the source's whole (capability `model-copy`, 1.2.0) |
| `models.upload` | `name`, `size`, `save`?, `overwrite`? + stream (§8.1) | `train` | `{"model": model, "created": bool}` |
| `models.download` | `name`, `optimizer`?, `parameters`? | `read` | download (§8.2): `{"name", "version", "size", "storage", "optimizer", "parameters"?}`, then the file |
| `models.parameters` | `name`, `layers`?, `max_columns`? | `read` | download (§8.2): `{"name", "version", "tensors", "max_columns", "size"}`, then the values (below) |
| `models.set` | `name`, `settings` (or `options`, `args`), `normalize`?, `length`?, `temperature`?, `end`? | `train` (its owner, the project's owner) or `admin` | `{"model": model, "config": str, "normalize"?, "generate"?}`: the training settings stored with the model, written into its **current version** (no new version). With capability `generate-settings` a text model's generation settings too: `length` (int, 0: none), `temperature` (float, 0: none, generation then uses 0.7), `end` (str, `""`: none); the reply's `generate` is `{"length", "temperature" (the one generation uses), "end"}`. `invalid_argument` for a model that is not a text model. With capability `training-settings`, `settings` is a map of training settings by name, each value a str as the program's `set` takes it (`{"lr": "0.005", "batch": "16", "shuffle": "off", "loss": "huber"}`; the names: optimizer lr schedule batch epochs loss momentum beta1 beta2 eps weight-decay decay-all warmup step-size gamma min-lr lr-steps target-loss shuffle val patience clip seq-len carry), applied after `options`; a bad name or value is `invalid_argument` naming it and changes nothing; the reply's `training` is every setting by name, as `settings` takes them |
| `models.grow` | `name`, `add` (int ≥ 1; the memory the new blocks take is the only bound), `new_name`?, `save`? | `train` (its owner, the project's owner) or `admin` | `{"added": int, "model": model, "line"?: str}`: `add` Transformer blocks after the model's last, each made as it is and passing its input through (the weights that write into the residual stream start at zero), so the outputs stay the same; the old weights keep their optimizer state, the new ones start without. A **new version** of the model (`conflict` while a training job of it is queued or running), or with `new_name` a new model (the source unchanged; `conflict` if the name is taken). `invalid_argument` for a model without blocks; `line` as `models.create`'s (capability `model-grow`, 1.2.0) |
| `models.reinit` | `name`, `seed`? (int ≥ 0; without it a random one, returned) | `train` (its owner, the project's owner) or `admin` | `{"model": model, "seed": int}`: new random weights, the steps and the optimizer state reset: a **new version** |
| `models.tokenize` | `name` (a model or `MODEL@LABEL`), `text` (str), `special`? (bool, default true) | `read` | `{"model", "version", "tokenizer": "bpe"\|"characters", "count": int, "ids": bin (i32), "tokens": [bin], "labels": [str], "unknown": int, "special_ids": [int]}` (capability `tokenize`, 1.3 round 6a): how the model's tokenizer cuts the text, as training and generation read it: `ids` the units in order, `tokens[k]` the bytes of the text that unit k stands for (a BPE token need not be whole UTF-8, so bin), `labels[k]` the unit as the program's views show it (`␣the`, `⏎`, `\xNN`). `special` true: a special token's text (`<\|endoftext\|>`) is that token, as training data and a prime are read; false: read as plain text. A character model reads the text as its vocabulary does (its normalisation); a character not in the vocabulary has id −1 and counts in `unknown`. `special_ids`: the tokenizer's special tokens (none for characters). `invalid_argument` for a model that reads no text. A long text and its answer travel split (§8.4) |
| `models.vocab` | `name`, `limit`?, `cursor`? | `read` | a page (§7.5, default 1000) of the vocabulary (capability `vocab-review`, 1.3 round 6a): `{"model", "version", "tokenizer": "bpe"\|"characters", "size": int, "target": int\|nil, "rules"?: {"digits": "grouped"\|"runs"\|int, "max_repeat": int, "symbols_apart": bool}, "source": {"dataset", "sha256", "bytes"}\|nil, "required"?: int, "removed"?: int, "required_tokens"?: [bin], "removed_tokens"?: [bin], "editable": bool, "why_not"?: str, "items": [unit], "next": str\|nil}`. A unit is `{"id", "bytes": bin, "text"?: str (when the bytes are whole UTF-8), "label": str, "merge"?: [left, right] (the two tokens the merge that makes it joins), "required"?: true, "special"?: true, "count"?: int (a character vocabulary's count)}`. `target`, `rules` and `source` say how a tokenizer learned when the model was made (`new --bpe N --vocab DATASET`) was built; nil for an imported one, an older one, or characters. `required_tokens` and `removed_tokens` are the tokens themselves (the required ones as given; the removed ones, with those that went with them, over every removal so far). `editable`: whether `models.vocab_remove` would be taken now; `why_not` says why not, in a sentence |
| `models.vocab_remove` | `name`, `tokens`? ([str or bin]: a token's bytes, or its label), `ids`? ([int]), `dry_run`? (bool), `version`? (int) | `train` (its owner, the project's owner) or `admin` | (capability `vocab-review`) tokens removed from a tokenizer learned when the model was made, before it trains; every token built on one of them goes too, and the tokenizer is learned again from the same dataset (it must be there, unchanged) with the same rules and required tokens, back to its size. `dry_run`: `{"dry_run": true, "remove": [unit], "count", "size", "target", "version"}`: what would go (each unit `{"id", "bytes", "text"?, "label", "asked"?: true}`, `asked` for the ones named), nothing changed. Else `{"dry_run": false, "removed": [unit], "count", "target", "added": [unit] (the tokens that took the places, ids of the new tokenizer; it may list more than `removed`, as the whole vocabulary is learned again), "size", "model": model}`: a **new version** of the model. `version`: refused (`conflict`) when the model is no longer that version, so a yes to a dry run's list removes what it listed. Refused at once, the dry run too, each with a sentence: a saved version (`invalid_argument`), characters or a tokenizer not learned here (`invalid_argument`), a model that has trained, has saved versions, or has a training job waiting, running or done (`conflict`), a token not in the vocabulary, a byte, `<\|endoftext\|>` or a required token (`invalid_argument`), its dataset gone (`not_found`) or changed (`conflict`) |
| `models.stages` | `name` (a model or `MODEL@LABEL`) | `read` | `{"model", "version", "revision", "stages": [stage]}` (capability `explore`, 1.3 round 6c, below): the network as the explorer draws it |
| `models.stage_weights` | `name`, `stage` (int), `from`, `count`, `in_from`?, `in_count`?, `bias`? (bool, default true) | `read` | `{"stage", "from", "count", "in_from", "in_count", "kernel", "weights": bin (f32), "bias"?: bin (f32), "revision"}` (capability `explore`, below): one slice of a stage's weights |
| `models.stage_values` | `name`, `text` (str) or `ids` (bin (i32)) or `inputs`, `special`?, `pos`? (int, default −1), `asks` ([{`stage`, `from`, `count`}]), `device`? | `read` | `{"ids"?, "labels"?, "pos", "revision", "device", "values": [{"stage", "from", "count", "input": bin (f32), "z": bin (f32), "a": bin (f32)}]}` (capability `explore`, below): one pass, and the asked units' Input, Z and A at one position |

**Checkpoints** (capability `job-metrics`): `jobs.train` takes
`checkpoint_every` (int 0 or more, epochs; 1.2: at most 100000; default the server's setting,
0 = none): every that many epochs the model as it is then is saved as
the read-only version `MODEL@checkpoint`, replacing the one before,
and the job's object has `"checkpoint": {"model": "MODEL@checkpoint",
"epoch": int}`. A checkpoint is read like any version while the job
trains on, and stays after the job ends. With capability
`checkpoint-minutes` (1.2.0) `jobs.train` also takes `checkpoint_minutes`
(int 0 or more; 1.2: at most 100000; default the server's setting `jobs.checkpoint_minutes`,
30; 0 = none): a checkpoint at least that often by the clock, also
between an epoch's batches; then the job's `checkpoint` adds `"batch":
int`, the batches of `epoch` it holds (0: the epoch's end), `epoch` being
the epoch it is in. With capability `checkpoint-batches` (1.3.0)
`jobs.train` also takes `checkpoint_batches` (int 0 or more; default
the server's setting `jobs.checkpoint_batches`, 0 = none): a checkpoint
every that many mini-batches. With that capability a checkpoint inside an
epoch is exact: the file holds its job and its place with the weights,
and a job resumed from it ends with the model, the loss and the accuracy
of a run that never stopped. A checkpoint by the clock or by the
mini-batches is not made after a job's last epoch, where its own save
follows (`checkpoint_every` still makes one there).

**Resuming** (capability `train-resume`, 1.2.0): a training job that was
running when the server stopped (a crash, a restart, a stop) goes on from
its last checkpoint when the server starts again, if
`jobs.resume_interrupted` allows it: from the epoch and batch the
checkpoint holds (a whole epoch: the next one), with the checkpoint's
weights and its place in the learning-rate schedule; the rest of its
epoch takes the batches it had not trained, in a new order (in the order
it would have had, with `checkpoint-batches`: see above). A stop after
the job saved its result but before it ended (`checkpoint-batches`
servers) ends it `succeeded` with that result at the restart, without
training again. A job queued after a stopped one on its model waits for
it after the restart (a 1.2.0 server could fail it with "model … is being
trained by job …"). Its object
has `"resumed": {"times": int, "epoch": int, "batch": int}` (the epoch it
went on in, and the batches of it done before). Without a checkpoint it
runs again from the start, as before. `jobs.retry` always runs a job
from its start.

**Gradient accumulation** (capability `train-accumulate`, 1.2.0): the
option `--accumulate N` in `args` makes each update the mean gradient of
N mini-batches (`--batch` rows each), in the memory of one; the schedules
count updates. A training job's `result` has `batch_size` and
`accumulate`.

**Collapse checks' rows** (capability `count-options`, 1.3 round 6a): `jobs.train` `health_rows` (int ≥ 1):
the rows the collapse checks (§9) look at, at most a mini-batch; default the server's (the reference server's
`[jobs] health_rows`, 256).

**Samples** (capability `train-sample`, 1.2.0): `jobs.train` of a text
model takes `sample` (str, 1 or more bytes) and `sample_length` (int 1 or
more characters; default 200; a server of 1.2 takes at most 4000 of each):
after each epoch (a plan's stage: at its
end) the model continues `sample` (temperature and end as the model's
generation settings, seed 1), and the text is sent as a `sample` event
`{"epoch", "text"}` and kept with the job: its object has `"sample":
{"prime", "length", "texts": [{"epoch", "text"}]}`, the newest 10 (or
as many as the server keeps: the reference server's `[jobs]
kept_samples`, 1.3, 0 for every one; 1.2: always 10).
`invalid_argument` when the job starts for a model that is not a text
model.

**Plans** (capability `train-plans`, 1.2.0): `jobs.train` with `"stages":
true` and/or `"split": true` makes a plan: the model is trained in
stages, each a training job queued behind the one before on the model
(so each starts from the weights the one before left), together a
batch (the request's `batch`, or one of their own). `stages`: a stage for each dataset of `datasets`. `split`: each
`text` and `csv` dataset larger than the server's `jobs.split_mb` (MiB) or
with more rows than `jobs.split_rows` (CSV) is cut into parts of about
equal size, stored as the datasets `NAME.p01`, `NAME.p02` … (text at line
ends, CSV rows with the header in every part; parts holding the same
bytes as before are kept), and a stage takes the parts (or whole
datasets) in a row that fit within those limits; with `stages` too a
stage never takes from two datasets. `limit` is not taken with `split`.
Data that fits in one stage is one job, as without a plan. The stages
share one learning-rate schedule: a stage covers its share of the plan's
updates, by the size of its data (its `stage`'s `schedule_from` and
`schedule_span`, fractions), so a warmup happens once at the start of the
plan and the decay runs to the end of the last stage; `--lr`, `--min-lr`
and `--warmup` apply to the plan. Each stage saves its result as
`MODEL@stageN`, N counting on from the model's highest `stageN` (and
those of its queued jobs): a second plan goes on at 61 after 60.
`labels` (an array, one per stage) names the stages' versions instead;
`as` names the last stage's (the plan's result).

**Parts cut when their stage runs** (capability `split-on-demand`, 1.3,
round 5e): the server cuts no part up front. The plan says where each
part is (the same cut points as above: line ends, CSV rows with the
header in every part), and a stage's part is cut from its dataset just
before the stage reads its data, and deleted once it has read them; a
stage that stops in the middle (the server stopped) cuts it again when
it runs again. The disk then holds a dataset and one part of it at a
time, a part read ahead for the next stage included. The parts are not
datasets of the store: `datasets.describe NAME.p02` is `not_found`, the
plan's answer has `"cut": "per_stage"`, and each item has
`"parts": [{"name", "dataset", "offset", "bytes"}]` (`datasets` names the
parts as before). A stage's job object has `parts`: `[{"name",
"dataset", "bytes", "on_disk": bool}]`. While a stage of a plan still has
to cut a part of a dataset, replacing that dataset with other bytes
(`datasets.upload`, `datasets.register`) is `conflict`; when the dataset
changed all the same (a file registered by its path, changed on the
disk), the stage fails with `invalid_argument` ("make the plan again").
A plan made by a server before (its parts the datasets `NAME.p01` …) runs
as it was made. The answer:

```
{"plan": {"model": "books", "stages": 12, "batch": "b4", "split_mb": 10, "split_rows": 10000,
          "datasets": [{"dataset": "books", "bytes": 125829120, "parts": 12}], "cut": "per_stage",
          "items": [{"k": 1, "job": "j31", "label": "stage61", "version": "books@stage61", "datasets": ["books.p01"], "bytes": 10485760,
                     "schedule_from": 0.0, "schedule_span": 0.0833}, ...]},
 "jobs": [job, ...]}
```

An item's `version` (capability `batch-pause`, 1.3 round 6a) is the version its stage saves, whole: `MODEL@LABEL`
(the copy's name with `output_model`).

`rows` in a CSV dataset's and stage's entries; one stage: no `batch`
of its own, `label` only when given. A stage's job object has `"stage":
{"k", "n", "schedule_from", "schedule_span"}` (the server's: a request
does not give it). A plan is made whole or not at all: when a stage
cannot be submitted, those made are cancelled (and the batch made for
them deleted).

**Training a copy** (capability `train-updates`, 1.2.0): `jobs.train`
takes `output_model` (a model name without `@`): the model is copied to
that new model when the job is submitted (`conflict` if it exists;
`invalid_argument` for the model's own name), and the job trains the
copy (its `model`); the job's object has `from_model`, the model copied.
`as` then names the copy's version. Training always updates the model it
trains (§14).

**Saved versions** (capability `model-versions`): `jobs.train` takes
`as`, a name (1.2: of up to 24 characters, `MODEL@AS` at most 64; 1.3
with `no-fixed-limits`: as long as `MODEL@AS` makes a model's name the
server's file system takes, §1); when the job succeeds, the trained
model is also stored as `MODEL@AS` (the model's name, `@`, the label),
a model of its own that is **read-only**: every
operation that reads a model (`models.describe`, `models.download`,
`models.parameters`, `jobs.predict`, `jobs.test`, `jobs.importance`,
`models.generate` …) takes `NAME@LABEL` as a model's name, and those that
change one (`models.create`, `models.upload`, `models.set`,
`models.reinit`, `models.step`, `jobs.train`) answer `invalid_argument`
(`invalid_name` for `models.create` and `models.upload`). A version is
not on its model's queue: a test of `abc@stage1` runs while `abc` trains.
Saving the same label again replaces that version; `models.delete`
of `NAME@LABEL` deletes that version. The job's object has `version_saved` (`MODEL@AS`)
when the job was given `as`. Without the capability, `@` is not in a name.
A job whose model was deleted, or replaced by `models.create`
`overwrite`, since it ran has `"model_gone": true` (capability
`train-updates`): its `model` names another model now (renaming the
model renames it in its jobs).

**Deleting** (capability `model-delete`): `models.delete` of a
model's name deletes the model **and every saved version of it**
(`NAME@*`); of `NAME@LABEL`, that version alone. `"latest": true` (a
model's name only, else `invalid_argument`) deletes only the current
model: it takes the content of its newest saved version (the last one
written) as a new version of `NAME`, writable again, and the saved
version stays (`restored_from` names it, `model` is the model's object);
with no saved version, the model is deleted. The reply's `deleted` lists
every name deleted (empty after a restore). Each is all or nothing, and
`conflict` (the message names the job) while a queued, held, preparing
or running job of any type uses a model or version it would delete.
Usage (`storage.usage`, quotas) counts the deletion at once. Without the
capability, `models.delete` deletes the name alone and answers `{}`.

**What a delete frees** (capability `delete-preview`, 1.3, round 5e):
the answer of `models.delete` (and of `datasets.delete`,
`datasets.truncate`, §12.3) has `listed` (int, the bytes of what it
deletes, as listed), `freed` (int, the bytes it frees on the disk, its
metadata included) and `kept`: `[{"what": str, "bytes": int, "why":
str}]`, the files that stay and why (another dataset holds the same
content and so shares its parsed copy; a file with a second name on the
disk; a file registered by its path; a file another program holds open,
which the server removes later, §12.1 `storage.left_bytes`). With
`"latest": true` and a saved version, `freed` is the current model's
size less the version's, and `kept` says the version stays. `"dry_run":
true` deletes nothing and answers the same, with `"dry_run": true` and
`"blocked_by"`: the id of a waiting or running job that would make the
real call a `conflict`, or nil.

**Older versions keep their weights only** (capability
`weights-only-versions`, 1.3, round 5e): a saved version holds the
weights and the optimizer's state (Adam's two moments: three times the
weights). With the server's `[storage] version_optimizer_state` at
`newest` (the default), only the model itself, its newest version and
`MODEL@checkpoint` keep the state: when a newer version is saved, the
older ones are rewritten with their weights only (a version a waiting or
running job names, or trains from, is left until no job does). The
model object of such a version has `"weights_only": true`. Everything
reads it as before (`generate`, `test`, `models.download`,
`models.copy`, chat, a predict job); a training job from one (a copy of
it, say) starts the optimizer's state from zero and says so: its job
object has `"optimizer_state": "reset"` and `"notes": [str]`, and it
sends a `note` event (§9). `every` keeps every version's state.

**Renaming** (capability `model-rename`): `models.rename` gives a
model and every saved version of it a new name: `NAME` becomes
`new_name` and `NAME@LABEL` becomes `new_name@LABEL`; the reply's
`renamed` lists each one, `model` is the renamed model's object. They are
then kept where `save` says (§14; without it the server's default): a
`client` model renamed with `"save": "server"` becomes a model of the
server's store, its versions with it. The version numbers, the owner and
the job that made each version stay; nothing is downloaded. Both names
are a model's (`invalid_argument` for `NAME@LABEL`: a version goes with
its model, and the same name twice is `invalid_argument` too). It is all
or nothing: `not_found` without the model; `conflict` when a model of a
new name exists, or while a queued, held, preparing or running job of
any type uses the model or one of its versions (the message names the
job); `invalid_name` when a version's new name would be longer than a
model's name may be (§1; 64 characters before 1.3). A cached copy under the
old name is never served again.

`models.set`, `models.reinit` and `models.step` (§12.6) change a model:
`conflict` while a `jobs.train` of that model is queued, held or running
(the message names the job), and while another such request changes it
(capability `model-ops`).

**Importing** (capability `model-import`): a model made elsewhere
(safetensors, GGUF, a PyTorch .bin, ONNX), imported by the server the way
the program imports it locally (the library's `nmz_import`), so the
stored model is the one a local import makes. The program sends the
files the import reads (the library's `nmz_import_files`: the weights,
an ONNX file's external data, `config.json`, `vocab.json`, `merges.txt`,
`tokenizer.json`), each named by its relative path below one folder:

- `models.import_offset` (`train`; `name`: the model's, `sha256`, `size`:
  the file's) answers `{"offset", "size"}`: how many of its bytes the
  server holds (`size`: all of it, nothing to send).
- `models.import_upload` (`train`; an upload, §8.1; `name`, `sha256`,
  `size`: the whole file's, `offset`) carries the file's bytes from
  `offset` on, as a resumed `datasets.upload` does (§8.1, resuming); the
  server writes them as they arrive and keeps them for 24 hours by
  project, user, model name, SHA-256 and size; END is the stream's. The
  file is checked whole when the last byte arrives (`integrity_error`:
  send it again from 0). Its bytes count against the quotas (§15) until
  the import succeeds.
- `models.import` (`train`; `name`, `files`: 1 or more (1.2: at most 16) `{"path", "sha256",
  "size"}` with paths of letters, digits, `.`, `_` and `-` separated by
  `/` (1.2: at most 4 deep); `import`: what to import below their folder, `.`
  for the folder itself, or a path such as `model.gguf` or `onnx`;
  `overwrite`?, `save`?) places the files at their paths and imports them,
  storing the result as model `name`: `{"model": model, "format",
  "architecture", "dequantised"? (the quantised GGUF types), "params",
  "context", "created"}`. A file the server does not hold whole is
  `invalid_argument` naming it; an import that fails is
  `invalid_argument` with the library's message, and the files stay for
  another try; a name in use without `overwrite` is `conflict`. Imported,
  the files are gone.

```
C: REQUEST         {"op": "models.import_offset", "name": "gpt2", "sha256": "248d…", "size": 548105171}
S: RESPONSE        {"offset": 0, "size": 548105171}
C: REQUEST  MORE   {"op": "models.import_upload", "name": "gpt2", "sha256": "248d…", "size": 548105171, "offset": 0}
C: DATA     MORE   …                        (the weights' bytes; then config.json, vocab.json, … the same way)
C: END             {"size": 548105171, "sha256": <32 bytes>}
S: RESPONSE        {"sha256": "248d…", "size": 548105171}
C: REQUEST         {"op": "models.import", "name": "gpt2", "import": ".",
                    "files": [{"path": "model.safetensors", "sha256": "248d…", "size": 548105171},
                              {"path": "config.json", "sha256": "…", "size": 665}, …]}
S: RESPONSE        {"model": {…}, "format": "safetensors", "architecture": "…", "params": 124439808,
                    "context": 1024, "created": true}
```

**`models.create`** builds a model the way `neuromz new` does — the same
grammar, defaults and explanation (the library's `nmz_model_new`).
Presets are files of the program, not the server's: a program sends a
preset's arguments, and `preset` (a field, or `--preset` in `args`) is a
`bad_request`. Either the program's arguments verbatim:

```
{"op": "models.create", "name": "xor", "args": ["2", "4", "1"]}
{"op": "models.create", "name": "names", "args": ["text", "16", "16:embed", "64:lstm", "53:out", "--vocab", "names-en"]}
{"op": "models.create", "name": "agent", "args": ["text", "320", "64:embed", "64", "64", "96:out", "--length", "120", "--end", "_agent_done_"]}
```

or the same in fields:

```
{"op": "models.create", "name": "cnn", "input": "1x28x28",
 "layers": ["8:conv:k=3:relu", "8:pool:k=2", "16:conv:k=3:relu", "16:pool:k=2", "64:relu", "10:softmax"],
 "loss": "ce", "normalize": "zscore", "seed": 7, "options": {"lr": 0.001, "batch": 32}}
```

Arguments: `name` (str, required); `args` (array of str) **or** any of
`input` (str), `layers` (array of str), `dataset` (str: a
dataset whose text builds a text model's vocabulary; `--vocab NAME` in
`args` names one too), `loss` (str), `normalize` (str), `seed` (int ≥ 0),
`items` (bool), `strip_diacritics` (bool), `unify_alef` (bool), `options`
(map, below), and with capability `generate-settings` a text model's
`length` (int), `temperature` (float) and `end` (str); `save` (str, §14);
`overwrite` (bool, default false: `conflict` if the name exists).
`explanation` is what the program prints: one line per element.

With capability `generate-settings` a text model is written as the
library's text-model syntax says: `text LENGTH embed:WIDTH LAYER... SIZE:out`
(`64` a Transformer block, `64:lstm` a recurrent layer, `96:out` the
output, its number the vocabulary's size); the old words (`pos:`, `block`,
`ln`, `vocab`, `lstm:64`) are `invalid_argument`, saying the new spelling,
and so is `--data` (`--vocab NAME` names the dataset of the vocabulary).
The reply then adds `line` for a text model: the program's one line,
`"text 320 -> embed 64 -> block 64 -> block 64 -> out 96"`.

**Training options** (`options` here and in `jobs.train`) are the
program's, one key per option: `lr`, `momentum`, `batch`, `epochs`,
`target_loss`, `optimizer` (`sgd`, `adam`, `adamw`), `beta1`, `beta2`,
`eps`, `schedule` (`constant`, `step`, `cosine`, `warmup-cosine`),
`step_size`, `gamma`, `min_lr`, `weight_decay`, `decay_all` (bool),
`warmup`, `shuffle` (bool), `carry` (bool), `val`, `clip`, `patience`,
`seq_len`. Key `k` is the option `--k` with `_` written as `-`; values are
`int`, `float`, `str` or `bool`. The library's parser checks them, so a bad
value gets the program's message (`invalid_argument`).

**`models.upload`** takes a model file (`.nmz`, any format the library
reads). The server checks it as it reads it — its layout, every size and
its checksum — without holding its values, and keeps the file as it was
sent; it is loaded when it is used. A file it cannot read is
`invalid_argument`, saying why.
`overwrite` replaces a model of the same name (owner or admin).
`created` is false when it replaced one. Model files are the same on every
device.

**The same file is not uploaded twice** (capability `model-dedupe`).
A model whose current version is an uploaded file has `upload_sha256` (the
SHA-256 of the bytes as they were sent, lowercase hex) in its object
(§13.1); a version made by training or `models.create` has none. A client
that is about to upload a file as model NAME asks `models.describe` NAME
first: when `upload_sha256` is the file's, the model is that file already
and the client uses it as it is — no upload, no new `version`. Otherwise
(a different file, no such model, no `upload_sha256`, or a server without
the capability) it uploads as before.

**Tags** (capability `job-tags`): `jobs.train`, `jobs.predict` and
`jobs.importance` take `tags`, an array of names (§1's characters;
`bad_request` otherwise), any number of any length (1.3, `no-fixed-limits`;
before, at most 4 of up to 24 characters); a job's object has `tags` (an array, empty
without); `jobs.list` takes `tag` and lists the jobs that have it.

**A download resumes** (capability `download-resume`):
`models.download`, `jobs.model` and `jobs.output` take `offset` (int,
0..size) and stream the file's bytes from there on; the head says the
whole file's `size`, its `sha256` (hex) and the `offset` it starts at. A
client that lost the connection asks again from the bytes it holds, with
the same `version`, and checks the whole file's hash at the end. A
model's object names the job that made its current version (`job`) when a
job did.

**`models.download`** sends the model file. `optimizer` (bool, default
true): false leaves the optimizer state out (SGD's velocity, Adam's
moments) — the program's `save --no-optimizer`: a smaller file that
predicts, tests and trains on (with a fresh optimizer). The RESPONSE's
`optimizer` says what the file holds; a server that predates the argument
ignores it and does not send the field, so a client that needs the slim
file strips the state itself. Only a download with the optimizer state
counts as a whole download for retention (`downloaded`, §14).

**A model's structure, and the values to show** (capability
`model-structure`). `parameters` (bool, default true): false sends the
model's structure (the library's `NMZ_SAVE_STRUCTURE`):
the file without any parameter value or optimizer state — layers,
parameter names and shapes, vocabulary, tokenizer, classes, normalization,
settings — which the library loads as a structure-only net that describes
but does not compute. The RESPONSE adds `"parameters": false`. GPT-2
small's structure is 1.1 MiB; its file is 476 MiB. It is not a whole
download for retention.

**`models.parameters`** sends the values of chosen parameters, for a
client that holds the structure and shows weights: `layers` (an array of
0-based layer indices; absent = every layer) and `max_columns` (an integer;
absent or 0 = every column, else the first N of every row, a row being a
tensor's last dimension). The bytes, little-endian, for every parameter of
every chosen layer in order: u32 layer, u32 parameter index, u32 rank,
rank × u32 shape, u32 columns kept, then rows × columns kept float32 (row
after row). A layer that does not exist is `bad_request`. The head's
`tensors` counts them. (1.3) When a dimension is 2³² or more, the head
also says `"wide": true`, and rank, every shape number and columns kept
are u64 instead (layer and parameter index stay u32; the floats are the
same): only to a client whose HELLO said `wide_sizes`, and to another one
the request is `payload_too_large` (§4.5), as it is for any dimension
past 2³¹ − 1. Without `"wide"` the layout is the one above, whatever the
client said.

**The network explorer** (capability `explore`, 1.3 round 6c). A client walks through a model of any size,
a slice at a time: the server sends only the slice of weights or values asked for, never the whole model. The
words are the library's (neuromz.h, `NMZ_HAVE_EXPLORE`): a **stage** is a group of neurons drawn as one column, its
**units** its neurons (per position for a sequence: a Transformer's width, not its positions times its width; a
map's channels), its **source** the stage it reads (−1: the model's input, its tokens or input values). A net layer
is one stage, except that a layer with parts is several (a Transformer block: `ln1`, attention `q`, `k`, `v`, its
`context` and `output`, the add of the attention to the block's input, `ln2`, `ffn hidden`, `ffn output`, and the
block's output, the second add), a recurrent layer adds the stage of its recurrent weights, and a dense, conv2d or
tied output layer followed by an activation layer is one stage. Stage numbers count from 0 in the order of
`models.stages`; names are unique in the model and the same in every program.

* **`models.stages`** (`read`): `stages`, in order, each `{"name": str, "layer": int (the model's layer, from 0),
  "source": int, "units": int, "inputs": int (the source's units; an embedding: the vocabulary's size; source −1:
  the input's size), "links": "none" | "dense" | "one_to_one" | "kernel" | "table", "kernel": int (numbers per
  line: a convolution's kh·kw, 1 for dense, one_to_one and table, 0 for none), "bias": bool, "values": bool
  (Input, Z and A can be read), "activation": str | nil (its A's activation by name, as `relu`, `gelu`, `silu`,
  `gates` for a recurrent layer's gates; nil when A = Z)}`. `dense`: unit j reads every source unit i through
  w[j][i]; `one_to_one`: unit j reads source unit j through one weight (a layernorm's gain); `kernel`: filter j
  reads input channel i through a kh×kw kernel; `table`: line t→j is the embedding table's [t][j]; `none`: no
  weights (attention's mixing, pooling, position encoding, the residual adds, ...). `revision` as `models.predict`'s
  (§12.5). The answer holds no weight: it is read from the model's structure.
* **`models.stage_weights`** (`read`): units [`from`, `from` + `count`) of stage `stage` and its source units
  [`in_from`, `in_from` + `in_count`) (default: every source unit; a `one_to_one` stage: the same units as `from`,
  `count`, which is the only range it takes). `weights`: count × in_count × kernel float32, little-endian, row after
  row (unit by unit, then source unit, then the kernel's numbers): a `one_to_one` stage's `count` gains, a `none`
  stage's 0 bytes. `bias` (unless `"bias": false`): the `count` biases, zeros for a stage without one. `count` and
  `in_count` 0 give empty slices. There is no fixed maximum: a large slice travels split (§8.4, `split-messages`),
  and past what a client without it takes, or past the server's memory, the answer is `payload_too_large` or
  `out_of_memory`, in a sentence. The server reads the slice's bytes from the model's file at their place (a model
  of many gigabytes is never read whole for it) or from a copy it keeps loaded. `invalid_argument`, in a sentence:
  no such stage, a range outside its units or its inputs, a number below 0.
* **`models.stage_values`** (`read`): one pass of the model in evaluation mode over one input, and for every ask the
  units [`from`, `from` + `count`) of its stage at position `pos`: their Input (what reaches the neuron before its
  own bias and activation: Σ w·x for a dense or kernel stage, the table row for an embedding, the normalised value
  for a one_to_one stage, the value it reads for a stage without weights), Z (after its weight and bias: the
  pre-activation) and A (after its activation; A = Z without one), each `count` float32. The library documents the
  meaning per kind of stage exactly. A text model reads `text` (as `models.predict`'s `text`, with `special`, default
  false) or `ids` (`bin (i32)`, as `models.predict`'s `ids`); `pos` counts its units from 0 (−1: the last), and the
  answer's `ids` and `labels` (as `models.tokenize`'s) say which units were read, `pos` the position used (−1
  resolved; for every model, with capability `collections` (1.3 round 6d): a server before it answered a numeric
  model's −1 as −1), and each item of `values` has `pos` too, the position its ask was read at. An empty sequence begins after the model's end of a text, as `models.predict`'s. The model reads the
  last context window of the sequence, as `models.predict` does: a position before it is `invalid_argument`, saying
  so. Any other model reads `inputs` (one sample: an array of numbers, or a `bin (f32)` of its input's size), and
  `pos` counts the stage's own positions (a map's pixels, row by row; a vector has one, which every `pos` gives).
  Only the asked values are kept from the pass, and only they travel. `invalid_argument`, in a sentence: no such
  stage, a unit range outside the stage, a position outside the sequence, an id outside the vocabulary, no `asks`;
  `bad_request`: both `text` and `ids`, or `inputs` to a text model; `out_of_memory` when the pass does not fit (it
  needs the whole model loaded). `device` as `models.predict`'s.

A server without `explore` answers these operations `unknown_operation`: a client checks the capability first, and
says in a sentence that the server is older.

```
C: {"op": "models.stages", "name": "tiny"}
S: {"model": "tiny", "version": 3, "revision": "1767225600.3.812",
    "stages": [{"name": "layer 1 · embedding", "layer": 0, "source": -1, "units": 64, "inputs": 96, "links": "table",
                "kernel": 1, "bias": false, "values": true, "activation": nil}, ...]}
C: {"op": "models.stage_weights", "name": "tiny", "stage": 8, "from": 0, "count": 16, "in_from": 0, "in_count": 64}
S: {"stage": 8, "from": 0, "count": 16, "in_from": 0, "in_count": 64, "kernel": 1, "weights": bin (4096 bytes),
    "bias": bin (64 bytes), "revision": "1767225600.3.812"}
C: {"op": "models.stage_values", "name": "tiny", "text": "Alice was", "pos": -1, "asks": [{"stage": 8, "from": 0, "count": 16}]}
S: {"ids": bin (i32), "labels": ["A", "l", ...], "pos": 8, "revision": "1767225600.3.812", "device": "cpu",
    "values": [{"stage": 8, "from": 0, "count": 16, "input": bin, "z": bin, "a": bin}]}
```

### 12.3 Datasets

| op | arguments | permission | result |
|---|---|---|---|
| `datasets.upload` | `name`, `format`, `size`, `labels`?, `overwrite`?, `resume`?, `offset`?, `sha256`? + stream (§8.1) | `train` | `{"dataset": dataset, "created": bool}` |
| `datasets.upload_offset` | `name`, `size`, `sha256` | `train` | `{"offset": int, "size": int}`: the bytes of an interrupted resumable upload of that file the server holds, 0 for none (§8.1) |
| `datasets.derive` | `name`, `from`, `size`, `overwrite`? + stream (§8.1) | `train` | `{"dataset": dataset, "created": bool, "from": str, "rows": int, "replaced": [str], "added": [str]}` (capability `datasets-derive`): a new CSV dataset: `from` (a CSV dataset with a header line) with each column of the stream (a CSV with a header line and as many rows) replacing the column of its name or added after the last; fields are copied as written. `invalid_argument` for another row count, no header, a dataset that is not CSV, or `name` = `from`; `from` is never changed |
| `datasets.register` | `name`, `path`, `format`, `labels`?, `overwrite`? | `train` | `{"dataset": dataset, "created": bool}` |
| `datasets.list` | `limit`?, `cursor`?, `sha256`? | `read` | a page (§7.5) of `[dataset]`, sorted by name; with `sha256`, those holding that file |
| `datasets.describe` | `name` | `read` | the dataset object (§13.2) |
| `datasets.delete` | `name` \| `names` \| `models`, `dry_run`? | `train` (its owner, the project's owner) or `admin` | `{}`; a registered path is forgotten, the file stays; `conflict` while a queued or running job reads it. With `datasets-delete-many`: several at once (below) |
| `datasets.truncate` | `dry_run`? | `train` (each dataset's owner, the project's owner) or `admin` | every dataset of the project (capability `datasets-delete-many`, below); `conflict` while any job of the project waits or runs |
| `images.missing` | `hashes` | `train` | `{"missing": [str]}` (capability `image-text`): of these images (SHA-256, 64 lowercase hex digits, any number; 1.2: at most 10 000), those the project does not hold |
| `images.upload` | `hashes`, `sizes`, `size` + stream (§8.1) | `train` | `{"stored": int}` (capability `image-text`): the stream is the images' PNG files one after another, `sizes` their bytes (one per hash; any number and size, each image held in memory in turn (`out_of_memory` for one larger than the memory available); 1.2: at most 10 000 files and 256 MiB a call); each is checked against its hash (`integrity_error` otherwise) and kept in the project |

**Deleting several** (capability `datasets-delete-many`, 1.3, round
5e): `datasets.delete` takes one of
* `name` (str): one dataset; used by several models, it goes for all of
  them;
* `names` (array of str): datasets, each a name or a pattern `NAME*`
  (every dataset whose name starts with NAME). `*` alone is
  `invalid_argument` (`datasets.truncate` deletes them all), and so is a
  pattern whose datasets belong to more than one model (the message names
  them: name them, or choose by model);
* `models` (array of str): the datasets that trained or validated these
  models (every version of them; `normalize_from` too). A dataset that a
  model not named uses too is kept, and only unlinked from these
  models. A model with no known dataset has a `note`.

`name` and `names` together are `bad_request`; `names` (or `name`) and
`models` together are `invalid_argument`. A dataset deleted takes its
parts (`NAME.p01` … of a plan made before `split-on-demand`) with it.
Only a waiting or running job that reads one blocks: `conflict`, and
nothing is deleted. The answer: `{"dry_run": bool, "deleted": [{"name",
"size", "freed", "parts": [str], "models": [str]}], "unlinked":
[{"name", "models": [str], "kept_for": [str]}], "models"?: [{"name",
"datasets": [str], "known": bool, "note"?: str}], "listed", "freed",
"kept"}` (`listed`, `freed`, `kept`: §12.2, `delete-preview`). With
`"dry_run": true` nothing is deleted, and `blocked: [{"name", "jobs":
[str], "batches": [str]}]` lists the datasets a waiting or running job
reads (the jobs and their batches): the real call would be a
`conflict`. `datasets.truncate` answers the same for every dataset of
the project; it is `conflict` while any job of the project waits or
runs (whether or not it reads a dataset), and its dry run lists those in
`"waiting_or_running": {"jobs": [str], "batches": [str]}`.

`format`: `"csv"` (numbers, the first columns inputs, the rest targets; a
text last column is a class label), `"nmzd"` (the binary table of §13.8:
checked whole, its CRC included, before it is stored: `invalid_argument`
otherwise), `"text"` (UTF-8: names one per line, or running text),
`"idx-images"` and `"idx-labels"` (the MNIST files). A text model also
trains on a `"csv"` dataset of rows (capability `text-rows`): the
columns named by the job's `inputs` and `targets` (default `"input"` and
`"output"`; the others are ignored), every row one sequence from position
0 with only the output counted in the loss; a row longer than the model's
context is `invalid_argument` with its row number. Such a csv also builds
a text model's vocabulary (`--data NAME` in `models.create`).
An image model (`join( image ... + text ... )`, capability `image-text`;
its `models.describe` has `"image": [C, H, W]`) trains on a `"csv"` of
`image` and `text` columns: an `image` value is `sha256:HEX`, an image
the project holds (`images.upload`); the server reads no path. A client
uploads the images the server lacks first, then the CSV with each image
named by its hash. Images stay when a dataset is deleted (they are
shared by content). An image of another size than `[C, H, W]` is
`invalid_argument`, or with `resize` (bool, in the request that reads the
data: `models.train`, `models.test`, `models.predict`) scaled to fit, its
aspect ratio kept, centred, the rest the mean of its edge pixels; `resize`
for a model without an image is `invalid_argument`.
An image-output model (capability `image-output`, 1.2.0; its last layer `C:out`,
loss `l1` or `mse`; its `models.describe` has `"image": [C, H, W]`, its input, and
`"image_output": [C, H, W]`) reads a `"csv"` with an `image` column, named
and uploaded as above (other columns ignored): each image is the input and
the target. The requests that read its data (`jobs.train`, with its
validation, and `models.test`) need `noise` (float, 0 < sigma, any finite value; 1.2: at most 255): every
time an image is read it gets new Gaussian noise of that sigma on the 0..255
scale, clipped, as the input; the clean image is the target; `noise_seed`
(int >= 0, default 0) chooses the draws (a validation dataset draws from its
own stream), so the same seed gives the same noise here and in the library.
Without `noise` such a request is `invalid_argument` (a `jobs.train` when it
is submitted). `noise` without one is `invalid_argument`, and so is `noise`
for another model or whose output is not the input's shape.
A diffusion model (capability `diffusion`, 1.2.0; made with `--diffusion`;
its `models.describe` has `"image"` and `"image_output"`, both `[C, H, W]`,
and `"diffusion": {"timesteps": int, "schedule": "cosine", "predicts":
"noise", "text_drop": float}`) reads a `"csv"` with a `text` and an `image`
column, the images named and uploaded as above. Every time a row is read it
gets a random step and Gaussian noise of that step; the model's input is the
noisy image, the step and the text, its target the noise. `noise_seed` (int
>= 0, default 0) chooses the draws (a validation dataset draws from its own
stream; `models.test` the same for the same seed every time), so the same
seed gives the same draws here and in the library. `noise`, `inputs`,
`targets` and `window` for such a model are `invalid_argument`.
`labels` names the `idx-labels` dataset that goes with an `idx-images`
one. The dataset's `sha256` lets a client skip uploading a file the server
already has.

**Parsed once**. A server keeps a `csv` dataset, once a job has
read it, as a table in binary (its own cache, by the content's SHA-256):
later jobs on it do not parse the text again. Nothing in the protocol
changes; it is why a call on a known dataset starts at once.

**Choosing columns and windows** (capabilities `data-columns`,
`data-windows`). `jobs.train`, `jobs.predict`, `jobs.importance` and
`models.test` take, for `csv` and `nmzd` datasets:

* `inputs`, `targets` (str): column lists. An item is an index (0-based),
  a range `A-B` of indices (both included), a column name, or a range of
  names `NAME..NAME`; items are separated by `,`. With one of them, the
  other is every remaining column. Names need a header (a `csv` whose
  first row names the columns, or any `nmzd`). A single target column of
  class labels is one-hot encoded; labels elsewhere are
  `invalid_argument`. Without them the split is as before: the model's
  input size of first columns, then the targets.
* `window` (map): samples cut from a series, one row per time step.
  `size` (int ≥ 1, required): rows per window; `stride` (int ≥ 1,
  default 1): rows between window starts; `horizon` (int ≥ 0, default 0):
  the targets are those of the row `horizon` rows after the window's last;
  `series` (str, a column): a window never crosses a change of its value
  (a symbol); `scale` (str): `none` (default), `minmax` ((x − min) / (max
  − min)), `zscore` ((x − mean) / sd) or `last` (x / ref − 1, ref = the
  `scale_ref` column at the window's last row, default the last scale
  column), with statistics shared by the `scale_columns` (a column list,
  default every input column) over the window's rows; `scale_targets`
  (str): `none` (default), `same` (as the inputs) or `diff` (the scale
  without the offset, for targets that are differences). A sample is the
  window's input columns, `[size, inputs]` row after row. A server cuts
  the windows from the series when each batch needs them: a window
  dataset whose series and targets do not fit in the memory available is
  `out_of_memory`, saying what it needs (§15). `val_rows` (str, a
  column; capability `val-window-rows`): the validation dataset's
  column of window ends, in place of `rows`. With capability `data-windows-2`:
  `scale_range` ([LO, HI], numbers, LO < HI; minmax only): the window's
  [min, max] goes to [LO, HI] instead of [0, 1]; `scale_only` (a column
  list of inputs, none of them a scale column): divided by the window's
  scale without the offset (x · mul, the `diff` of an input, for an ATR in
  units of the window's range); `scale_targets` may also be a list of
  modes, one per target column (`"diff,diff,none"`); `rows` (a column):
  only rows where it is nonzero (and not NaN) end a window, so the data
  chooses strides, offsets and split boundaries (`stride` stays 1).
  Every scaling is x' = (x − off) · mul (+ LO with a range).

Errors in a list (an unknown name, a range out of bounds) fail the job
with `invalid_argument`; a value of the wrong type is `bad_request` when
the request is checked. Data errors name the dataset, not a file of the
server's: the client puts its own file's name back.

`datasets.register` names a file that is already on the server, if the
server's configuration allows its directory: `path` is relative to one of
the allowed roots, with `/` between its parts (no `..`, nothing absolute:
`forbidden`; a server without roots forbids it).

### 12.4 Jobs

| op | arguments | permission | result |
|---|---|---|---|
| `jobs.train` | below | `train` | the job object (§13.3) |
| `jobs.list` | `state`?, `batch`?, `owner`?, `all_projects`?, `limit`?, `cursor`? | `read` | a page (§7.5) of `[job]`, newest first; `state`, `batch` and `owner` filter; `all_projects` (bool): every project one sees instead of one |
| `jobs.status` | `id`, `history`? (bool, capability `job-metrics`) | `read` | the job object; with `history`, also `"history": [epoch event data]`, every epoch's `epoch` event (§9) in order |
| `jobs.cancel` | `id` | `train` (its owner, the project's owner) or `admin` | the job object; `conflict` if it finished |
| `jobs.delete` | `id` | `train` and at least trainer of its project (its owner, the project's owner) or `admin` | `{"deleted": id}`: a finished job is forgotten (capability `jobs-delete`); `conflict` while it is queued, preparing or running |
| `jobs.prune` | `project`?, `all_projects`?, `model`?, `tag`?, `state`? (`succeeded`, `failed` or `cancelled`), `older_than`? (int, seconds since it finished), `dry_run`? | `train`; the jobs the caller may delete | `{"dry_run": bool, "deleted": [id], "batches": [id], "followed": int}`: now, what `keep_finished_hours` deletes later (capability `jobs-prune`): the succeeded, failed and cancelled jobs the filters let through, and each batch whose last job goes with them; queued, running and interrupted jobs stay, and so does a job being followed (`followed` counts them); `dry_run` lists only |
| `jobs.retry` | `id` | `train` (its owner, the project's owner) or `admin` | the job object, queued again (`attempt` + 1); `conflict` unless it `failed`, was `cancelled` or `interrupted` |
| `jobs.pause` | `id` | `train` (its owner, the project's owner) or `admin` | the job object, `paused` true: a waiting job does not start until `jobs.resume` (capability `job-queue`); `conflict` unless it is `queued` or `held` |
| `jobs.resume` | `id` | as `jobs.pause` | the job object, `paused` false; `conflict` unless it is paused |
| `jobs.move` | `id`, `before`? (a job id) **or** `first`? (bool) | as `jobs.pause` | the job object: it now waits before `before`, or before every waiting job; `conflict` unless both are `queued` or `held` |
| `jobs.subscribe` | `id`, `after`? | `read` | a subscription (§9) |
| `jobs.model` | `id`, `optimizer`? | `read` | download (§8.2) of the job's trained model, while the job is kept; `optimizer` as in `models.download` |
| `jobs.predict` | below | `read` | the job object, `type` `predict` |
| `jobs.importance` | below | `read` | the job object, `type` `importance` |
| `jobs.output` | `id` | `read` | download (§8.2) of a succeeded predict job's rows: `{"name": id, "version": 0, "size", "storage": "job"}`, then the CSV; `not_found` for other jobs, `conflict` before it succeeded |

**The queue** (capability `job-queue`). Waiting jobs start in their
`order` (a number in the job's object while it waits; the job's sequence
number until it is moved), among the jobs that may start (their model's
earlier jobs done, the limits, a fair turn per user). `jobs.move` changes
a waiting job's `order`; a job never starts before a job of its model that
is running, whatever its order, and moving a training job before another
of its model changes which of the two trains first. A paused job keeps
its place and holds back the later jobs of its model (its `waiting` says
so) but no other job; a server restart keeps both.

A server may pause a training job itself (since 2.3.0): one that does not
fit in its device's memory, checked before it trains (or that runs out of
memory while it trains), while training jobs of its model wait after it.
It goes back to `queued` with `paused` true and a `waiting` that starts
`paused: ` and says what it needs and what is available, such as
`paused: it needs 1234.5 MiB of the GPU's memory and 1000.0 MiB is
available (…)`; the later jobs of its model stay as they were, waiting
for it, and are not cancelled, as they would be if it failed. `jobs.resume`
lets it start again; `jobs.cancel` cancels it and them. A job with no such
jobs after it fails with `out_of_memory` (§15), as before. Clients show
the `waiting` of a paused job when it starts `paused: `.

With capability `plan-pause-failed` (1.3.0) the same holds for any failure
of a training job while training jobs of its model wait after it (the rest
of a plan): it goes back to `queued`, `paused` true, its `waiting` starting
`paused: it failed (CODE): MESSAGE`, with CODE and MESSAGE those of the
error it would have failed with (§15), and the later jobs wait for it.
`jobs.resume` runs it again, from its last checkpoint when it has one (or
ends it `succeeded` with its result, when that was saved before it
failed); `jobs.cancel` cancels it and them. A job being cancelled, or with
no such jobs after it, fails as before.

**`jobs.train`**: `model`, `dataset` (str, required) **or** `datasets`
(array of 1 or more dataset names (1.2: at most 10000), capability `train-datasets`: one run
over all of them; both together are `bad_request`); `validation` (str: a
dataset used as the validation set, like `--val-file`) **or** `validations`
(array of 1 or more dataset names (1.2: at most 64), capability `train-validations`: each
read as `validation` is, windows and all, then joined in the order given
into one validation set; both together are `bad_request`; the job's object
has `validations` when there are several, and `validation` is the first);
`device`; `save`
(§14); `options` (map, §12.2) **or** `args` (array of str: the program's
option arguments, `["--epochs", "5", "--lr", "0.01"]`); `limit` (int: train
on the first N samples); `header` (bool, CSV: whether the first line is a
header; detected without it). Options override the model's stored
training configuration for this run (`lr_steps`, `"1e-3x3,3e-4x3,1e-4"`,
is a learning rate for each run of epochs); `batch` (str: a batch of the
same project, §12.10); `inputs`, `targets`, `window` (§12.3);
`keep_alive` (§12.5). With `datasets` (capability `train-datasets`):
`shuffle_files` (bool, default false: the datasets in the order given
each epoch; true: a new order every epoch), `seed` (int ≥ 0: that
order's generator); `normalize_from` (str: a dataset the model's input
normalization is fitted on before the run, instead of the training data)
and `normalize_groups` (`"feature"`: one statistic per input value;
`"channel"`: one per channel, the default) apply to any run. A run over
several datasets has one learning-rate schedule, one validation (the
`validation` dataset, or the last `val` fraction of each) and one early
stopping (`patience`) over the whole run, and keeps the best epoch's
weights; losses are over all datasets, weighted by their samples.
`shuffle_files_from` (int ≥ 1, capability `train-curriculum`): the
datasets in the order given for the epochs before it, a new order every
epoch from it on (it implies `shuffle_files`; the first shuffled epoch's
order is the one epoch 1 would have had). The
job is queued and run by one of the server's
workers: `queue_full` when the server's, the project's or the user's
queue is full, `invalid_argument` for more epochs than `max_epochs`
allows, `unavailable` when the requested device cannot be used,
`budget_exceeded` for `cuda` after the day's GPU minutes (§12.9). The
server chooses the next job round robin between users, within each
user's and each project's `max_concurrent_jobs`. A job that writes its
model (`save: "server"`, or a client model) holds it while it is queued
or running (deleting or replacing the model is `conflict` meanwhile).
**Jobs on one model run in the order they came** (capability
`model-queue`): a later job of any type on the same model is accepted and
waits (`waiting`: "for jN (an earlier job on model M)") until every earlier
job on that model has ended, while other models' jobs are scheduled around
it; the hold passes from one writing job straight to the next. When an
earlier training job fails or is cancelled, the model's later queued
training jobs of the same owner (the rest of a plan, a curriculum) are
cancelled, their `error` naming it ("job jN, ahead of it on model M,
failed: ..."); predict, test and importance jobs behind it, and other
users' training jobs, run on the model as it is. An older server answers
the second job with `conflict`.

**A batch is accepted whole** (capability `queue-hold`): a job
submitted with `batch` past the queue's limits (`queue_size`,
`max_queued_jobs`) is `held` instead of `queue_full`. It waits outside the
queue (`waiting` names the limit), and held jobs join the queue in the
order they were submitted as places free; the limits still bound the queue
itself, and the server's `max_held` bounds what is held (past it, and for
any job without `batch`, `queue_full` as before). A held job is a waiting
job everywhere else: it keeps its place in its model's queue, `jobs.cancel`
ends it `cancelled` at once (it never started), `batches.cancel` ends every
held job of the batch in the same step as its other jobs, `jobs.delete` is
`conflict`, and it stays held over a restart. An older server answers
`queue_full`.

**Jobs outlive the server.** A server that stops (or crashes) keeps its
queue: queued jobs are queued again when it starts; a job that was
running is `interrupted`, and queued again by itself only when that is
safe — its model and datasets are unchanged since it started, so the run
gives what the first would have — or left `interrupted` for
`jobs.retry`. A clean stop interrupts running jobs after their current
batch without writing anything, so that they can resume. Each run of a
job counts in `attempt`.

**`jobs.predict`**: `model`, `dataset` (str, required); `with_targets`
(bool, default false: the dataset's targets beside the predictions, and
`loss` and `accuracy` in the result: the program's `test --out`); `limit`,
`header`, `inputs`, `targets`, `window` (§12.3), `device`, `keep_alive`,
`batch`. The dataset may hold inputs only; without `targets` (and
without `with_targets`) the columns that are not `inputs` are ignored
(before 2.2 they were taken as targets and had to fit the model). Its result is
`{"rows": int, "outputs": int, "with_targets": bool, "size": int, "loss"?,
"accuracy"?}`; `jobs.output` downloads its rows: a header line
(`out0`, `out1`, ...; `p_CLASS` for a classifier; `mean0`, ..., `sd0`, ...
for a Gaussian NLL; then `target0`, ...), and a line per row, every
number written with 9 significant digits (`%.9g`), which reads back as the
same `float32`.

**`jobs.importance`**: `model`, `dataset` (required); `groups` (str:
`inputs` (default), `features`, `ages[:N]` or `NAME=COLS;NAME=COLS`, the
library's `nmz_importance_groups`); `repeats` (1 or more, default 5; 1.2:
at most 1000), `seed`,
`limit`, `header`, `inputs`, `targets`, `window`, `device`. Result:
`{"samples", "repeats", "base_loss", "scale_ratio", "groups": [{"name",
"inputs", "delta", "ci95", "weight_rms"}]}`, the groups in the order of
the spec: `delta` is the mean loss increase when the group's columns are
shuffled between the samples, `ci95` the half-width of its 95% interval,
`weight_rms` the first layer's weights over the group (nil when not
known), `scale_ratio` how far apart the inputs' scales are (the weights
compare only near 1). With capability `importance-outputs` explicit
groups may overlap (each is permuted on its own pass; a group without
inputs fails the job), and the result adds `seeds` (repeat r's seed,
`seed + r`: one row order per repeat, the same for every group),
`target_base` (each target's own loss term with nothing permuted; they add
up to `base_loss`) and per group `repeats` (its increase in each repeat)
and `targets` (the increase of each target's term; they add up to
`delta`). With capability `importance-partial`: `sample` (int ≥ 2:
that many rows drawn at random from `seed`, instead of all of them);
per group `targets_ci95` (each target's 95% half-width, nil with one
repeat); and a cancelled job keeps the repeats it finished: it ends
`cancelled` with a result that has `"stopped": true` and `repeats` = the
finished ones (none finished: no result, as before). With capability
`importance-groups` the groups run one after the other, each with all its
repeats: a running job's object (§13.3) has `partial`, the result's fields
for the groups finished so far (each final) with `groups_total`; a
cancelled job's result holds those groups, with `"stopped": true` and
`groups_total` (none finished: no result).

Predict and importance jobs read the model and never write it: they wait
in the same queue, within the same limits and devices, and hold no
claim on the model.

**`jobs.cancel`**: a queued job is cancelled at once; a running one stops
after its current batch (the model keeps the weights of the batches
already done only when `save` writes them, §14).

### 12.5 Inference

Synchronous: the answer is the RESPONSE.

**Where the model came from** (capability `model-cache`): every answer
of `models.predict`, `models.test` and `models.generate`, and the RESPONSE
head of `models.generate_stream`, may add `"model_cache"`: `"hit"` (a copy
the server kept loaded), `"miss"` (read from its file, and kept if it fits)
or `"off"` (the server keeps none), and `"load_s"` (`float`: the seconds
the lookup and any read took). A server never answers from a copy older
than the model's last write, nor one the caller may not read. Clients may
show them; an older server sends neither.

**`keep_alive`** (capability `gpu-release`) on `models.predict`,
`models.test`, `models.generate` and every job: how long the server keeps
its GPU loaded after the request or job ends (int seconds, or a str
`"30s"`, `"10m"`, `"2h"`; `-1` = as long as allowed). A server gives the
GPU back after `gpu_idle_release_minutes` without GPU work; `keep_alive`
postpones that, up to the setting `max_keep_alive_minutes` (§12.9; more is
`invalid_argument`). A value that is no duration is `bad_request`.

**`models.predict`** (`read`): `name`, `device`?, and one of

* `inputs`: one sample (an array of numbers), several (an array of arrays
  of numbers), or a `bin (f32)` of N samples (N × the model's input size
  values, row after row);
* `dataset` (str) and `sample` (int): one sample of a dataset, with its
  target;
* `text` (str), for a text model: the distribution of the next character,
  or, for a model that reads BPE tokens (1.1), of the next token: the ten
  most likely (`top`, int ≥ 1: that many, capability `count-options`, 1.3 round 6a), the likeliest first, each
  `{"char": str, "p": float}`, or `{"token": str, "id":
  int, "p": float}` with the token shown as the views show it (a space
  as `␣`, a line break as `⏎`, a tab as `\t`, another control character
  or a byte that is no whole character as `\xNN`).
* `ids` (`bin (i32)`, capability `predict-ids`, 1.3 round 6b), for a text
  model, instead of `text`: a sequence of the model's unit ids (characters
  or tokens, as `models.tokenize` and this answer's `ids` give them), and
  the same distribution of the unit that follows it. This is step-by-step
  generation: a client sends the prime once as `text`, then each time the
  answer's `ids` with the chosen unit's `id` appended, so the sequence is
  never cut again from text (a text cut again can come out otherwise, and a
  byte-level token can be part of a character).

With `predict-ids`, every `models.predict` answer carries `revision` (str):
the stored model's revision, opaque, to compare for equality only. It is
the same as long as the model is not written, and changes at every write of
it (a new version, a change in place such as `models.step`, `models.set` or
`models.reinit`, an upload, `models.vocab_remove`, a model of the name
deleted and made again), across restarts of the server. A client building a
text step by step compares it from step to step: another revision means the
model changed under it (its ids may mean other units). A model stored by an
older server keeps a steady revision until it is next written.

With `predict-ids`, a text model's answer (to `text` or `ids`) has more:
`ids` (`bin (i32)`), the sequence the distribution follows (the text's
units, or the ids sent); every `next` item has `id` (a character model's
too), `bytes` (`bin`, the unit's raw bytes: a token's bytes, a special
token's text, a character's UTF-8) and `label` (str, the unit as the views
show it, as `models.tokenize`'s `labels`); `char` and `token` stay as they
were. `top` has no upper bound but the vocabulary: more gives every unit.
The probabilities are at temperature 1, the likeliest first, equal ones the
smaller id first; the model reads the last context window of the sequence
(its `context` positions; a recurrent model all of it). `special` (bool,
default false, with `predict-ids`): a special token's text in `text` is that
token (as a prime is read by `models.generate`, and `models.tokenize`'s
`special`); false reads it as plain text, as before. An empty sequence (a
`text` that gives no unit, `""` included, or an `ids` of 0 bytes) begins
after the model's end of a text, as `models.generate` begins from an empty
prime: a BPE model's first special token (`<|endoftext|>`), else its line
break; a character model's line break. The answer's `ids` is then that one
id, and the client carries on from it (it need not download the model to
find it). A model with no such unit refuses an empty sequence,
`invalid_argument` in a sentence that says so. (A round-4a client never sends
an empty `text` expecting an answer: a server of 1.2 refuses it, and that
client asks for a text itself; nothing changes for it.) `invalid_argument`,
in a sentence: an id outside the vocabulary, a `bin` whose length is not a
multiple of 4; `bad_request`: both `text` and `ids`. A server without the
capability does not know `ids`: a client checks for it first.

```
{"outputs": bin (f32), "shape": [2, 1], "predicted": [0, 0], "classes": nil, "targets": nil, "device": "cuda"}
{"text": "Alice was", "next": [{"char": " ", "p": 0.41}, {"char": "s", "p": 0.12}], "device": "cpu"}
{"text": "Alice was", "next": [{"token": "␣a", "id": 257, "p": 0.18}, ...], "device": "cpu"}
{"text": "Alice was", "ids": bin (i32), "next": [{"token": "␣a", "id": 257, "bytes": bin, "label": "␣a", "p": 0.18}, ...], "device": "cpu"}
{"ids": bin (i32), "next": [{"char": " ", "id": 1, "bytes": bin, "label": "␣", "p": 0.41}, ...], "revision": "1767225600.3.812", "device": "cpu"}
```

`outputs` is `shape[0]` samples × `shape[1]` outputs as `float32`
(§4.4); `predicted` the index of each sample's largest output; `classes`
the class names when the data has them (else nil); `targets` (`bin (f32)`
of the same shape, or nil) the dataset sample's target. A request of N
samples takes N × inputs × 4 bytes as `bin (f32)`, plus the map, and its
answer N × outputs × 4 bytes, plus `predicted`; the server's memory is the
only bound on N (1.3; a server of 1.2 stops at 100 000 samples). A 4 MiB frame takes about 260 rows of 4,000
inputs. A client splits more rows into requests that fit a frame (the
reference program does), or uploads them as a dataset for `jobs.predict`;
a sample, or its answer, larger than a frame travels as a stream (§8.3).

**`models.test`** (`read`): `name`, `dataset` (required), `limit` (int),
`header` (bool), `inputs`?, `targets`?, `window`? (§12.3), `device`?,
`batch`? (int 1 or more, capability `test-batch`; 1.2: at most 1000000: the rows, or
sequences, evaluated in a pass; the memory a pass takes grows with it;
default the library's).

```
{"dataset": "iris", "samples": 150, "loss": 0.105, "accuracy": 0.973, "perplexity": nil,
 "classes": ["setosa", "versicolor", "virginica"], "confusion": [[50, 0, 0], [0, 47, 3], [0, 1, 49]], "device": "cpu"}
```

`confusion[t][p]`: samples of true class `t` predicted as `p` (classifiers
with 2–100 outputs, or 2 to `confusion_max` (int ≥ 2, capability `count-options`, 1.3 round 6a), and nil when the
memory has no room for it; else nil — regression, where `accuracy` is nil, has
none); `perplexity` for text models. With capability `output-accuracy`, a
model with several bce outputs adds `output_accuracy` (each output's
accuracy, p >= 0.5; nil for another loss's output; `accuracy` is their
mean) and has no `confusion` (its outputs decide one by one). An
image-output model (capability `image-output`, 1.2.0) needs `noise` (§12.3) and
answers `{"dataset", "samples", "loss" (the l1), "accuracy": nil, "psnr",
"input_psnr", "device"}`: the PSNR in dB of the model's outputs (clipped to
0..1) and of the noisy inputs against the clean images. A diffusion model
(capability `diffusion`, 1.2.0) answers `{"dataset", "samples", "loss" (the
mse of the predicted noise), "accuracy": nil, "device"}`.

Class labels (capability `class-match`): a CSV numbers its labels in the
order they first appear in it; the server matches them by name to the
model's classes, for training, validation, `models.test`, `jobs.predict`
and `jobs.importance` alike. A label the model does not know fails the
request or job (`invalid_argument`, naming it); training data gives a model
with fewer classes than outputs (a new one) its next classes, in the order
of its files.

**`models.generate`** (`read`): the program's `generate` — `prime` (str),
`length` (int), `temperature` (float), `top_k` (int), `seed` (int ≥ 0),
`count` (int: at most the server's limit, `invalid_argument` at once above
it, with the limit in the message; 1.2.0), `new_only` (bool), `context` (int), `no_cache` (bool),
`dataset` (str: the items that count as known for `new_only`; default:
the ones the model recorded), `device`?, `image` (bin, capability
`image-text`: an image model's picture, a PNG file's bytes; the text is
written about it, after a text's start and `prime`, and ends at a text's
end; `generate_stream` and `chat.turn` take it too; `resize` (bool): one
of another size fitted, as for data). An image-output model (capability
`image-output`, 1.2.0) takes `image` (required) and `resize` and returns the image it
gives as a PNG file (8-bit grey or RGB), `{"kind": "image", "image": bin,
"device": str}`; `seed` is accepted and has no effect. A diffusion model
(capability `diffusion`, 1.2.0) takes `prime` (the text the images show;
none: no text), `steps` (int 1..its timesteps, default 50), `guidance`
(float 0 or more, any finite value (1.2: at most 100), default 3; 1: the text's pass alone), `seed` (int >= 0,
default 1: the same seed, the same images) and `count` (int 1 or more and at most
the server's limit (1.2: also at most 1024), default 1; image i of a seed is the same for every count) and returns `{"kind":
"images", "images": [bin, ...], "seed": int, "device": str}`, each a PNG
file. Line-per-item models
(names) return distinct items:

```
{"kind": "items", "items": [{"text": "Marla", "known": false}, {"text": "Anna", "known": true}], "attempts": 12, "device": "cpu"}
```

running-text models return passages (one per seed `seed`, `seed+1`, …):

```
{"kind": "text", "texts": ["Alice was beginning to get very tired..."], "device": "cpu"}
```

With capability `generate-2` a model with a BPE tokenizer (GPT-2)
generates too (running text, `length` in tokens), and the request may add
`top_p` (float, 0..1: nucleus sampling), `stop` (a str, or a list of any
number (1.2: at most 16): the text ends before the first of them, which
is not included),
`repetition_penalty` (float, 1 or more, any finite value; 1.2: at most 100) and `end` (a str, below).

With capability `generate-settings` a text model stores its own
`length`, `temperature` and `end` (`models.create`, `models.set`), and a
request's fields override them for that request only: `length` is the
request's, else the model's, else the request is `invalid_argument`
("no output length": there is no default length); `temperature` the
request's, else the model's, else 0.7; `end` is a str, this request's
end text instead of the model's (`""`: none), and generation stops when
the model writes it, which is not part of the text (an end-of-text token
is ended at with `"end": "<|endoftext|>"`; a server with `generate-2` but
without `generate-settings` takes `end` as a bool: stop at that token).
`stop` texts are added to the end text.

**`models.generate_stream`** (`read`, capability `generate-stream`):
the same request for one running text (`count` 1; a model of items is
`invalid_argument`), answered as a download (§8.2) while it is generated:

```
C: REQUEST         {"op": "models.generate_stream", "name": "gpt2", "prime": "Hello", "length": 40, "top_p": 0.9}
S: RESPONSE MORE   {"kind": "text", "device": "cpu"}
S: DATA     MORE   " there"                       (each piece of the text as it becomes final)
S: DATA     MORE   ", how are you?"
S: END             {"size": 20, "sha256": <32 bytes>}
```

The DATA frames carry the generated text only (not the prime), in UTF-8
pieces whose concatenation is the text (a piece may end inside a
character); a stop text never appears. ABORT ends the generation at its
next step, and the stream ends with ERROR `cancelled` (§7.4); a
generation that fails after some text ends with its ERROR too (1.2.0:
before, such a stream had no last frame).

**Past the context window** (1.2.0): when the prime's tokens and `length`
together are longer than the window (`context`, else the model's), the
answer of `models.generate` and the head of `models.generate_stream` add
`"window": int`, the window: past it the model sees only the newest half
of the window (the window slides), which a client says before the text.
ABORT of `models.generate` also ends the generation at its next step
(answered `cancelled`).

**Chat sessions** (capability `chat`): a conversation with a text
model whose turns reuse what the model already read. `chat.open`
(`read`; `name`, `device`?, `gpu_driver`?) loads the model for this
connection with its attention cache and answers `{"session": str,
"device": str, "idle_minutes": int}`, `device` being where every turn of
the session computes (without `device`, the server's default: the GPU
where it has one);
the model must be a text model with a chat format (`chat_user` and
`chat_agent`, stored with `models.create`'s `--chat-user`/`--chat-agent`
or `models.set`), else `invalid_argument`. `chat.turn` (`read`; `session`,
`prime`, and `models.generate`'s `length`, `temperature`, `top_k`,
`seed`, `context`, `stop`, `end`) answers as `models.generate_stream`
does, the answer as DATA frames while it is generated; `prime` is the
whole conversation so far ending with the agent prefix (the client keeps
the history and drops the oldest turns that no longer fit), a str, or a
bin when it holds bytes that are not UTF-8 (a byte-level model's answer).
The session keeps the cache of the last prime and answer, so only the
text after the common prefix is encoded; END adds `reused` (positions of
the prime taken from the cache) and `cached` (positions it holds now). A
turn also ends at the model's end of text. `chat.close` (`session`)
answers `{}`.

```
C: REQUEST         {"op": "chat.open", "name": "agent"}
S: RESPONSE        {"session": "9f2c…", "device": "cpu", "idle_minutes": 15}
C: REQUEST         {"op": "chat.turn", "session": "9f2c…", "prime": "User: Hi\nAgent: ", "length": 40, "stop": ["User: "]}
S: RESPONSE MORE   {"kind": "text", "device": "cpu"}
S: DATA     MORE   "Hello"
S: END             {"size": 5, "sha256": <32 bytes>, "reused": 0, "cached": 21}
C: REQUEST         {"op": "chat.close", "session": "9f2c…"}
S: RESPONSE        {}
```

A session belongs to its connection: another connection's `chat.turn`
or `chat.close` of it is `not_found`, and it ends when the connection
closes, after the server's `[chat] idle_minutes` unused, or with
`chat.close` (then `not_found`). One turn at a time: a turn while
another runs is `conflict`. A user holds at most `[chat]
sessions_per_user` sessions (`quota_exceeded`, saying so). A session's
model and cache stay on its device between turns: one on the GPU holds
the GPU's memory until it ends, so the server does not give the GPU back
while one is open (`holding.sessions` counts them, §12.1;
`server.release` is `conflict`), and its idle time starts when the last
one ends. A server without the capability answers
`unknown_operation`. With it, `models.set` also takes the chat format,
`chat_user` and `chat_agent` (str, `""`: none), and its reply then has
`chat: {"user", "agent"}`.

### 12.6 Trace

**`models.trace`** (`read`): one sample forward and backward, nothing
changed (the update is only previewed) — the program's `trace`. The
sample: `inputs` (array of numbers or `bin (f32)`) and `target` (the same),
or `dataset` and `sample`, or `text` for text models; `device`?. The answer
is a download (§8.2):

```
S: RESPONSE MORE   {"events": 41, "truncated": false, "format": "jsonl", "size": 52311, "device": "cpu"}
S: DATA     MORE   {"step":1,"phase":"forward","layer":0, ...}\n ...
S: END             {"size": 52311, "sha256": <32 bytes>}
```

The stream is the library's trace format — JSON, one event per line, each
line ending with `\n`, exactly as `nmz_trace_event_write_json` writes it —
carried as bytes, not re-encoded: a web page or the program reads it as
it is. `truncated` is true when the server's `max_events` cut it short.
A server that disables traces answers `forbidden`.

`last_only` (bool, a text model; capability `model-ops`): the loss of the
last position alone, followed back through the sequence — what the
program's `compare` shows of each model.

**`models.step`** (`train`: the model's owner, the project's owner, or `admin`; capability `model-ops`): one training
step on one sample — the program's `step`: a pass in training mode, its
gradients, one update of the optimizer. The sample is `models.trace`'s;
`options` (or `args`) change the training settings for this step only
(`lr`, `optimizer`, …); `trace` (bool) asks for the step's events. The
step changes the model's **current version in place** (no new version per
step), the optimizer's state (momentum, Adam's moments) stored with it, so
the next step goes on from it. `conflict` while a training job of the
model is queued or running. The answer is a download (§8.2): the trace's
lines when `trace` is true, else none, after a head with the step's
numbers:

```
S: RESPONSE MORE   {"step": 3, "loss": 4.72, "loss_after": 3.71, "update_norm": 0.33, "update_max": 0.001,
                    "weights": 169987, "version": 2, "events": 0, "truncated": false, "format": "jsonl",
                    "size": 0, "device": "cpu"}
S: END             {"size": 0, "sha256": <32 bytes>}
```

`step`: the model's backward passes so far; `loss`: before the step;
`loss_after`: on the same sample after it, in evaluation mode;
`update_norm` and `update_max`: the L2 norm and the largest change of the
update; `weights`: how many parameters there are.

**`models.gradcheck`** (`read`; capability `model-ops`): the
numerical gradient check of one sample (`models.trace`'s), in evaluation
mode, nothing changed: `{"checked", "failures", "kinks", "max_abs_error",
"max_rel_error", "worst": {"layer", "param", "index", "analytic",
"numeric"}, "passed": bool, "device"}`.

**Views computed where the model is** (capability `trace-views`): with
`view` (a map), `models.trace` and `models.step` make the pass the program
makes for a model of its own and answer what its views print, not the
events: `x` and `t` (each `{"shape": [int], "data": bin (f32)}`) are the
program's sample and target, `args` the training options as for
`models.step`. `t` may give classes instead, `{"shape": [int], "ids": bin
(i32)}`: one class per element of `shape`, the target one-hot over the
model's outputs (`shape` + `[outputs]`), all zero where the id is −1. A
text model's sample is its ids `[1, T]` and its target the next ones as
classes `[1, T]` (one-hot, a vocabulary of 49 152 would take 192 KiB a
position). `view`: `ascii`, `legend`, `full` (bools), `max_rows`,
`max_terms`, `at` ([c, y, x], a convolution's position), `unit`, `layer`
(an index), `pos`, `head` (from 0; -1 or absent: the view picks),
`attn_n` (the attention layer from 1). The answer is a download (§8.2)
whose head has `loss`, `step`, `format: "text"`, `size` and `device`
(`models.step` also `version`), and whose bytes are the view's lines,
UTF-8, each ending in a newline: the library's (`nmz_explain_trace`), so
the lines are the program's for the same pass. A text model's view adds a
pass of the last step's loss alone (how far its gradient reaches) before
the pass itself. **`models.survival`** (`read`): `ids` (`bin (i32)`, a
text model's ids, at least 3) and `layer`? (the recurrent layer from 1,
default 1) → `{"kind": "rnn"|"lstm"|"gru"|"gpt", "layer", "steps",
"units", "loss", "h", "c", "gate_prod", "x": bin (f64) or nil, "n_keep":
bin (i32) or nil, "device"}`, one number per step in each: how much of the
last prediction's loss gradient reaches each step (`nmz_net_survival`),
the numbers the program's `compare` prints. (1.3) When a step keeps more
than 2³¹ − 1 units, `n_keep` is a bin of int64 (little-endian) and the
answer adds `"wide": true`, only for a client that said `wide_sizes`
(§4.5); without `"wide"` it is int32 as before.
Both need `[trace] enabled`.

**`models.gates`** and **`models.attention`** (`read`; capability
`model-inspect`): what a text model does over a text, computed
by the server on the request's device (`device`, `gpu_driver` as in
§12.5) with the library's statistics, so a server's model is examined
where it is and gives the numbers a program computes for a model of its
own; the answer holds the numbers, never the model. The text is `text`
(str), or without it `from`? (int, characters, default 0) and `chars`?
(int ≥ 2; default 2000) of the model's training data: the dataset the job
that trained its current version trained on (`invalid_argument` when the
model has none on the server). It is read as a text file is (a leading BOM
dropped, CRLF and CR as LF) and taken in the model's units: its
characters, normalised as its vocabulary says (a character outside the
vocabulary is `invalid_argument` naming it), or, for a model that reads
BPE tokens (1.1), its tokenizer's tokens (a special token's text read as
plain text). Both answer `{"characters": int (a model that reads tokens:
"tokens": int; the text's length in those units), "dataset": str|nil (the
training data's name when no text was sent), "device": str, ...}`:

- `models.gates`: every LSTM and GRU layer's gate activity over the text
  as one stream (evaluation mode, the state carried through passes of 256
  positions): `"layers": [{"layer": int (the layer's index), "lstm": bool,
  "units": int, "steps": int, "sums": [float × 4·units] (per gate block,
  lstm i f g o or gru z r h̃, each unit's values summed; the candidate
  block 0), "hist": [[int × 4] × 4] (per block: values below 0.1, 0.1–0.5,
  0.5–0.9, above 0.9)}]`.
- `models.attention` (`layer`? the attention layer from 1, `head`? from 1;
  default 1 and 1): over windows of the context length (256 without one),
  each from position 0: `"window": int, "heads": int (the chosen layer's),
  "ids": [int] (the first window's token ids), "weights": bin (f32, T × T:
  the chosen head over the first window, query × key) or nil when the
  layer has fewer heads, "layers": [{"layer", "heads", "queries": int,
  "mass", "base": [float × heads·9], "entropy", "top": [float ×
  heads]}]`: per head, the weight on nine kinds of key position against
  what uniform attention gives (itself, the previous character, the one
  two back, earlier copies of the same character, the character after an
  earlier copy, the start of the word, the last space or punctuation, the
  window's first position, more than 16 back; for a model that reads
  tokens, the same of its tokens, a word also starting at a token that
  begins with white space), the entropy of its weights and its largest
  weight, summed over the queries from position 2 on.

### 12.7 Users and API tokens

On a server with accounts (capability `users`); otherwise `forbidden`.
Passwords never travel: `users.create` and `users.passwd` take the
**verifier** of §6.2 — `salt` (bin, 16), `iterations` (int, at least the
server's `password_iterations`), `stored_key` and `server_key` (bin, 32
each) — computed by the client.

| op | arguments | permission | result |
|---|---|---|---|
| `users.list` | `limit`?, `cursor`? | `admin` | a page of `[user]` (§13.6), sorted by name |
| `users.describe` | `name`? | oneself, or `admin` | the user (default: oneself) |
| `users.create` | `name`, `admin`? (bool), the verifier? | `admin` | the user; without a verifier the user has no password (API tokens only). The user's own project (their name, or the name and `-2`, `-3`, … when taken) is created with them |
| `users.passwd` | `name`?, the verifier | oneself from a password session, or `admin` | the user |
| `users.delete` | `name` | `admin` | `{}`; their tokens go, their projects (with the data) pass to the admin who deletes them; `conflict` for the last admin |
| `tokens.create` | `name`, `scope`? (`read`, `train` — the default — or `admin`), `expires_hours`?, `key`? (bin, 32), `user`? | oneself, or `admin` for `user` | `{"token": token}` (§13.6); without `key` the server draws the token and adds `"secret": str`, shown once |
| `tokens.list` | `user`?, `all`? (bool, admin) | oneself, or `admin` | `{"items": [token], "next": nil}` |
| `tokens.delete` | `name`, `user`? | oneself, or `admin` | `{}` |

`key` is `SHA-256(token)` of a token the client drew (`nmz_` and 48 hex
digits on the reference client): the token itself never crosses the
network. A token's scope is at most its user's (`admin` for admins
only), and a `read` session makes `read` tokens only.

### 12.8 Projects

| op | arguments | permission | result |
|---|---|---|---|
| `projects.list` | `limit`?, `cursor`? | `read` | a page of the projects one is a member of (every one for an admin), sorted by name |
| `projects.describe` | `name`? | a member, or `admin` | the project (§13.7) (default: one's default project) |
| `projects.create` | `name`, `owner`? (admin), `description`? (str) | `train` | the project; the caller (or `owner`) is its owner; `conflict` if the name is taken |
| `projects.set` | `name`, `description` (str; `""` or nil: none) | its owner, or `admin` | the project (capability `project-info`, 1.3 round 6a): its description, any length, kept with the accounts |
| `projects.delete` | `name`, `force`? (bool) | its owner, or `admin` | `{}`; `conflict` while it has queued or running jobs, or models and datasets (without `force`: with it they are deleted too). `"default"` stays |
| `projects.grant` | `name`, `user`, `role` (`reader`, `trainer`, `owner`) | its owner, or `admin` | the project |
| `projects.revoke` | `name`, `user` | its owner, or `admin` | the project; the project's owner stays |

A project's name follows the rules of §1. A server with a tokens file and
no accounts has the one project `"default"` (projects.create is
`forbidden` there).

### 12.9 Settings: quotas, limits, retention

Settings are inherited **system → user → project**: the system level is
the server's configuration; a user's and a project's levels may set a
value, and a lower level may only **tighten** what the level above
allows. What applies to a request is the stricter of its project's value
(system → the project's owner → the project) and the acting user's
(system → the user).

| key | type | |
|---|---|---|
| `quota_mb` | int | MiB of everything stored: a project's own, and everything a user stores (0 = unlimited: the disk). The only limit on what is stored (§15) |
| `max_concurrent_jobs` | int ≥ 1 | jobs training at once (the system: the server's workers) |
| `max_queued_jobs` | int ≥ 1 | jobs waiting (the system: the server's queue) |
| `max_epochs` | int ≥ 1 | epochs of one job |
| `gpu_minutes_per_day` | int | GPU time per user and per project per day (UTC), minutes (0 = unlimited). Over it, `auto` runs on the CPU; `cuda` waits for the next day (a request asking for `cuda` then is `budget_exceeded`) |
| `max_keep_alive_minutes` | int | the longest `keep_alive` a request may ask (§12.5), minutes (0 = unlimited) |
| `dataset_retention` | str | when datasets are deleted (§14) |
| `model_retention` | str | when stored (`save: "server"`) models are deleted (§14) |
| `client_model_retention` | str | when `save: "client"` models are deleted (§14) |

| op | arguments | permission | result |
|---|---|---|---|
| `settings.show` | `project`? \| `user`? \| `system`? (bool) | a member / oneself / anyone (an admin: any) | `{"level": "project"\|"user"\|"system", "target": str\|nil, "settings": {KEY: setting}, "usage": int}` |
| `settings.set` | `project`? \| `user`?, `key`, `value` | the project's owner / `admin` | as `settings.show`; `invalid_argument` when the value would exceed the level above |

A setting: `{"value": the effective value, "source": "system"|"user:NAME"|"project:NAME", "set": the value set at this level or nil, "what": str}`.
`value` is an int or, for the retention keys, a str; `nil` in
`settings.set` removes the level's own value (it inherits again).
Without `project` and `user`, both operations act on the default project.
`usage` is bytes: the project's, or the user's.

**`storage.usage`** (capability `storage`): `user`? (str; another
user's for an admin, `forbidden` otherwise), `detail`? (bool) → `{"user":
str, "quota_mb": int (0 = none), "used": int, "models": int,
"client_models": int, "datasets": int, "jobs": int, "uploads": int,
"imports": int, "collections"?: int, "disk_free"?: int, "items"?: [{"kind":
"model"|"client_model"|"dataset"|"job"|"upload"|"import"|"collection", "project": str,
"name": str, "size": int}]}` (`collections` and the kind `collection`: capability `collections`; `collections` is
the part of `datasets` that collections take, as `client_models` is of `models`, so `used` stays the sum of the
keys a client before it knows): bytes of what the user stores, which is what
counts against the quotas: models with every version (`models`, of which
`client_models` are `save: "client"` models), uploaded datasets (not
registered paths), jobs' files, uploads not finished yet (`uploads`:
deleted 24 hours after their last bytes) and the files kept for an import
that has not succeeded (`imports`); `used` is their sum. `disk_free`: the
bytes free on the server's disk. `items` with `detail`. With this capability nothing is deleted unless a policy says so:
the defaults keep datasets, models, `save: "client"` models and finished
jobs until they are deleted. `datasets.list` takes `sha256` (64 hex
digits): only the datasets holding that file, so a client reuses one
instead of uploading the same bytes again.

An int limit is tighter when smaller (0, unlimited, is the loosest); a
retention policy is tighter when it keeps every condition of the policy
above, a `ttl` as short or shorter.

### 12.10 Batches

A batch groups jobs (one per file of a data set, say) and adds up their
progress.

| op | arguments | permission | result |
|---|---|---|---|
| `batches.create` | `label`?, `jobs`? | `train` | `{"batch": batch}` (§13.5). `jobs` (int 1 or more (1.2: at most 100000), capability `hold-limits`): the number of jobs about to be submitted to it; `queue_full` (naming how many fit) when they cannot all be queued or held now, and the batch is not made; else its object has `expected` and room to hold them is kept for 10 minutes (or as long as the server keeps it: the reference server's `[jobs] batch_reserve_s`, 1.3) |
| `batches.list` | `limit`?, `cursor`? | `read` | a page of `[batch]`, newest first |
| `batches.status` | `id` | `read` | the batch |
| `batches.cancel` | `id` | `train` | the batch: its queued and running jobs (one's own, or every one for the project's owner) are cancelled |
| `batches.pause` | `id` | `train` | `{"batch": batch, "paused": [id]}` (capability `batch-pause`, 1.3 round 6a): every waiting job of the batch (queued or held; one's own, or every one for the project's owner) is paused as `jobs.pause` pauses one. The running job finishes and nothing more of the batch starts: a plan stops after its current stage. Kept over a restart. `conflict` when nothing waits, or everything waiting is paused already |
| `batches.resume` | `id` | `train` | `{"batch": batch, "resumed": [id]}`: the jobs a user paused start again, in their order. A job the server paused (its `waiting` says why: it failed, or did not fit in memory) is left for `jobs.resume`, which runs it again; `conflict` when no job is paused, saying how many the server paused |
| `batches.delete` | `id` | `train` (its owner, the project's owner) or `admin` | `{"deleted": id, "jobs": int}`: a finished batch and its jobs are forgotten (capability `jobs-delete`); `conflict` while one of its jobs is not finished, `forbidden` when it holds another user's jobs and the caller is not the project's owner |

A job joins a batch with `"batch": id` in `jobs.train`; `jobs.list` with
`"batch"` lists them. A batch is forgotten with its last job.

### 12.11 Collections (capability `collections`, 1.3 round 6d)

A collection holds texts (items) and their vectors, made by one text model, in a project: what a search by
meaning and retrieval-augmented generation (RAG) read. Managed as datasets are; its model is the one whose
vectors it holds.

| op | arguments | permission | result |
|---|---|---|---|
| `models.embed` | `name`, `text` (str, or a bin of its bytes), `pool`? (`"mean"` \| `"last"`, default mean), `device`?, `keep_alive`? | `read` | `{"model", "version", "dim", "pool", "tokens", "fingerprint", "vector": bin (f32 × dim), "device"}` |
| `collections.create` | `name`, `model` | `train` | `{"collection": collection}` (§13.9); `conflict` when the project has one of that name |
| `collections.list` | `limit`?, `cursor`?, `model`? (only that model's) | `read` | a page of `[collection]` by name |
| `collections.describe` | `name` | `read` | collection |
| `collections.sources` | `name`, `limit`?, `cursor`? | `read` | a page of `[{"source", "items"}]` by source: the files it holds items of |
| `collections.items` | `name`, `limit`? (default 100), `cursor`? or `after`? (an id), `source`?; or `ids` ([int]) | `read` | a page of `[item]` by id (`next`: the last id shown, as a str); with `ids`: those items, and `missing` ([int]) |
| `collections.add` | `name`, `texts` ([str or bin], 1 or more), `sources`? ([str], one per text), `device`? | `train` | `{"ids": [int], "model_version", "tokens", "device", "collection": collection}`: embedded and added at once, as one write |
| `collections.upload` | `name`, `file` (str: the file's name as the user gave it, each item's `source`), `size`, `chunk`?, `overlap`?, `device`?, and the resumable upload's `resume`, `offset`, `sha256` (§8.1, as `datasets.upload`); then the stream | `train` | `{"job": job, "file", "size"}`: a `collect` job queued (§12.4) that cuts the file into chunks, embeds them and adds them |
| `collections.upload_offset` | `name`, `size`, `sha256` | `train` | `{"offset", "size"}`: as `datasets.upload_offset` |
| `collections.remove` | `name`, `ids` ([int]) or `source` (str) | `train` | `{"removed": int, "missing": [int]}`; `not_found` when nothing was removed |
| `collections.search` | `name`, `text` (str or bin), `k`? (int ≥ 1; default the server's, 10), `exact`? (bool), `device`? | `read` | `{"collection", "model", "method": "exact" \| "hnsw", "model_version", "k", "tokens", "search_ms", "hits": [hit], "device"}` |
| `collections.delete` | `name`, or `names` ([str]: names or `NAME*` patterns), `dry_run`? | `train` (its owner, the project's owner) or `admin` | `{"dry_run", "deleted": [{"name", "size", "freed", "items"}], "listed", "freed", "kept": [], "blocked"?: [{"name", "jobs": [id]}]}`; `conflict` while a waiting or running `collect` job writes one |

* **Embeddings.** A text's embedding is its model's last hidden state (the input of its output layer) at each of
  its units, pooled: `mean` (the default: the mean over all units) or `last` (the last unit's), then scaled to
  length 1. A text longer than the model's window is read in windows, one after the other. `tokens` is the number
  of units read; `fingerprint` (16 hex digits) says what makes two models' vectors comparable (their units, the
  kinds and sizes of their layers, `dim`): training leaves it as it is, growing the model or another tokenizer
  changes it. A model that makes no embedding (not a text model, no layer before its output) is
  `invalid_argument`, in a sentence.
* **A collection's model.** Its vectors are its model's (mean pooling). Adding to it or searching it with its model
  when the model now makes other vectors (another `dim` or another fingerprint: it grew, or a model of that name
  was made again) is `invalid_argument`: "collection 'C': " and a sentence saying what differs. A new version of
  the same model (trained further) is accepted: the items keep the version that made them (`version`), and the
  collection says its oldest and newest (`model_version_oldest`, `model_version`).
* **Chunks.** `collections.upload`'s file is cut into chunks of about `chunk` of the model's units (default: the
  server's, 256; at most the model's window) that share `overlap` units with the one before (default 32; less than
  `chunk`). A chunk starts at a word and ends at the last sentence end (". ", "! ", "? ", and 。！？) or line end in
  its last quarter, else at the last word boundary there, else where its units end; never inside a UTF-8 character.
  Each item keeps its text (the file's bytes from `start` to `end`), `source`, `start`, `end` (byte offsets) and
  `line` (its first line, from 1).
* **The collect job** (§13.3, `type` `"collect"`) counts `bytes` of the file: `done` of `total` (the bytes whose
  chunks are added, after each batch); its object has `collection`, `chunks` (cut so far) and `added` (items added
  so far), and its live `batch` events (§9) say the same while it runs. Its `result`: `{"collection", "file", "size", "chunks", "added", "skipped"
  (chunks with no unit the model knows), "ids": [[first, last], ...], "tokens", "model_version", "chunk",
  "overlap", "cancelled"}`. It adds a batch of chunks at a time, and searches go on meanwhile. `jobs.cancel` keeps
  what it added (the result says it). A server's stop interrupts it, and it goes on after the restart from the
  place it recorded last, no chunk twice; `jobs.retry` of a failed, cancelled or interrupted one does the same, and
  is `conflict` when its file (kept by the server until the job succeeds) or its collection is gone.
* **Search** gives the `k` items nearest the text's vector by cosine similarity (the vectors' dot product), best
  first, equal scores the smaller id first; `score` is in [−1, 1]. A collection below the server's
  `hnsw_min_items` (reference server: 20000) is searched exactly (every vector read); from it on, the collection
  keeps an HNSW index, built when it gets there and kept up to date as items are added and removed, and a search
  goes through it (`method` `"hnsw"`: approximate, usually the same items); `exact` asks for the exact search.
  The index is built (and rebuilt, after many removals) beside the requests: searches meanwhile are exact
  (`method` `"exact"`; during a rebuild the old index serves) and adds go on, put in the new index before it
  serves. A server that reads the index again after a restart builds it (from its file) the same way.
* **Texts** in answers are str: an item's bytes as they are when they are UTF-8 (a 0x00 byte among them too), else
  each bad sequence as U+FFFD; the stored bytes stay as given.
* **Names** are as datasets' names and not a plain number (`invalid_name`). Collections count in the quotas and in
  `storage.usage` (`collections`, bytes; `items` kind `"collection"`) and a project's `usage_detail`; a project
  that holds one is not empty, and `projects.delete` with `force` deletes them.

A server without `collections` answers these operations `unknown_operation`: a client checks the capability first,
and says in a sentence that the server is older. With it, `models.set` also takes a text model's RAG layout:
`context_layout` (str, `""`: none), `context_item` (str, `""`: none) and `context_k` (int ≥ 0, 0: none), stored
with the model (its file's `context` section: the client reads them from the model's structure), and its reply
then has `"context": {"layout", "item", "k"}`. How a client puts the items before a question is the client's
(the reference client's layout is in its documentation).

```
C: {"op": "collections.create", "name": "manuals", "model": "tiny"}
S: {"collection": {"name": "manuals", "model": "tiny", "dim": 64, "items": 0, ...}}
C: {"op": "collections.add", "name": "manuals", "texts": ["Press the red button to stop."], "sources": ["notes"]}
S: {"ids": [0], "model_version": 3, "tokens": 29, "device": "cpu", "collection": {...}}
C: {"op": "collections.search", "name": "manuals", "text": "how do I stop it", "k": 2}
S: {"collection": "manuals", "model": "tiny", "method": "exact", "model_version": 3, "k": 2, "tokens": 16,
    "search_ms": 0.04, "hits": [{"id": 0, "score": 0.83, "text": "Press the red button to stop.", "source": "notes",
    "start": 0, "end": 0, "line": 0, "version": 3}], "device": "cpu"}
```

## 13. Objects

### 13.1 Model

```
{"name": "xor", "owner": "alice", "storage": "server", "version": 3,
 "created": 1795874460, "updated": 1795874550, "expires": nil,
 "size": 1404, "training_job": nil, "params": 17, "sequence": false, "input_shape": [2], "outputs": 1,
 "loss": "mse", "normalization": "none", "vocab_size": nil, "train_steps": 172, "classes": ["a", "b"],
 "layers": [{"index": 0, "type": "dense", "description": "dense 2->4", "params": 12},
            {"index": 1, "type": "activation", "description": "tanh", "params": 0}],
 "config": {"summary": "sgd lr 0.5, momentum 0.9, batch 4, max epochs 1000, target loss 0.001, shuffle on",
            "optimizer": "sgd", "lr": 0.5, "momentum": 0.9, "batch": 4, "epochs": 1000, "target_loss": 0.001,
            "schedule": "constant", "shuffle": true}}
```

`version` increases with every change to the model's weights or file.
`upload_sha256` (str, 64 lowercase hex digits; capability `model-dedupe`)
is present when the current version is a file uploaded with
`models.upload`: the SHA-256 of its bytes as sent (§12.2).
`storage` and `expires` (a time, or nil): §14. `input_shape` is `[-1]` for
text models (any length). `training_job`: the job that trains it now, or
absent. `classes` is present when the model has class names. `config` may
also hold `weight_decay`, `seq_len`, `val`, `clip`, `patience` when they
apply.
With capability `model-summary` (1.3, round 6a), in lists too: `kind` (str), the model's kind in one word as the
program's lists say it (`text`, `image-text`, `diffusion`, `image`, `series`, `classifier`, `regression`), and for a
text model `context` (int): the positions it reads at once, 0 for a recurrent one (it reads any length; its training
sequence is `config`'s `seq_len`). A model stored by an older server lists without them until the server has read
its file again, which it does once, in the background, after it starts.

### 13.2 Dataset

```
{"name": "xor", "owner": "alice", "format": "csv", "size": 24, "sha256": "9f1c...64 hex digits...",
 "created": 1795874430, "source": "upload", "labels": nil}
```

`source` is `"upload"` or `"path"` (then `path` gives the registered
path). `sha256` is lowercase hexadecimal. With `datasets-delete-many`
(1.3, round 5e): `models` (array of str) the models it trained or
validated (a server of round 5e on links them as its jobs train, and once
from the job records it kept); `part_of` (str) for a part `NAME.pNN` of
a plan made before `split-on-demand`, its dataset; `parts`: `{"count":
int, "size": int}` for a dataset that has such parts (the disk holds the
dataset and them).

### 13.3 Job

```
{"id": "j12", "type": "train", "state": "running", "project": "alice", "batch": "b3", "owner": "alice",
 "model": "xor", "dataset": "xor", "validation": nil,
 "device_requested": "auto", "device": "cuda", "save": "server", "attempt": 1,
 "created": 1795874520, "started": 1795874520, "finished": nil,
 "done": 41, "total": 200, "unit": "batches", "waiting": nil, "setup_s": 0.07,
 "config": "sgd lr 0.5, momentum 0.9, batch 4, max epochs 200, target loss 0.001, shuffle on",
 "progress": {"epoch": 41, "epochs": 200, "batch": 1, "batches": 1, "loss": 0.21,
              "accuracy": 0.75, "val_loss": nil, "val_accuracy": nil,
              "learning_rate": 0.5, "elapsed_s": 0.03, "phase": "training"},
 "result": nil, "error": nil, "output_model": nil, "gpu_memory_peak_mb": nil}
```

A running training job's `progress` has `phase` (capability
`job-phases`, 1.2.0): `training` (its mini-batches), `evaluating` (the
pass over the training data that measures an epoch), `validating` (the
validation set's) or `saving` (the result); while evaluating or
validating, `phase_done` of `phase_total` samples. `batch` events carry
the same `phase` fields (a measuring pass sends them a few times a
second).

`type`: `train`, `predict`, `importance` or (capability `collections`, 1.3 round 6d) `collect` (§12.11: a file
cut into chunks and added to a collection; its `dataset` is `""`, `unit` `bytes`; a client that does not know the
type shows it as it shows the others). A multi-dataset run has
`datasets` (the names, in order) beside `dataset` (the first). A predict or
importance job's `result` is its own map (§12.4).

`state`: (`held` →) `queued` → `preparing` → `running` → `succeeded` | `failed` |
`cancelled`, or `interrupted` (the server stopped while it ran: §12.4);
`held` (capability `queue-hold`) is a batch's job waiting for a place
in the queue, its `waiting` naming the limit;
`failed`, `cancelled` and `interrupted` go back to `queued` with
`jobs.retry`. `preparing` (capability `job-preparing`): the job reads
its model and its data; `setup_s` is the seconds so far, then (from
`running` on) the setup's length, nil before it started; a GPU budget
counts from `running`. `done` and `total` count `unit`s: `batches` (the
mini-batches of a training job; `total` 0 until known), `rows` (a predict
job), `passes` (an importance job: 1 + groups × repeats) or `bytes` (a collect job: of its file); `waiting`
(str) says why a queued job does not run yet (another job of the user's,
the GPU budget, ...); `after` (str, 1.2.0) is the id of the earlier job on
its model a waiting job runs after, when there is one: the waiting job
just before it on its model, else the one that runs on it (1.3, round 5e:
it was the running one first, so every stage of a plan named the stage
running then, and a state told once by an event soon named a stage long
ended). `parts`, `optimizer_state` and `notes` (1.3, round 5e): §12.4
plans and §12.2. `progress` is nil until the job starts. With several validation datasets (capability
`val-per-file`, 1.3 round 6a), `progress` has `val_losses` and `val_accuracies` (each one's, the last epoch's,
float or nil, in the order of `validations`) and a training `result` has them at its best epoch. A running importance job has
`partial` once a group is finished (capability `importance-groups`, §12.4). `result` (when it succeeded, or
was cancelled after at least one batch): `{"epochs": int, "loss",
"accuracy", "val_loss", "val_accuracy" (float or nil), "psnr", "val_psnr" (an
image-output model's, in dB), "converged": bool,
"stopped": bool, "best_epoch": int, "early_stopped": bool, "target_loss":
float, "measured_in_training": bool}`, as the library reports them: `early_stopped` is true only
when patience ended the run before its epochs (a run that reached them,
having kept an earlier best epoch, is false). `measured_in_training` (1.3.0)
is true when `loss` and `accuracy` were measured as the job's one epoch
trained (its mini-batches' losses and right answers) instead of by a pass
over the training data after it: a job of one epoch does no such pass (nor
keeps a copy of its weights as the best epoch's: they are). The validation is
the same either way. A server before 1.3.0 does not send it: its jobs always
made the pass.
`error`: `{"code": int, "name": str, "message": str}` (§11); an
interrupted job's is `shutting_down`. `output_model`: where the trained
model went (§14). Finished jobs are kept for `keep_finished_hours`, across
restarts.

### 13.4 Model and dataset: where they are, and when they go

Models and datasets carry `"project"`, `"expires"` (a time, when a `ttl`
retention applies, else nil) and, when the retention says so,
`"deleted_when_downloaded": true` (models) or
`"deleted_after_training": true` (datasets).

### 13.5 Batch

```
{"id": "b3", "project": "alice", "owner": "alice", "label": "monthly shards", "created": 1795874400,
 "state": "running", "jobs": 66, "jobs_finished": 40,
 "counts": {"queued": 24, "running": 2, "succeeded": 40, "failed": 0, "cancelled": 0, "interrupted": 0,
            "preparing": 0, "held": 0},
 "done": 1040, "total": 1716, "total_unknown": 24, "unit": "batches"}
```

`state`: `empty`, `queued`, `running`, then `succeeded`, `failed`,
`cancelled` or `interrupted` (the worst of its jobs). `total_unknown`
counts jobs that have not started, whose batches are not known yet.
`paused` (capability `batch-pause`, 1.3 round 6a): its waiting jobs that are paused, by a user (`jobs.pause`,
`batches.pause`) or by the server (a failure, too little memory).

### 13.6 User and token

```
{"name": "alice", "admin": false, "password": true, "created": 1795874000, "default_project": "alice",
 "projects": [{"name": "alice", "role": "owner"}, {"name": "shared", "role": "reader"}], "tokens": 1}
{"user": "alice", "name": "ci", "scope": "read", "key_id": "894d4c6a4159dd49", "created": 1795874100,
 "expires": nil, "last_used": 1795875000}
```

### 13.7 Project

```
{"name": "shared", "owner": "alice", "created": 1795874200, "default": false,
 "members": [{"user": "alice", "role": "owner"}, {"user": "bob", "role": "trainer"}], "usage": 1048576}
```

`default` is true for the caller's default project; `usage` is bytes.
With capability `project-info` (1.3, round 6a): `description` (str or nil: its owner's words, `projects.set`);
and where `usage` is given (`projects.list`, `.describe`, `.set`), `usage_detail`
`{"models", "client_models", "datasets", "jobs", "uploads", "imports"}` and, with capability `collections`,
`"collections"` (bytes: what `usage` adds up; "the rest" is jobs, uploads and imports) and `last_used` (a time, or nil: never): the latest time one of its models or datasets
was made, changed or read, or one of its jobs was submitted, started or finished.

### 13.8 Binary datasets (`.nmzd`)

A table of numbers with its shape and column names: what the
program's `pack` writes and `datasets.upload` takes with `format`
`"nmzd"`. Version 1 holds float32 values; version 2 (capability
`nmzd-f64`) a dtype per column, float32 or float64. Little-endian throughout; a string is u32 length + bytes
(UTF-8, at most 4096 bytes, no NUL).

| offset | bytes | field |
|---|---|---|
| 0 | 8 | magic `89 4E 4D 5A 44 0D 0A 1A` (`\x89NMZD\r\n\x1a`) |
| 8 | 4 | u32 version = 1, or 2 when a column is float64, or 3 when a size needs it (1.3, below) |
| 12 | 4 | u32 flags: bit 0 = the first row is a CSV's first row not yet decided (a header or data); other bits 0 |
| 16 | 8 | u64 rows (1 .. 2^31 − 1; 1.3: 1 .. 2^63 − 1) |
| 24 | 4 | u32 columns (version 3: u64) |
| 28 | 4 | u32 dtype = 1 (float32; version 1) or 3 (one per column; versions 2 and 3) |
| 32 | … | per column: string name, [version 2: u32 dtype, 1 = float32 or 2 = float64], u32 class count C (0 = numbers, at most 10 000; none for a float64 column), C × string class name |
| … | 4 | u32 section count S (at most 64), then S × (string tag, u32 length, bytes): unknown tags are skipped |
| … | rows × row width | the values, row after row, each column IEEE-754 binary32 (or binary64 for a float64 column of version 2: finite, within ±3·10^38); a column with classes holds class ids 0 .. C − 1 |
| end | 4 | u32 CRC-32 (IEEE, reflected 0xEDB88320) of every byte before |

(1.3) Version 3 is version 2 with its sizes 64-bit: the column count, every string's and section's
length and the line numbers in `csv_lines` and `csv_bad` are u64; the class counts, the section count and
the dtypes stay u32. It is written only when a size needs it: more than 2^31 − 1 rows or columns, a line
number past 2^31 − 1, or a string or a section of 4 GiB or more; every other table is written as version
1 or 2, byte for byte as before. A server that reads only versions 1 and 2 refuses a version-3 upload with
`invalid_argument` and its library's words, which name the version; the client shows them as written.

The sections a server's own cache writes (flag bit 0) keep what deciding
the header later needs: `row0` (a string per column: the first row's
text), `csv_lines` (u32 per row: its line in the CSV), `csv_bad` (per
column: u32 the line of the first field that is no number, u32 the line
of the first empty label, string its text). A `.nmzd` sent by a client
has flag 0 and its header decided. The values of the CSV reader (§12.3:
what `strtod` reads, finite and within ±3·10^38) and of a `.nmzd` are the
same floats; a server with `nmzd-f64` also keeps a CSV's numbers that
float32 cannot hold exactly in double, and scales windows from them.

### 13.9 Collection

```
{"name": "manuals", "project": "alice", "owner": "alice", "model": "tiny", "model_version": 3,
 "model_version_oldest": 2, "model_now": 4, "dim": 64, "items": 120000, "removed": 310, "sources": 42,
 "next_id": 120310, "size": 35651584, "index_size": 20971520, "indexed": true, "index_building": false,
 "created": 1795874400, "changed": 1795878000, "writing": nil}
```

`model_version` and `model_version_oldest`: the newest and oldest versions of its model that made its items'
vectors; `model_now`: the model's version now (nil: the model is gone). `removed`: items removed whose space the
file still holds (the server rewrites the file without them past a share of its items). `size`: bytes on disk, the
index's (`index_size`) included. `indexed`: it keeps an HNSW index. `index_building`: its index is being built
now (searches are exact until it is done). `writing`:
the id of the `collect` job writing it, else nil.

## 14. Where models are kept (`save`)

Every model has a `storage`:

* `"server"`: kept in the server's model store; survives restarts; counts
  towards the owner's quota.
* `"client"`: kept for the client: apart from the server's store, and
  deleted by its retention (below) — after a whole download, after a time
  unused, or both. It survives restarts. The client downloads it to keep
  it.

Operations that create or change a model take `"save": "server"` or
`"client"`; without it the server's default applies. A server allows one
or both (`server.capabilities` → `save`); others get `save_not_allowed`.

* **Creating, uploading**: the new model gets that storage.
* **Training** (`jobs.train`) always updates the model it trains, as a new
  version (1.2.0; capability `train-updates`); `save` decides only where a
  model is kept, never whether training updates it:
  * `save: "server"`: the trained weights replace the model's, which is (or
    becomes) stored on the server.
  * `save: "client"`: the model is updated where it is: a `client` model
    stays one, a `server` model stays in the store (a plan of stages on it
    always chains). Before 1.2.0 the result of training a `server` model
    became a new `client` model `NAME.jID`.
  * The request's `"output_model": NAME` trains a copy instead: the model is
    copied to the new model NAME at submission (`conflict` if NAME exists;
    its storage as `save` says) and the job trains NAME; the model is left
    as it was. The job's `from_model` names the model copied.
  * `output_model` in the job is the model trained, also downloadable with
    `jobs.model`.
  * A cancelled job writes the batches it finished, by the same rules; a
    failed or interrupted job writes nothing.

**Retention** (settings `dataset_retention`, `model_retention`,
`client_model_retention`, §12.9): `"keep"`, or conditions — any of which
deletes — separated by commas:

| condition | applies to | deletes |
|---|---|---|
| `ttl:HOURS` | all three | after HOURS without use (a download, an inference, a job) |
| `downloaded` | stored and client models | after a whole download of the current version (`models.download`, `jobs.model`; with the optimizer state) |
| `delete_after_training` | datasets | once a job trained on it and no queued or running job reads it |

Nothing in use goes: a model a job holds, a dataset a job will read. The
reference server applies retention once a minute; its default is `keep`
for every kind (datasets, stored and client models), and jobs are kept
until `jobs.delete` or `jobs.prune` (`keep_finished_hours` 0).

## 15. Limits

`server.capabilities` → `limits` lists them.

* Frames over `max_frame` (GREETING, WELCOME): `frame_too_large`, and the
  connection closes.
* A REQUEST's payload is a frame: at most `max_frame` bytes. A larger
  request travels as a stream of at most `max_message` bytes, and an
  answer larger than `max_frame_out` as one of at most `max_message_out`
  (capability `large-messages`, §8.3); a larger one, or one to a peer
  without the capability, is `payload_too_large` — ask for less. Many
  rows go in several requests or as a dataset (§12.5).
* A size of data past 2³¹ − 1 (a dimension, a count of rows or elements,
  an index) goes only between peers that both read them whole
  (`wide-sizes`, HELLO's `wide_sizes`, §4.5); otherwise that request is
  `payload_too_large`, saying what the other side lacks (`wide-sizes`, or
  the HELLO's `wide_sizes`).
* The storage quota is the only limit on what is stored (§12.9
  `quota_mb`, a user's and a project's): an upload (its `size`, or what a
  resumed one still sends) that does not fit is `quota_exceeded` before
  its first byte, and so is a model or dataset that does not fit when it
  is stored; with no quota, the server's disk is the limit. The message
  gives the size, the use and what is free.
* Memory has no fixed limits either: a model is measured from its
  description (or its file) before anything is allocated, training
  (gradients, the optimizer's state, a batch's activations) before its first
  step, a dataset before it is read into memory, each against the memory
  available where it runs (MemAvailable on Linux, the available physical
  memory on Windows, the GPU's free memory): one that does not fit is
  `out_of_memory`, saying what it needs and what is available, and an
  absurd description is refused as too large, never wrapped.
  `server.info`'s `limits` give `memory_available_mb`.
* Other limits per user and per project are settings (§12.9): more epochs
  than `max_epochs`.
* `epochs` above `max_epochs`: `invalid_argument`.
* `max_inflight` requests at once per connection (§7.3),
  `max_connections` connections per server (§2), `idle_timeout_s` (§10).

## 16. Versions and extensions

This is protocol **1** (major 1, minor 2 in the handshake: 1.2). The number is
the protocol's own: it is not the version of neuromz-server, of the
program or of this repository, and it changes only when the bytes on the
wire change incompatibly — then it is a new major, negotiated in the
handshake (§5.4). Within protocol 1 a server answers every request as
documented here, and additions (operations, map keys, error codes, event
types) never change a frame header or the meaning of what exists. A new
feature comes with a capability (§16.1): a client checks the greeting's
`capabilities` before it uses the feature, and a server without it answers
with a clear error (`unknown_operation` for an operation it does not have,
`invalid_argument` for an argument it does not take), never a broken
connection. Peers ignore map keys and event types they do not know, and
treat unknown error codes by their range (§11).

### 16.1 Capabilities

The greeting's `capabilities` (and `server.capabilities` → `capabilities`)
name optional parts. The list's order means nothing, but a server writes a new
capability after the ones it had: clients of this repository older than
2.3.0's round 5a keep the first 1023 bytes of the list joined by commas and
drop the rest, so what such a client knows stays where it reads it (the
reference server writes round 4a's list first, in its order, then the newer
ones). Later clients keep the whole list. In protocol 1 so far:

| capability | |
|---|---|
| `events` | `jobs.subscribe` (every server of protocol 1 has it) |
| `generate` | `models.generate` |
| `trace` | `models.trace` is enabled |
| `server-paths` | `datasets.register` is allowed |
| `f32` | `bin (f32)` inputs |
| `paging` | lists in pages: `limit`, `cursor`, `next` (§7.5) |
| `heartbeat` | WELCOME's `heartbeat_s`, PING answered within it (§10) |
| `settings` | `settings.show`, `settings.set` (§12.9) |
| `retention` | retention policies; client models survive restarts (§14) |
| `persistent-jobs` | jobs survive restarts; `interrupted`, `jobs.retry` (§12.4) |
| `batches` | `batches.*`, `"batch"` in `jobs.train` (§12.10) |
| `datasets-nmzd` | `format` `"nmzd"` (§13.8); datasets parsed once (§12.3) |
| `data-columns` | `inputs`, `targets` (§12.3) |
| `data-windows` | `window` (§12.3) |
| `train-datasets` | `datasets`, `shuffle_files`, `seed`, `normalize_from`, `normalize_groups` in `jobs.train` (§12.4) |
| `predict-jobs` | `jobs.predict`, `jobs.output` (§12.4) |
| `importance-jobs` | `jobs.importance` (§12.4) |
| `gpu-release` | `keep_alive`, `server.release`, `holding` (§12.1, §12.5) |
| `jobs-delete` | `jobs.delete`, `batches.delete` (§12.4, §12.10) |
| `job-preparing` | the job state `preparing`, `setup_s`; predict jobs count `rows`, importance jobs `passes` (§13.3) |
| `upload-resume` | `datasets.upload_offset`; `resume`, `offset`, `sha256` in `datasets.upload` (§8.1) |
| `importance-outputs` | overlapping importance groups; `seeds`, `repeats`, `targets`, `target_base` in the result (§12.4) |
| `data-windows-2` | `window.scale_range`, `scale_only`, a `scale_targets` mode per target, `rows` (§12.3) |
| `train-curriculum` | `shuffle_files_from` in `jobs.train` (§12.4) |
| `model-queue` | jobs on one model queue in order instead of `conflict` (§12.4) |
| `build-id` | `build`, `library_build`, `protocol_build` in `server.info`; `version`, `build`, `library_build` in `server.capabilities` |
| `queue-hold` | a batch's jobs past the queue's limits are `held`, not `queue_full` (§12.4; not with `max_held` 0) |
| `gpu-driver` | `gpu_driver` in requests and jobs; the cuda backend's `gpu_driver`, `cudnn`, `cudnn_convs` (§12) |
| `nmzd-f64` | `.nmzd` version 2 (float64 columns) in `datasets.upload`; windows scaled from double values (§13.8) |
| `upload-zstd` | `"encoding": "zstd"` in `datasets.upload`: one zstd frame of the original bytes from `offset` (§8.1) |
| `generate-2` | `models.generate` for BPE models; `top_p`, `stop` (a list), `repetition_penalty`, `end` (§12.5) |
| `generate-stream` | `models.generate_stream`: one text as DATA frames while it is generated (§12.5) |
| `model-cache` | `model_cache`, `load_s` in inference answers; `model_cache` in `server.capabilities` (§12.1, §12.5) |
| `model-structure` | `models.download` `"parameters": false` (a model's structure) and `models.parameters` (§12.2) |
| `model-dedupe` | a model's `upload_sha256`: a client does not upload a file the server holds as that model (§12.2, §13.1) |
| `model-ops` | `models.step`, `models.gradcheck`, `models.set`, `models.reinit`; `last_only` in `models.trace` (§12.2, §12.6) |
| `model-versions` | `jobs.train` `as`: the trained model also saved as the read-only `MODEL@AS`, a name every reading operation takes (§12.2) |
| `train-validations` | `jobs.train` `validations`: several validation datasets joined into one validation set (§12.4) |
| `datasets-derive` | `datasets.derive`: a new CSV dataset from an existing one with columns added or replaced (§12.3) |
| `generate-settings` | a text model's `length`, `temperature` and `end` stored with it (`models.create`, `models.set`) and used by `models.generate`, with no default length; the library's `new text` syntax; `models.create` `line` (§12.2, §12.5) |
| `job-warnings` | `warnings` in `epoch` events and job objects: a training job's collapse checks (§9) |
| `model-import` | `models.import_offset`, `models.import_upload`, `models.import`: a model made elsewhere, imported by the server as the program imports it (§12.2) |
| `trace-views` | `models.trace` and `models.step` `view`: the program's views of the pass, made by the server; `models.survival` (§12.6) |
| `model-inspect` | `models.gates`, `models.attention`: a text model's gate activity and attention patterns over a text or its training data, computed by the server (§12.6) |
| `chat` | `chat.open`, `chat.turn`, `chat.close`: a chat session keeps the model and its attention cache between turns; `models.set` `chat_user`, `chat_agent` (§12.5) |
| `training-settings` | `models.set` `settings`: the training settings by name; its reply's `training` (§12.2) |
| `hold-limits` | `batches.create` `jobs` (refused whole when they do not fit); a batch's `expected`; a user's held jobs limited and counted against `max_queued_jobs` outside a batch (§12.10) |
| `model-delete` | `models.delete` of a model deletes its saved versions too; `latest`; the reply's `deleted`, `restored_from` (§12.2) |
| `model-rename` | `models.rename`: a model and its saved versions under a new name, kept where `save` says (§12.2) |
| `model-copy` | `models.copy`: a model or a saved version as a new, writable model (none of the source's versions); `overwrite` replaces a model of the new name (§12.2) |
| `model-grow` | `models.grow`: Transformer blocks added after the last, the model's outputs unchanged; a new version or a new model (§12.2) |
| `storage` | `storage.usage`; `datasets.list` `sha256`; nothing deleted by default (§12.9) |
| `importance-partial` | `jobs.importance` `sample`; `targets_ci95`; a cancelled job's finished repeats as its result (`stopped`) (§12.4) |
| `job-metrics` | `checkpoint_every` and a job's `checkpoint`; `val_auc` in `epoch` events; `jobs.status` `history` (§9, §12.4) |
| `train-updates` | training always updates the model it trains, as a new version, whatever `save` (§14); `jobs.train` `output_model` (a copy trained); a job's `from_model` and `model_gone` (§12.4) |
| `job-phases` | a running training job's `phase` (`training`, `evaluating`, `validating`, `saving`), `phase_done`, `phase_total` in its `progress` and its `batch` events (§9, §13.3) |
| `checkpoint-minutes` | `jobs.train` `checkpoint_minutes`: checkpoints by the clock, also within an epoch; the checkpoint's `batch` (§12.4) |
| `train-plans` | `jobs.train` `stages`, `split`, `labels`: a plan of stages with one learning-rate schedule, stage numbers counting on; a job's `stage` (§12.4) |
| `train-accumulate` | `--accumulate N` in `jobs.train` `args`; a training result's `batch_size` and `accumulate` (§12.4) |
| `train-resume` | a training job running when the server stopped resumes from its checkpoint; a job's `resumed` (§12.4) |
| `checkpoint-batches` | `jobs.train` `checkpoint_batches`; a checkpoint holds its job's place, and a resume from it is exact (§12.4) (1.3.0) |
| `plan-pause-failed` | a training job that fails while training jobs of its model wait after it is paused with its reason, not failed (§12.4) (1.3.0) |
| `wide-sizes` | sizes of data past 2³¹ − 1 (dimensions, counts of rows, elements or parameters, indexes) read whole, and sent whole to a client whose HELLO says `wide_sizes`; without both, such a size is `payload_too_large` (§4.5, §5.2) (1.3.0) |
| `no-fixed-limits` | names, tags, a HELLO's `client` and `version` of any length; any number of tags, validation datasets (`validations`) and an import's files (and since round 5d of 1.3.0: of datasets, of a batch's announced jobs, of images a call, an import of any depth, a list's page limit the server's own, §7.5); a name that becomes a file name bounded by the server's file system, `invalid_name` with a message saying so; without it a client keeps to 1.2's bounds itself (§1) (1.3.0) |
| `split-on-demand` | a plan's parts cut when their stage runs, and deleted after: `"cut": "per_stage"`, items' and stages' `parts`; no part is a dataset of the store (§12.4) (1.3.0, round 5e) |
| `datasets-delete-many` | `datasets.delete` `names` (patterns `NAME*`) and `models`; `datasets.truncate`; a dataset's `models`, `part_of`, `parts` (§12.3, §13.2) (1.3.0, round 5e) |
| `delete-preview` | `dry_run` of `models.delete`, `datasets.delete`, `datasets.truncate`; their `listed`, `freed`, `kept` (§12.2) (1.3.0, round 5e) |
| `weights-only-versions` | older saved versions keep their weights only (`[storage] version_optimizer_state`); a model's `weights_only`; a job's `optimizer_state`, `notes`, the `note` event (§12.2) (1.3.0, round 5e) |
| `payload-limits` | WELCOME's `max_values` and `max_depth`, HELLO's: payloads past 262 144 values or depth 32 both ways when both say so (§4.2) (1.3.0, round 5e) |
| `split-messages` | HELLO's and WELCOME's `split`: a message past the other side's limits goes split and is joined, both ways (§8.4) (1.3.0, round 6a) |
| `tokenize` | `models.tokenize`: how a model's tokenizer or vocabulary cuts a text (§12.2) (1.3.0, round 6a) |
| `vocab-review` | `models.vocab` (the whole vocabulary, a page at a time) and `models.vocab_remove` (tokens removed before a model trains, the places learned again from the same data) (§12.2) (1.3.0, round 6a) |
| `model-summary` | a model's `kind` and a text model's `context` in lists and descriptions (§13.1) (1.3.0, round 6a) |
| `batch-pause` | `batches.pause`, `batches.resume`; a batch's `paused`; a plan's items' `version` (§12.4, §12.10, §13.5) (1.3.0, round 6a) |
| `project-info` | a project's `usage_detail`, `description`, `last_used`; `projects.set`; `projects.create` `description` (§12.8, §13.7) (1.3.0, round 6a) |
| `val-per-file` | `val_losses`, `val_accuracies` in `epoch` events, a job's `progress` and `result` (§9, §13.3) (1.3.0, round 6a) |
| `count-options` | `models.predict` `top`, `models.test` `confusion_max`, `jobs.train` `health_rows` (§12.4, §12.5) (1.3.0, round 6a) |
| `predict-ids` | `models.predict` `ids` (a text model's next unit after a sequence of unit ids: step-by-step generation) and `special`; an empty `text` or `ids` begins after the model's end of a text; every answer's `revision`; the answer's `ids` and every `next` item's `id`, `bytes`, `label`; `top` up to the vocabulary (§12.5) (1.3.0, round 6b) |
| `explore` | `models.stages`, `models.stage_weights`, `models.stage_values`: the network explorer, a model walked through a slice of weights or values at a time (§12.2) (1.3.0, round 6c) |
| `collections` | `models.embed`, `collections.*` and the job type `collect` (§12.11, §13.3, §13.9); `models.set` `context_layout`, `context_item`, `context_k`; `storage.usage` and `usage_detail` `collections`; `models.stage_values` `pos` resolved for every model, and each value's `pos` (§12.2) (1.3.0, round 6d) |
| `train-sample` | `jobs.train` `sample`, `sample_length`; `sample` events; a job's `sample` (§9, §12.4) |
| `test-batch` | `models.test` `batch`: the rows of a pass (§12.4) |
| `jobs-prune` | `jobs.prune`: finished jobs deleted now, by model, tag, state or age (§12.4) |
| `importance-groups` | importance groups one at a time with all their repeats; a running job's `partial`; a cancelled job's finished groups and `groups_total` (§12.4, §13.3) |
| `output-accuracy` | `val_output_accuracy` in `epoch` events, `models.test` `output_accuracy` (§9, §12.4) |
| `class-match` | class labels matched by name to the model's classes for every job and `models.test`; an unknown label fails it (§12.4) |
| `job-queue` | `jobs.pause`, `jobs.resume`, `jobs.move`; a waiting job's `order` and `paused` (§12.4) |
| `job-tags` | `tags` (names; without `no-fixed-limits` at most 4 of up to 24 characters) in `jobs.train`, `jobs.predict`, `jobs.importance` and in a job's object; `jobs.list` `tag` (§12.4) |
| `download-resume` | `offset` in `models.download`, `jobs.model`, `jobs.output`; the head's whole-file `sha256`; a model's `job` (§12.2) |
| `text-rows` | a text model trains on, and builds its vocabulary from, a `csv` dataset of input,output rows (§12.3) |
| `image-text` | `images.missing`, `images.upload`; an image model's `csv` of image,text rows, `models.describe` `image`; `image` in `models.generate` (§12.3, §12.5) |
| `image-output` | image-output models (`C:out`, loss `l1` or `mse`): `noise` and `noise_seed` where data is read, `models.describe` `image_output`, `psnr`/`val_psnr` in `epoch` events and a train job's result, `models.test` `psnr` and `input_psnr`, `models.generate`'s PNG (§9, §12.3, §12.5) |
| `diffusion` | diffusion models (`--diffusion`, `C:unpatch:k=K`, loss `mse`): `models.describe` `diffusion`, `noise_seed` where their `text,image` csv is read, `models.test`'s mse, `models.generate`'s `steps`, `guidance`, `count` and its PNGs (§12.3, §12.5) |
| `large-messages` | a request larger than `max_frame` and an answer larger than `max_frame_out` as a stream of the encoded map; HELLO's `max_message`, WELCOME's `max_message` and `max_message_out` (§5.2, §5.3, §8.3) |
| `users` | password logins (§6.2) and `users.*` (§12.7) |
| `projects` | projects beyond `"default"`, `projects.*` (§12.8) |
| `api-tokens` | `tokens.*` (§12.7) |

A server with a tokens file has every one but the last three and the one
project `"default"`; a server with accounts has all of them. Some follow
the server's configuration: `trace` (traces enabled), `server-paths`
(directories to register from), `queue-hold` (`max_held` above 0) and
`upload-zstd` (a zstd window above 0) and `large-messages`
(`max_message_mb` above 0) on the reference server. A client
checks the capability before it sends an argument a server may not know:
an older server would ignore it, or refuse the operation.

### 16.2 TLS, later

The handshake leaves room for TLS the way MySQL does it: a server that can
will list `"starttls"` in its greeting's capabilities; a client that wants
it sends a STARTTLS frame (type `0x04`, reserved now) instead of HELLO;
both then run a TLS handshake on the same TCP connection, and the server
sends a new GREETING (with a new nonce) inside TLS, where the handshake of
§5 proceeds as usual. The proofs could then also bind the TLS channel
(an RFC 9266 exporter in the HMAC input). Nothing in protocol 1 depends on it.

## 17. Test vectors

[`tests/vectors/`](tests/vectors/) holds canonical bytes: `NAME.bin` and,
next to it, `NAME.json` saying what the bytes are (the frame's fields, the
payload as JSON with `bin` as hexadecimal, or the reason it is invalid).
`index.json` lists them in six groups:

* `value`: valid values — every encoding of §4.1 at its boundaries, in
  canonical form (§4.3), plus non-canonical forms a reader must accept;
* `value-invalid`: values a reader must refuse (§4.2), each with the rule
  it breaks;
* `payload`: whole payloads — requests (`payload-request-create`,
  `-train`, and those of multi-dataset training, predict and importance
  jobs: `-train-datasets`, `-predict`, `-importance`), an error, an END,
  an `epoch` event, a `bin (f32)`;
* `payload-invalid`: payloads that are not exactly one map (§4.2);
* `frame`: whole frames — every frame type, a greeting, a hello with its
  proof computed from a test token, a welcome, the password login's
  frames, requests, a stream with its END, an error;
* `frame-invalid`: frames a receiver must refuse (§3): flags or reserved
  bits set, an unknown or reserved type, a frame over the limit, a
  truncated one, HTTP, a hello without the magic.

Beside them, `auth.json` (not in the index) has the key, key id and
proofs for a test token and nonces, and HMAC-SHA256 checks (RFC 4231); the
password login of a test user (salt, iterations, SaltedPassword,
ClientKey, StoredKey, ServerKey and both proofs, §6.2) and
PBKDF2-HMAC-SHA256 checks (RFC 7914 §11, RFC 6070's inputs with SHA-256);
`frame-greeting-users`, `frame-hello-password`, `frame-challenge`,
`frame-proof` and `frame-welcome-password` are that login's frames.

The vectors are written by the C implementation (`nmzp`) and checked by
its tests in CI; another implementation passes when it decodes every valid
vector to the described value, re-encodes it to the same bytes, and
refuses every invalid one.

## 18. A session, byte by byte

A client with the token `nmz_0123456789abcdef0123456789abcdef0123456789abcdef`
(the test token of `auth.json`) asks for the server's health. The nonces
are those of the vectors; a real connection draws new ones.

The server's GREETING — header, the fixed 12 bytes, the map
(`tests/vectors/frame-greeting.bin`):

```
ba 00 00 00 01 00 00 00 00 00 00 00   header: length 186, type 0x01, flags 0, reserved 0, request id 0
4e 4d 5a 50 0d 0a 1a 0a 01 00 02 00   magic "NMZP\r\n\x1a\n", major 1, minor 2
88 a6 73 65 72 76 65 72 ae 6e 65 75 72 6f 6d 7a
2d 73 65 72 76 65 72 a7 76 65 72 73 69 6f 6e a9
32 2e 30 2e 30 2d 64 65 76 a9 6d 69 6e 5f 6d 61
6a 6f 72 01 a4 61 75 74 68 ab 68 6d 61 63 2d 73
68 61 32 35 36 a5 6e 6f 6e 63 65 c4 20 10 11 12
13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 20 21 22
23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f a9 6d 61
78 5f 66 72 61 6d 65 ce 00 40 00 00 ac 63 61 70
61 62 69 6c 69 74 69 65 73 94 a6 65 76 65 6e 74
73 a8 67 65 6e 65 72 61 74 65 a5 74 72 61 63 65
a3 66 33 32 a6 73 74 61 74 75 73 a2 6f 6b
```

Reading the map: `88` is a map of 8 pairs; `a6 73 65 72 76 65 72` the str
`"server"`, `ae …` the 14 bytes of `"neuromz-server"`; `a9 6d 69 6e 5f 6d 61
6a 6f 72 01` is `"min_major": 1`; `c4 20` starts a `bin` of 32 bytes (the
nonce); `ce 00 40 00 00` is 4 194 304 as `uint 32` (big-endian, inside the
payload); `94` an array of 4 str. The client checks the magic, then the
version, then reads the map.

The client's HELLO (`frame-hello.bin`) — `key_id`, `nonce` and `proof` are
the `auth.json` values for the test token and these nonces:

```
a4 00 00 00 02 00 00 00 00 00 00 00   header: length 164, type 0x02, flags 0, reserved 0, request id 0
4e 4d 5a 50 0d 0a 1a 0a 01 00 02 00   magic "NMZP\r\n\x1a\n", major 1, minor 2
86 a6 63 6c 69 65 6e 74 ab 6e 65 75 72 6f 6d 7a
2d 63 6c 69 a7 76 65 72 73 69 6f 6e a9 32 2e 30
2e 30 2d 64 65 76 a4 61 75 74 68 ab 68 6d 61 63
2d 73 68 61 32 35 36 a6 6b 65 79 5f 69 64 c4 08
89 4d 4c 6a 41 59 dd 49 a5 6e 6f 6e 63 65 c4 20
a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af
b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 ba bb bc bd be bf
a5 70 72 6f 6f 66 c4 20 90 39 9e 87 d0 19 31 ee
54 9c 9c 95 c2 81 10 c8 0a e1 5e 09 02 7f c1 d2
23 bf 90 52 bc 03 1b 2f
```

The server's WELCOME (`frame-welcome.bin`):

```
a4 00 00 00 03 00 00 00 00 00 00 00   header: length 164, type 0x03, flags 0, reserved 0, request id 0
89 a8 70 72 6f 74 6f 63 6f 6c a3 31 2e 32 a4 75
73 65 72 a5 61 6c 69 63 65 ab 70 65 72 6d 69 73
73 69 6f 6e 73 92 a4 72 65 61 64 a5 74 72 61 69
6e a5 70 72 6f 6f 66 c4 20 79 36 18 65 56 d3 1d
80 b5 ab 85 ff 88 e0 04 db 85 e9 b0 69 e6 f2 e8
91 9d 44 be 94 1e a4 b7 e8 a7 73 65 73 73 69 6f
6e a2 63 31 a9 6d 61 78 5f 66 72 61 6d 65 ce 00
40 00 00 ad 6d 61 78 5f 66 72 61 6d 65 5f 6f 75
74 ce 00 40 00 00 ac 6d 61 78 5f 69 6e 66 6c 69
67 68 74 08 ac 69 64 6c 65 5f 74 69 6d 65 6f 75
74 cd 01 2c
```

The request `{"op": "health"}` with id 1 and its answer:

```
0b 00 00 00 10 00 00 00 01 00 00 00   header: length 11, type 0x10, flags 0, reserved 0, request id 1
81 a2 6f 70 a6 68 65 61 6c 74 68

18 00 00 00 11 00 00 00 01 00 00 00   header: length 24, type 0x11, flags 0, reserved 0, request id 1
82 a6 73 74 61 74 75 73 a2 6f 6b a8 70 72 6f 74
6f 63 6f 6c a3 31 2e 32
```
