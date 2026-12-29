# neuromz-protocol

[![CI](https://github.com/mzprog/neuromz-protocol/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/mzprog/neuromz-protocol/actions/workflows/ci.yml?query=branch%3Amaster)

The network protocol of [NeuroMZ](https://github.com/mzprog/neuromz), a neural network manager
system in C: how
clients create models, upload data, train, follow the progress, run
inference and fetch traces on a NeuroMZ server. The NeuroMZ protocol
(protocol 1) is a binary protocol of its own over one TCP connection — in
the family of MySQL's
client/server protocol, SQL Server's TDS and Redis's RESP: length-prefixed
frames, a MessagePack subset for structured payloads, raw float32 arrays,
an HMAC-SHA256 challenge so the token never travels, several requests at
once, files in chunks with their SHA-256, and training progress pushed on
the same connection. There is no HTTP.

This is the protocol's 1.2.0, released with NeuroMZ 2.2.0 on 2026-12-21
(1.1.0 was released with NeuroMZ 2.1.0 on 2026-12-13, 1.0.0 with 2.0.0 on
2026-12-02; development continues on the `2.3.0-dev` branch).

| | |
|---|---|
| [`PROTOCOL.md`](PROTOCOL.md) | the protocol, protocol **1**, byte by byte: enough to write a client or a server from it alone |
| [`tests/vectors/`](tests/vectors/) | canonical bytes of every encoding, frame and handshake, with typed JSON descriptions: what another implementation tests against |
| [`conformance/`](conformance/conformance.c) | `nmz-conformance`: checks a live server against the protocol |
| [`include/nmzp.h`](include/nmzp.h), [`src/`](src/) | `nmzp`, the protocol in C11 (frames, the payload codec, the handshake and HMAC-SHA256, a client, sockets, SHA-256), shared by the server and the program |
| [`docs/DESIGN.md`](docs/DESIGN.md) | the design principles: how the protocol is built and why |

The NeuroMZ repositories:
[`neuromz`](https://github.com/mzprog/neuromz) (the library) ·
[`neuromz-cli`](https://github.com/mzprog/neuromz-cli) (the `neuromz`
program; its remote mode speaks this protocol through `nmzp`) ·
[`neuromz-server`](https://github.com/mzprog/neuromz-server) (the reference
server) · **neuromz-protocol** (this one) · `neuromz-php` (planned: a pure-PHP
client library, later a C extension with the same API, through which a web
application will reach a server).

## The protocol in one page

```
client                                    server            TCP port 6769
  | <---- GREETING  magic, version 1.2, nonce Ns, auth, max_frame, capabilities
  | ----> HELLO     magic, version, key id, nonce Nc, proof = HMAC(SHA-256(token), label | Ns | Nc)
  | <---- WELCOME   user, permissions, the server's proof, max_inflight, idle_timeout
  | ----> REQUEST id 1  {"op": "models.create", "name": "xor", "args": ["2", "4", "1"]}
  | ----> REQUEST id 2  {"op": "jobs.subscribe", "id": "j7"}
  | <---- RESPONSE id 1 {"model": {...}, "explanation": [...], "created": true}
  | <---- RESPONSE id 2 MORE, EVENT id 2 MORE ..., EVENT id 2 {"event": "end", ...}
```

* **Frames**: `u32 length, u8 type, u8 flags (MORE), u16 reserved, u32
  request id`, little-endian, then the payload; a frame over the limit is
  refused from its header.
* **Payloads**: one MessagePack map (nil, bool, int, float, str, bin,
  array, map; no extension types; canonical form for writers); large
  arrays of numbers as `bin` of little-endian float32.
* **Authentication**: the server keeps SHA-256 of each token (its tokens
  file); that hash keys an HMAC over both nonces, the server proves the
  same back; a password login (SCRAM's construction, PBKDF2 on the
  client) keeps the password off the wire too. No token on the wire, no
  replay; the limits are in
  [§6.4](PROTOCOL.md#64-what-it-protects-and-what-not). TLS is deferred,
  with a STARTTLS frame type reserved for it.
* **Requests**: `health`, `server.*` (info, capabilities, release),
  `models.*` (create, list, describe, delete, upload, download, predict,
  test, generate, generate_stream, trace), `datasets.*` (upload,
  upload_offset, register, list, describe, delete), `jobs.*` (train,
  predict, importance, list, status, cancel, delete, retry, subscribe,
  model, output), `batches.*`, `users.*`, `tokens.*`, `projects.*`,
  `settings.*` — everything the program's remote mode does;
  answers in any order; errors with stable numeric codes
  (`203 invalid_argument`, `402 queue_full`, …).
* **Streams**: uploads, downloads and traces in DATA frames closed by END
  `{"size", "sha256"}`; ABORT stops a stream or a subscription.

## Build, test, check a server

CMake ≥ 3.21 and a C11 compiler (GCC, Clang, MSVC); no other dependency.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure    # unit tests, the vectors, a fuzz run
build/nmz-conformance --host 127.0.0.1:6769 --token TRAIN_OR_ADMIN_TOKEN [--read-token READ_TOKEN]
                       [--user U --password P]   # P "-": from NMZP_PASSWORD; checks the password login
```

(`build/Release/nmz-conformance.exe` with Visual Studio.) The suite brings
its own tiny datasets, names everything it creates with a random prefix
and deletes it at the end, so it can run against a shared server. It checks
48 areas — the greeting, the handshake and both proofs, refused tokens and
replayed proofs, bad magic, versions and HTTP, malformed, oversized,
truncated and unknown frames, refused requests, interleaved requests and
uploads, the in-flight limit and ABORT, upload integrity, then every
operation (server, capabilities, errors, datasets, models, model files, a
training job and its events, cancelling and unsubscribing, disconnects in
streams, job lists, the save policy, inference, trace, model operations,
job tags, saved versions, deleting and renaming models with their
versions, several validation datasets, hold limits, collapse warnings,
derived datasets, chat sessions, the views of text models and traces
computed by the server, requests and answers larger than a frame, imports,
the queue, metrics, storage, permissions, paging, the heartbeat, the
password login, projects and settings, batches, datasets parsed once with
columns, windows, predict and importance jobs, the idle timeout, clean-up)
— and prints TAP-like lines (an area it cannot check
against this server, such as permissions without `--read-token`, says
`# SKIP`); the exit status is 0 only when every check passed.

Tests: `wire` (`test_wire`, 6,142 checks: the codec at its boundaries and every
refusal, frames, the prefix, HMAC-SHA256 with RFC 4231 cases, the proofs,
PBKDF2 and the password proofs, UTF-8, SHA-256, JSON, names, addresses,
connection errors, a stalled send, zstd), `vectors` (`nmz-vectors check`:
the 130 vectors of `index.json` and the derivations of `auth.json`, 145
checks), `vectors-written` (this implementation writes exactly the
committed vectors), and `fuzz` (`fuzz_wire`: random and mutated frames and payloads;
under ASan + UBSan on Linux). The vectors have also been checked against an
independent implementation (msgpack-python and Python's `hmac`: every
canonical vector agrees byte for byte); that check lives outside this
repository, since no NeuroMZ repository depends on Python.

## The test vectors

[`tests/vectors/index.json`](tests/vectors/index.json) lists every vector;
each is `NAME.bin` (the bytes) and `NAME.json` (what they are). Values are
described in typed JSON so that nothing is lost between languages:

```json
{"map": [["op", "health"], ["n", {"int": "-256"}], ["x", [{"float": 1.5, "bits": "3ff8000000000000"}, {"bin": "07"}]]]}
```

An implementation passes when every `value`/`payload` vector decodes to
the described value and (when `canonical`) encodes back to the same bytes,
every `*-invalid` vector is refused, every `frame` vector is rebuilt byte
for byte, and `auth.json`'s key, key id and proofs come out the same.
`nmz-vectors write DIR` writes them; `nmz-vectors check DIR` checks a
directory of them.

## Using nmzp

```cmake
include(FetchContent)
# pin a release tag, or a full commit SHA of the 2.1.0-dev branch as the server and the program do
FetchContent_Declare(neuromz_protocol GIT_REPOSITORY https://github.com/mzprog/neuromz-protocol.git GIT_TAG <commit SHA>)
FetchContent_MakeAvailable(neuromz_protocol)
target_link_libraries(app PRIVATE nmzp::nmzp)
```

```c
nmzp_client c;
nmzp_buf req;
nmzp_mw w;
nmzp_val *out;
nmzp_error e = {0};                              /* its message is text of its own: nmzp_error_clear frees it */
nmzp_net_init();
nmzp_client_init(&c, "gpu-box", NMZP_DEFAULT_PORT, token);
nmzp_buf_init(&req);
nmzp_mw_init(&w, &req);
nmzp_mw_map(&w);
nmzp_mw_kstr(&w, "op", "server.info");
nmzp_mw_end_map(&w);
if (nmzp_call(&c, &req, &out, &e) == 0)          /* connects and authenticates on first use */
    printf("%s %s\n", nmzp_get_str(out, "name"), nmzp_get_str(out, "version"));
else
    fprintf(stderr, "%s\n", nmzp_error_message(&e)); /* as the server said it, whole */
nmzp_error_clear(&e);
nmzp_client_free(&c);                            /* closes, and frees what the client kept */
```

`nmzp_call_upload` / `nmzp_call_download` move files in DATA frames and
check their END; `nmzp_call_events` follows a subscription; `nmzp_decode`
and `nmzp_mw_*` read and write payloads; `nmzp_frame_next` splits frames
(the server uses it); `nmzp_json.h` reads the trace's JSON lines.

## Versions

This is protocol 1 (PROTOCOL [§5.4](PROTOCOL.md#54-versions) and
[§16](PROTOCOL.md#16-versions-and-extensions)): its number changes only
when the bytes on the wire change incompatibly, and then it is a new
major, negotiated in the handshake; additions within protocol 1 come with
capabilities, and its minor counts those releases (1.0 with NeuroMZ 2.0,
1.1 with 2.1, 1.2 with 2.2; two peers speak the smaller). This repository
versions the protocol: its MAJOR.MINOR is the protocol's version (1.2.0
speaks 1.2);
the library, the program and the server move in lockstep at 2.x
([DESIGN](docs/DESIGN.md), Versions and repositories). Changes: [`CHANGELOG.md`](CHANGELOG.md).

## License

MIT — see [`LICENSE`](LICENSE). The compression of uploads uses zstd
1.5.7, vendored in [`third_party/zstd`](third_party/zstd) under its own
BSD license ([`VENDORED.md`](third_party/zstd/VENDORED.md) says where it
came from and what was kept); nothing needs to be installed for it.
