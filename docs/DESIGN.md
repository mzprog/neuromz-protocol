# neuromz-protocol — design

Why the NeuroMZ protocol looks the way it does. The protocol itself is
[`PROTOCOL.md`](../PROTOCOL.md); the library's design (decisions 1–219) is
in [neuromz/docs/DESIGN.md](https://github.com/mzprog/neuromz/blob/2.0.0-dev/docs/DESIGN.md),
the reference server's in
[neuromz-server/docs/DESIGN.md](https://github.com/mzprog/neuromz-server/blob/2.0.0-dev/docs/DESIGN.md).
Decisions here are numbered P1, P2, …; P1–P17 are the HTTP stage of early
development (withdrawn), P18 onwards the NeuroMZ protocol (P48–P54: users,
projects, settings, paging, the heartbeat, persistent jobs); P38–P41, P43 and
P46 are shared by every NeuroMZ repository. The records P18–P42 call the HTTP
stage "protocol 1" and the binary protocol "protocol 2"; since P44 the
binary protocol is protocol 1.

## Goals

The clients of the protocol are programs: the `neuromz` program's remote mode
(C, through `nmzp`), and a PHP client library (`neuromz-php`, planned: pure
PHP first, a compiled extension with the same API later) through which a
web application will reach the server — the browser talks to the web
application, not to the server. The server hosts models like a database
hosts tables and runs training as jobs on the CPU or a GPU. Everything a
local `neuromz` does with a model should be possible remotely, with the same
words and the same messages.

## The protocol

P18. **A binary protocol of its own over TCP; no HTTP at all** (the
    owner's decision for 2.0). A client keeps one connection and sends
    requests, files and subscriptions over it, as a MySQL, SQL Server (TDS)
    or Redis (RESP) client does; the server pushes training progress on the
    same connection. Compared with protocol 1 this removes the HTTP
    machinery from both ends (heads, chunked bodies, keep-alive rules,
    request smuggling, CORS, Server-Sent Events as a second channel) and
    lets one connection carry several requests at once. The price: `curl`
    and browsers cannot talk to a server directly any more; a web
    application talks to it through the PHP client, the way it talks to
    its database. Protocol 1 stays in the history and the changelog (its
    tag `v1.0.0` was withdrawn with the others, P38).

P19. **Port 8470, unchanged.** A 2.0 server replaces a 1.0 server on the
    same machine, so existing firewall rules, SSH tunnels and client
    profiles keep working; a client of the wrong version fails at once
    and says why (P23), so sharing the port costs nothing. *(Superseded by
    P45: port 6769.)*

P20. **Frames: a 12-byte little-endian header, then the payload.**
    `u32 length, u8 type, u8 flags, u16 reserved, u32 request id`. The
    length comes first, so a reader knows from four bytes how much
    follows, and refuses a frame over its limit before reading it (P32).
    Little-endian because every machine the server runs on is, and `pack('V')`
    reads it in PHP. Twelve frame types, one flag (`MORE`) and reserved
    bits that must be zero: a receiver that meets anything else closes the
    connection, so a later version cannot be misread by an older peer — new
    behaviour comes with a new minor version or a capability (P23), never
    silently. *(Since P42: with a capability; the minor stays 0.)*

P21. **Payloads: a documented MessagePack subset, not a TLV of our own.**
    Both are easy to write in pure PHP (`pack`/`unpack` have every integer
    and float width in both byte orders). MessagePack wins because it
    already exists everywhere: pure-PHP libraries and the PECL extension
    (which a future C extension of the PHP client could lean on), Python,
    JavaScript, Go, Java — so debugging tools and third-party clients come
    for free, and our test vectors are checked against an independent
    implementation (`msgpack-python` agrees byte for byte with every
    canonical vector). The subset drops extension types (including the
    timestamp: times are ints, P31), keeps map keys to `str` and ints to the
    signed 64-bit range PHP has. Its numbers are big-endian, as MessagePack
    defines them; the frame header is little-endian. The boundary is
    sharp — a payload is an opaque blob to the framing — so the two orders
    never meet in one field. A canonical form (shortest integers and
    headers, every float as float 64) makes the vectors deterministic and
    lets two implementations compare bytes, but readers accept any form of
    the subset.

P22. **Large arrays of numbers are raw float32, little-endian, in a
    `bin`.** Model outputs and inputs are float32 in the library; sending
    them as MessagePack floats would cost 9 bytes and a conversion per
    number on both ends. A `bin` of the library's own bytes costs 4 and no
    conversion, and a PHP client passes it on as a string (to a file, a
    response, a JavaScript `Float32Array`) without decoding it, or reads it
    with `unpack('g*')` when it must. Fields say so (`bin (f32)`) and carry
    their shape. Small inputs may still be arrays of numbers.

P23. **The server speaks first; magic and version in both handshake
    frames.** As MySQL does, the server greets: a client learns at once
    whether it reached a NeuroMZ server, which version, and the nonce for
    its proof. The greeting and the hello start with 12 fixed bytes —
    the magic `NMZP\r\n\x1a\n` (the PNG trick: line-end conversions and a
    DOS end-of-file byte show) and the major and minor version — so a
    future major version may change everything after them, even the
    payload encoding, and still be recognised and refused cleanly. The
    server announces its highest version and its lowest major; the client
    picks; a mismatch is `unsupported_version` with the server's range in
    `details`. A protocol 1 client (HTTP) gets an ERROR frame saying that
    the server speaks protocol 2; a protocol 2 client that reaches a
    protocol 1 server waits for a greeting that never comes and says so.

P24. **Authentication: HMAC-SHA256 challenge and response, keyed by
    SHA-256 of the token.** The server never stored tokens, only their
    SHA-256 (the tokens file's `sha256:` lines, server decision S8); that
    hash is exactly the key the server needs, so existing tokens files and
    tokens work unchanged and the token itself never crosses the network.
    The client sends a key id (8 bytes of an HMAC of the key, so the server
    finds the entry without trying every key) and its proof over both
    nonces; the server answers with its own proof, so the client knows it
    reached the server that holds its token (mutual). Every proof is
    compared in constant time; an unknown key id and a wrong proof get the
    same answer. The limits are written down in PROTOCOL §6.4: the tokens
    file is now token-equivalent for this protocol, a recorded handshake
    allows offline guessing of weak tokens (the generated ones have 192
    random bits), and nothing after the handshake is protected. A client
    that holds a token refuses a server that offers no authentication
    unless told otherwise, so an attacker cannot strip the challenge from
    the greeting to pose as the server.

P25. **TLS deferred; the handshake leaves the door open.** TLS is a large
    dependency, and a reverse proxy no longer helps (there is no HTTP to
    proxy). The way in is MySQL's: a server lists `starttls` in its
    greeting, a client answers with a STARTTLS frame (type `0x04`,
    reserved now) instead of HELLO, both run TLS on the same connection,
    and the handshake starts again inside it with a new nonce; the proofs
    could then bind the TLS channel. Until then: a trusted network, an SSH
    tunnel or a VPN — PROTOCOL §2 and §6.4 say so.

P26. **Several requests at once on one connection, answered in any
    order.** The client numbers its requests; the server runs each in its
    own thread and answers when it is done, so a quick `health` is not
    stuck behind a long `test`, and frames of different requests
    interleave (a large download travels in DATA frames between other
    answers). A request ends with its sender's frame without `MORE`; then
    its id is free. `max_inflight` (announced in WELCOME) bounds the work
    one connection can start; one more is refused with
    `too_many_requests`, not a broken connection.

P27. **Files travel as DATA frames with an END that carries their size
    and SHA-256.** No frame has to hold a whole model or dataset, the
    receiver checks what arrived (`integrity_error`), and an upload
    announces its size in its REQUEST so the server refuses one that is too
    large before a byte of it is sent. The same shape serves model
    downloads and traces. ABORT stops either direction.

P28. **Training progress is pushed on the same connection.** A
    subscription is a request whose answer is a stream of EVENT frames:
    numbered `state`, `epoch` and `end` events kept with the job (a client
    that comes late or reconnects asks for the events `after` the last it
    has, as protocol 1's `Last-Event-ID` did) and live `batch` events at
    most four a second. `end` is the last frame, so a client never has to
    guess. Unsubscribing is ABORT. A quiet subscription gets a PING every
    30 s, so a dead client is found and NAT tables stay warm. Several
    subscriptions and other requests share the connection.

P29. **One error frame; stable numeric codes in ranges, and v1's names.**
    `{"code", "name", "message", "details"}`: the code for programs (and
    a future extension's exception classes), the name for people and logs
    — the same words as protocol 1 where they still apply (`invalid_name`,
    `queue_full`, `save_not_allowed`, …) — and the library's own message
    where the library refused. Ranges (1xx the connection, 2xx the request,
    3xx permission, 4xx state, 5xx the server) let a client handle a code
    it does not know. An error about the connection uses request id 0 and
    is followed by the close, so a client never has to tell a broken
    connection from a refused request by guessing.

P30. **The operations of protocol 1, under dotted names, with the same
    arguments.** `models.create` takes what `POST /v1/models` took, and so
    on: the semantics, the save policy (P7), the limits and the library's
    messages are unchanged, so the server's logic stayed and only its
    transport changed. The model grammar is still the program's (P6).

P31. **Times are ints (seconds since 1970, UTC); a number that is not
    finite is nil.** A typed encoding has integers, so the RFC 3339
    strings of protocol 1 (JSON has no time type) give way to the
    simplest thing every language can use (`new DateTime('@' . $t)`).

P32. **A payload holds at most 262 144 values, 32 levels deep.** A decoded
    value costs memory out of proportion to its bytes (a one-byte integer
    becomes a node), so without a limit a 4 MiB frame of tiny integers
    could make a server allocate hundreds of MiB. Counts are checked
    against the bytes left before anything is allocated, duplicate keys are
    found with a hash set in large maps (no quadratic scan), and big arrays
    of numbers have their own form (P22). The limits are part of the
    protocol, not of one server, so every client knows them.

P33. **`nmzp` keeps JSON, for what is JSON.** The trace is the library's
    JSON lines by definition (P11; a viewer reads it as it is), so the C
    client parses those lines, and the reference server keeps its store's
    metadata files in JSON for people to read. The JSON code moved to its
    own header (`nmzp_json.h`), apart from the wire.

P34. **Shared test vectors, written by the C implementation and checked
    everywhere.** `tests/vectors/` holds bytes and typed descriptions of
    every encoding at its boundaries, the non-canonical forms a reader must
    accept, what a reader must refuse, every frame type, and the handshake
    with proofs for a test token. CI writes them afresh and compares them
    with the committed files, and checks the committed files; another
    implementation (neuromz-php) passes the same files in its own CI. The
    descriptions are typed JSON (`{"int": "-33"}`, `{"float": ..., "bits":
    ...}`, `{"bin": "..."}`, `{"map": [[k, v], ...]}`) so nothing is lost
    between two languages' number types.

P35. **The conformance suite checks the protocol, not only the
    operations.** Beside every operation of protocol 1's suite it sends
    what a careless or hostile client would: a bad magic, an unknown
    version, an HTTP request, a wrong token, a proof for another
    connection's nonce, an oversized or truncated frame, unknown types,
    flags and reserved bits, a request id twice, more requests than
    allowed, interleaved uploads and requests, uploads with the wrong hash,
    disconnects in the middle of streams — and checks that the server
    answers as the spec says and stays up.

P36. **Fuzzed where bytes come in.** `fuzz_wire` feeds random and
    mutated frames and payloads to the frame parser and the decoder under
    ASan + UBSan, and checks that whatever decodes re-encodes to bytes that
    decode to the same canonical bytes; the reference server's tests send
    mutated frames to a live server.

P37. **Every choice checked against pure PHP.** Little-endian `u32`
    (`unpack('V')`), MessagePack's big-endian widths (`'n'`, `'N'`, `'J'`,
    `'E'`, `'G'`), ints within PHP's signed 64 bits, maps whose keys are
    strings (PHP arrays), `hash('sha256')`, `hash_hmac('sha256')`,
    `random_bytes`, `stream_socket_client` and `stream_select` for several
    requests and pushed events: nothing in the protocol needs an extension
    PHP does not ship. The PHP library itself is the next step
    (`neuromz-php`); PROTOCOL.md and the vectors are written to be enough
    to build it.

## Versions, branches, pins and platforms

The owner's decisions of 2026-11-28, in the same words in the DESIGN.md of
every NeuroMZ repository (neuromz, neuromz-cli, neuromz-protocol,
neuromz-server).

P38. **No releases and no version tags until the owner says the project is
    ready.** NeuroMZ is in active development. The version tags and GitHub
    releases published before 2026-11-28 (library 2.0.0 to 2.2.0, program
    2.0.0 to 2.3.0, protocol 1.0.0 and 2.0.0, server 0.1.0 and 0.2.0) were
    development snapshots and are withdrawn; where older decisions and
    changelog entries name those numbers, they name the snapshots. The
    NeuroMZ 1 code keeps its tags (`v1-legacy`, and `v1.0` in the library).
    No tag and no release is made in any repository until the owner says the
    project is ready.

P39. **Versions move in lockstep by MAJOR; neuromz-protocol versions the
    protocol.** neuromz, neuromz-cli and neuromz-server share the same MAJOR
    version: their first release will be 2.0.0, and so will the first
    release of every repository created later, even one that never had a
    1.x. MINOR and PATCH are each repository's own: several repositories may
    move together while others stay on older numbers. Any 2.x repository
    works with any other 2.x repository: newer features are negotiated
    through the capabilities of the protocol's handshake, and a missing
    feature gives a clear error, never a crash. A breaking change, a new
    protocol among them, means 3.0.0 for all three. neuromz-protocol is the
    exception, because it versions the protocol itself: its first release
    will be 1.0.0, for protocol 1, and its MAJOR is the protocol's number in
    the handshake (1; the minor there stays 0), which changes only when the
    bytes on the wire change incompatibly. The HTTP stage of early
    development never counts as a protocol version. Until their first
    release the version strings are `2.0.0-dev`, and `1.0.0-dev` for
    neuromz-protocol: CMake's `project(VERSION)` holds numbers only, so it
    says 2.0.0 (1.0.0), and the full string is carried in a variable next to
    it and in a macro in the code. `neuromz --version` names the program,
    the library and the protocol (`neuromz-cli 2.0.0-dev (library 2.0.0-dev,
    protocol 1.0.0-dev)`), and `neuromz-server --version` the same way.

P40. **Development happens on the `-dev` branches; `master` waits for the
    release; testing is local.** Every repository has a development branch
    named after its next release, created from `master` on 2026-11-28:
    `2.0.0-dev`, and `1.0.0-dev` for neuromz-protocol. It is the default
    branch on GitHub, and all development continues there. `master` stays
    where it was and is updated only at release time (until then the
    program's and the server's `master` pin the withdrawn tags, so they no
    longer build from a fresh clone). All testing is local: Windows with
    MSVC (plain, OpenMP, CUDA), and GCC, Clang and the sanitizers on Linux
    through `linux-check.sh`, which builds the four repositories side by
    side. The CI files stay in the repositories for the public badge; a
    change is done when the local checks pass, not when CI does. Nothing
    reaches GitHub (pushes, branches, tags, releases, settings) without the
    owner's approval.

P41. **The repositories pin each other by full commit SHA.** Every
    FetchContent declaration between the repositories (the program and the
    server fetch the library and the protocol) and every ref that CI checks
    out by default (the program's and the protocol's CI build the server)
    names the full 40-digit SHA of a commit on the dependency's development
    branch, never a tag or a branch, so a build is reproducible. The
    local-path options (`-DNMZ_LOCAL_PATH`, `-DNMZP_LOCAL_PATH`) and the
    manual CI inputs (`protocol_ref`, `server_ref`) stay, for working on
    several repositories at once or trying another commit; one job of the
    program's CI also builds against the library's `2.0.0-dev` as it is, to
    show breakage before a pin moves. **When a dependency changes, the
    pinned SHAs in the dependent repositories are updated in the same piece
    of work**, and the dependents are built and tested against those commits
    (through the local-path options while the commits are not on GitHub yet)
    before the work is done. A pin is a commit on the development branch,
    not necessarily the newest: a commit that changes only a dependency's CI
    or documentation needs no new pins, which also ends the one cycle (the
    protocol's CI builds the server, which pins the protocol).

P43. **Platform code stays in the portability layers; nothing depends on
    Python.** Code that differs between operating systems lives only in each
    repository's portability layer: the library's `src/platform/platform.c` (file
    names, the process-wide lock, loading shared libraries such as cuBLAS),
    the program's `src/platform.c`, the protocol's `src/sock.c` (sockets,
    randomness, sleeping, clocks) and the server's `src/plat.c` (with
    `src/service.c` for the Windows service); the tests keep theirs in one
    helper each. Everything else is plain C11 on top of these layers, with
    no `#if` on the operating system: the only other conditionals are
    compiler attributes (`__attribute__((format))`), the feature macros a
    layer needs for strict C11, and device backends such as CUDA behind the
    library's table of ops. A new platform need is added to the layer, not
    to the code that uses it. No repository needs Python to build, test or
    run: Python is used only in the local experiments, inside their own
    virtual environment.

P46. **Before any push, `linux-check.sh` passes on Linux.** Nothing is
    pushed to any NeuroMZ repository until `scripts/linux-check.sh` (in the
    library's repository; it builds the four repositories side by side)
    has passed on Linux at the commits to be pushed: GCC and Clang, each in
    Release and with ASan + UBSan, warnings as errors in every repository
    (the library and the protocol included, which are lenient only as
    another project's dependency), and every suite — the protocol's unit
    tests, vectors and fuzzer, the library's tests plain and with OpenMP,
    the server's unit, integration and conformance tests, and the
    program's smoke test with its remote section against the server just
    built. The server and the program are built on the local checkouts,
    so a pin only ever moves to commits that passed with their dependents.
    A GPU test that skips without a GPU is not a failure; the Windows
    checks (MSVC plain, OpenMP and CUDA) are still run as the decision on
    local testing says. The script never reads the user's `client.conf`,
    so no check can reach a real server.

For the protocol itself:

P42. **The protocol's number is its major; features are capabilities.**
    Following P39, a feature added within the protocol is announced as a
    capability in the greeting (and in `server.capabilities`); a client
    checks for it before using it, and a server without it answers with a
    clear error (`unknown_operation`, `invalid_argument`) rather than a
    broken connection. The handshake's minor stays 0: it keeps its place
    and its rules (PROTOCOL §5.4), so the bytes on the wire do not change,
    and a second way to announce features would only be one more thing for
    two peers to disagree on. `--version` lines name this repository's
    version (`protocol 1.0.0-dev`); the handshake, WELCOME and `health` carry
    the protocol's number (`1.0`, P44).

P44. **The protocol is protocol 1; the HTTP stage never counts.** The
    HTTP + JSON interface of early development (P1–P17) was a stage of
    development, not a protocol version, so the binary protocol is
    protocol 1: the handshake says major 1, minor 0, WELCOME and `health`
    say `"1.0"`, and `min_major` is 1. Nothing else on the wire changes; the
    test vectors and PROTOCOL §18 carry the new bytes. The records P18–P42
    call the HTTP stage "protocol 1" and this protocol "protocol 2": read
    them as the HTTP stage and protocol 1. This repository's version follows
    the protocol (P39): `1.0.0-dev`, its first release 1.0.0.

P45. **Port 6769.** N-R-M-Z on a phone keypad: the default port of the
    server and the clients (`NMZP_DEFAULT_PORT`), instead of 8470 (P19).
    IANA's registry (checked on 2026-11-28) lists 6769/tcp and 6769/udp as
    `adi-gxp-srvprt`, ADInstruments GxP Server (registered in 2005); 8470
    was registered too (`cisco-avp`). NeuroMZ is not registered, so a
    machine that runs that service sets `port` in server.conf and in the
    clients' profiles; nothing in the protocol depends on the number.

P47. **Warnings are errors here, not in the projects that fetch `nmzp`.**
    `NMZP_WERROR` is on when this repository is the top-level project (its
    own builds, `linux-check.sh`, CI) and off when the program or the server
    builds `nmzp` as a dependency, as the library does (library decision
    122): a warning that a newer compiler adds must not stop someone from
    building the program from its pins. GCC 12's `-Wrestrict` did exactly
    that to `src/client.c`; the checks still see every warning, because
    `linux-check.sh` turns `-DNMZP_WERROR=ON` on everywhere (P46).

P48. **Passwords: SCRAM's construction, our own framing, one more round
    trip.** A password login needs the user's salt before the client can
    prove anything, and the greeting comes before the client says who it
    is, so the login adds two frames: HELLO names the user, the server's
    CHALLENGE (`0x05`) gives the salt and the iteration count, the
    client's PROOF (`0x06`) answers, WELCOME carries the server's proof.
    The derivation is SCRAM-SHA-256's (RFC 5802 / 7677): PBKDF2-HMAC-SHA256
    of the password, ClientKey and ServerKey from it, the server keeping
    StoredKey = SHA-256(ClientKey) and ServerKey. Of the options, it is the
    one where the server's file does not log anyone in (a SHA-256 of the
    password, or the derived key itself, would be password-equivalent, as
    the tokens file is), the password never travels, the server proves
    itself, and the server never runs PBKDF2 at login (the client does),
    so a flood of logins costs the server HMACs, not 600 000 of them each.
    SCRAM's text format (`n,,n=user,r=...`) is left out: the protocol
    already has typed maps, and one framing to implement is enough; the
    AuthMessage binds both nonces, the salt, the iterations and the user.
    PBKDF2, HMAC and SHA-256 are the library's own (P15), checked against
    RFC 7914's and RFC 6070's vectors and, for the whole login, against an
    independent implementation (Python's hashlib) when the vectors were
    written. Setting a password sends the verifier, computed by the
    client, never the password. The client refuses fewer than 4 096 or more
    than 10 000 000 iterations: an attacker on the path could otherwise ask
    for one iteration and make a recorded login cheap to guess; the
    reference server asks for 600 000 (OWASP, 2023).

P49. **Unknown names look like known ones; locks count names that do not
    exist.** An unknown user gets a CHALLENGE too, with a salt that is an
    HMAC of the name under a secret the server keeps — the same at every
    attempt and across restarts, so comparing two challenges tells
    nothing — and its proof is checked against a StoredKey nobody has a
    preimage of, along the same code path, then refused with the same
    words as a wrong password. Failed logins are counted per name (known
    or not) and per address; a lock answers `too_many_failures` (109,
    `details.retry_after_s`) before any check, so a lock reveals nothing
    and stops guessing at once. A new error code rather than
    `unauthorized`, because a client should wait, not ask for another
    password.

P50. **Projects are namespaces in the protocol, and invisible when they are
    not yours.** Every operation on models, datasets, jobs and batches
    takes `"project"`, defaulting to the session's project (WELCOME): one
    connection can work in several projects, and a request says where it
    acts, which a stateful "use project" frame would hide. A project one
    is not a member of answers `not_found`, never `forbidden`, so its
    existence is not told. Roles (reader, trainer, owner) are per project;
    the session's scope (`read`, `train`, `admin`) caps them, so a read
    token stays a read token in its owner's projects. A tokens-only server
    has the one project `"default"`, and its tokens' permissions are their
    roles there: both kinds of server are valid, and a client tells them
    apart by `auth_methods` and the capabilities `users` and `projects`.

P51. **Settings are inherited, and only ever tightened.** Quotas, limits
    and retention policies have three levels — the system (the server's
    configuration), a user, a project — and a lower level may only make a
    value stricter. That keeps an administrator's limit a limit whatever a
    project owner sets, and gives one rule for every key: smaller for
    numbers (0, unlimited, the loosest), a superset of conditions for
    retention. A project's chain runs through its owner, and a request
    obeys the stricter of its project's value and the acting user's.
    `settings.show` says for each value where it comes from, as the
    server's `--print-config` does for its configuration.

P52. **Lists come in pages, and every page is readable.** The field report
    found `jobs.list` unreadable after a few thousand jobs: the answer had
    more values than a payload may hold (P32), so the server's own client
    library refused it. Every listing takes `limit` (at most 1 000) and an
    opaque `cursor`, and answers `next` and, where cheap, `total`; 1 000
    short objects stay well below 262 144 values. Cursors are the last
    item's key (a name, or a job's id, newest first), so pages stay
    consistent while items are added. A server that does not page (an
    older one) has no `paging` capability.

P53. **A heartbeat on the connection, and TCP keepalive under it.** In the
    field report a dead WiFi link looked like a slow server for ten minutes.
    The server now promises (WELCOME's `heartbeat_s`) to answer a PING
    within a few seconds whatever it is doing — its connection reader is
    never busy with work — so a waiting client pings after two seconds of
    silence and calls the connection lost after ten seconds without any
    frame, not even the PONG. Only answers to the client's own heartbeat
    (its payload `nmzp heartbeat`) are swallowed by the library; a PING a
    program sends itself is answered as before. Keepalive (10 s, then every
    5 s, 3 probes) finds a dead peer when neither side sends: it is set in
    `sock.c`, the portability layer. Every error about a job names it
    (`details.job`), and jobs outlive connections, so a client can ask
    after a drop what happened.

P54. **Jobs outlive the server; batches add them up.** A restart used to
    forget every job (S13). Now a queued job stays queued, and one that was
    running is `interrupted` and queued again by itself only when that
    gives the result it would have had — its model's version and its
    datasets' SHA-256 unchanged since it started — else left for
    `jobs.retry`; `attempt` counts the runs. A stop interrupts running jobs
    without writing anything, for the same reason. Progress is `done` and
    `total` batches; a batch groups jobs and adds their progress up. The
    states keep their names (`queued`, `succeeded`): renaming them to
    `pending` and `done` would break every client for nothing; `interrupted`
    is the one new state.

P55. **A download can leave the optimizer state out; the server does it.**
    `save --no-optimizer` worked locally only. Stripping the state on the
    server sends less over the wire (Adam's moments are twice the weights)
    and gives the same bytes as the program's local save. It is an
    optional argument, so older servers keep working: they ignore it, and
    the client strips the file itself. A slim download is not a whole
    download for retention, so `downloaded` never deletes the only copy
    of the training state.

P56. **Datasets in binary, parsed once.** The field report's server spent
    2.4 s of every 3 s call reading 70 MB of CSV again (0.03 s trained). A
    `.nmzd` (§13.8) is the table a CSV becomes: float32 rows, the shape, the
    column names and a CRC, with a magic like `.nmz`'s. A server keeps a
    parsed copy of each CSV by content hash; a client may send `.nmzd`
    itself (the program's `pack`). It is float32 and nothing else: the
    numbers a CSV reader would make, no compression — the text it replaces
    was 2–3 times larger, and the time was in parsing, not in bytes.

P57. **Columns by name, not by position.** One file, many experiments: an
    input layout or a target set no longer needs a copy of the data.
    The grammar (index, `A-B`, name, `NAME..NAME`) reads like the
    program's `--inputs open..close`; the old split stays the default, so
    every request of 1.0 means what it meant.

P58. **Windows are cut on the server.** A 500-row window per CSV row puts
    each bar in the file ~60 times; a series uploaded once, and `window`
    on the job, sends each bar once (the field report: 4.8 GB → ~80 MB).
    The common per-window scalings are named (`minmax`, `zscore`, `last`)
    so the server can apply them; a `series` column keeps windows inside
    one symbol.

P59. **Several datasets in one run; predict and importance are jobs.** A
    run over monthly files was 66 calls an epoch, each with its own
    schedule and no early stopping across them: `datasets` makes it one
    job with one schedule, validation and patience. Evaluating a million
    rows was a round trip per row (0.21 s): `jobs.predict` runs them where
    the model is, on its GPU, and `jobs.output` downloads the rows like a
    model file. Importance is a job too (it may take minutes). The job's
    `type` says which; the queue, limits and devices are the same.

P60. **The GPU is given back when idle, as Ollama does.** A server that
    keeps the CUDA context, cuBLAS handles and buffers forever holds
    hundreds of MiB of a shared card. `gpu_idle_release_minutes` (default
    5) releases them; `keep_alive` on a request keeps them for a series of
    jobs; `server.release` does it now; `holding` says what is held,
    without starting the device to say it.

P61. **A connection that cannot be made says why.** The field report saw
    `Operation now in progress` (errno after a non-blocking connect) and
    waited the reply timeout to learn that a host was down. The client
    reports the socket's own error or that nothing answered within its
    connect timeout (10 s, its own), with what to check. On Windows the
    keepalive probe count is set to P53's 3 where the system takes
    `TCP_KEEPCNT` (Windows 10 1703 and later); older systems keep 10.
    On Windows a failed non-blocking connect shows in `select`'s exception
    set, and its reason is in `SO_ERROR` there too (as on POSIX), not in
    `WSAGetLastError()`, which a successful `select` leaves at 0.

P62. **What a GPU holds per thread is visible.** A server that ran a
    thread per request kept ~8 MiB of GPU state per finished thread on
    Windows (the library's decision 203), until the card paged to the host
    and epochs took 28 times longer; nothing the protocol showed made it
    visible. `server.capabilities` gives, per GPU, `thread_states`,
    `thread_states_busy` and `thread_states_mb`: optional fields, so older
    clients ignore them and older servers just lack them.

### The remaining gaps of a study (2026-11-29, evening)

P63. **Finished jobs and batches can be deleted.** A study's test runs left
    their jobs in every listing for `keep_finished_hours` (72 h): "leave the
    project as you found it" held for models and datasets only.
    `jobs.delete` and `batches.delete` (capability `jobs-delete`) forget a
    finished job, and a finished batch with its jobs. The permission is
    cancel's, at least a trainer of the job's project: one's own jobs, a
    project owner's every job, an admin's any; a reader none. A queued,
    preparing or running job is `conflict` (cancel it first), and so is a
    batch with one. Deleting is not an ABORT of anything: a job is the
    server's, and only a finished one goes.

P64. **The setup is a phase; predict and importance jobs count their own
    work.** A job read its model and its data before its first batch — 2 s
    of CSV parsing in the field report, 191 s for 66 files on a first run —
    while it showed `0/?` and its GPU clock already ran. The state
    `preparing` (capability `job-preparing`) lies between `queued` and
    `running`, with `setup_s` (seconds so far while preparing, then the
    setup's length) in the job object; a server's GPU budget starts at
    `running`. A predict job's `done`/`total` are rows (`unit` `"rows"`),
    an importance job's passes over the data (`"passes"`: 1 + groups ×
    repeats); a training job's stay mini-batches (`"batches"`). An older
    client shows `preparing` as a word and ignores `setup_s`. A batch's
    `done`/`total` add up mini-batches only; `jobs.list` `total` counts the
    jobs the filters let through.

P65. **A predict request's limit is the frame.** §12.5 said "at most
    100 000 samples per request", which a model of 4,000 inputs cannot
    reach: 262 rows of float32 fill a 4 MiB frame. The limit is restated in
    terms of `max_frame` (the request) and `max_frame_out` (the answer), and
    clients split rows by them.

P66. **A lost link is noticed while sending.** The heartbeat (§10) watches
    a connection that waits; one that sends a large upload into a dead link
    blocks in the system until its retransmissions give up — 1,088 s in the
    field report, against the guide's "about ten seconds". The reference
    client sets a send timeout (`SO_SNDTIMEO`, `send_stall_ms`, 10 s):
    sending that makes no progress for that long is a lost connection, said
    as such. Nothing on the wire changes.

P67. **Uploads resume from what the server received** (capability
    `upload-resume`). `datasets.upload` takes `resume: true`, `sha256` (the
    whole file's, hex) and `offset`; `size` stays the whole file's and the
    stream carries the bytes from `offset` (END's size and hash are the
    stream's, as always). The server writes a resumable upload's bytes to a
    file as they arrive, keyed by project, user, dataset name, SHA-256 and
    size, so a link that goes loses nothing that arrived even before the
    server knows the connection is gone; `datasets.upload_offset` says how
    many bytes it holds. A resumed upload takes the file over from a
    connection that is still open (its later DATA is refused): a client
    that reconnects after a lost link does not wait for the server to time
    the old one out. At END the whole file is checked against `sha256`
    (`integrity_error` otherwise, and the bytes go). An offset beyond what
    is held is `conflict`. The bytes are kept 24 hours. An older server
    ignores `resume` and takes the upload whole; a client checks the
    capability first.

P68. **Importance groups may overlap; seeds and terms in the result**
    (capability `importance-outputs`). The groups spec is the library's
    explicit form, one group per `;` (a group may share inputs with another,
    each is permuted on its own pass; an empty group fails the job). The
    result adds `seeds` (repeat r's seed, `seed + r`), each group's
    `repeats` (its increase per repeat) and `targets` (the increase of each
    target's own loss term), and `target_base`: the terms add up to the
    loss, so a client shows which output a group matters for. An older
    server gives one group per input (a later group takes it).

P69. **Window scalings a study can state** (capability `data-windows-2`):
    `window.scale_range` [LO, HI] for minmax, `window.scale_only` (input
    columns divided by the window's scale without the shift),
    `window.scale_targets` also a list of modes, one per target column, and
    `window.rows` (a column: only rows where it is nonzero end a window) —
    the library's decision 207.

P70. **A curriculum in one run** (capability `train-curriculum`):
    `jobs.train` `shuffle_files_from` N keeps the listed order of
    `datasets` for the epochs before N and shuffles from N on (it implies
    `shuffle_files`). The training result also says `early_stopped`
    (patience ended the run before its epochs) and `target_loss`, so a
    client words a run that reached its epoch limit as such.

P71. **Jobs on one model queue in order** (capability `model-queue`). A
    second job on a model a job was training was `conflict` ("is being
    trained by job j124"), so a curriculum call and its shuffled call could
    not be submitted together into one batch. Now every job on a model —
    training, predict, importance — waits for the earlier ones on that model
    (FIFO by submission, shown in `waiting`), and the server schedules other
    models' jobs around it. Readers wait too: a predict job submitted after
    a training job is meant to read the trained model. The model stays held
    for the whole queue (the hold passes from one writing job to the next),
    so it cannot be deleted or replaced in a gap. A failed or cancelled job
    cancels its model's later queued jobs with an error that names it: they
    were submitted counting on it. A job retried later queues behind
    whatever is then queued on its model.

P72. **Which CPU code a server runs is visible.** The library has two CPU
    paths since its decision 208: the reference loops (bit for bit the
    results of every earlier release) and fast kernels (deterministic,
    within documented tolerances). A server's results depend on which one
    it runs, so `server.capabilities` names it for the CPU backend
    (`cpu_kernels`, `cpu_isa`): optional fields, ignored by older clients.

### A field report's three small fixes (2026-11-30)

P73. **Every component says its build** (capability `build-id`). A field
    report's client warned that a server was "older" without being able to
    say which build it was talking to. A build is "SHA DATE": the git short
    SHA of the source (`-dirty` for a modified tree) and the build date
    (UTC), stamped at every build (`unknown` for a tree that is not the top
    of its own checkout, such as an archive unpacked inside another
    repository). `server.info` has `build`,
    `library_build` and `protocol_build`; `server.capabilities` has
    `version`, `build` and `library_build`, so a client that warns about
    missing capabilities names the server's build in the same call it
    already makes. The greeting does not carry it: an unauthenticated peer
    learns the version and nothing finer (§5.1). This library has
    `nmzp_build_id()`. An older server sends none of the fields.

P74. **A batch is accepted whole** (capability `queue-hold`). A batch of 20
    jobs met a per-user queue of 16 (`max_queued_jobs`): the 17th was
    `queue_full`, so a sweep had to be fed by hand. A job submitted with
    `batch` past the queue's limits is now `held`: a new state outside the
    queue, with `waiting` naming the limit, and the held jobs join the queue
    in the order they were submitted as places free. The limits still bound
    the queue itself — what is held does not count in it — and the server's
    `max_held` bounds what is held (past it, and for any job without
    `batch`, `queue_full` as before). Everywhere else a held job is a
    waiting job: it keeps its place in its model's queue (P71), cancelling
    it ends it `cancelled` at once (it never started), `batches.cancel`
    ends every held job of the batch in the same step as the others (none
    is moved into the queue meanwhile), `jobs.delete` is `conflict`, and a
    restart keeps it held. An older server answers `queue_full`; an older
    client shows `held` as a word.

P75. **Which GPU code computes a request is the request's choice**
    (capability `gpu-driver`). The library has two GPU drivers since its
    decision 210: its own kernels with cuBLAS (`native`) and NVIDIA's cuDNN
    for the convolutions (`cudnn`), 2–4× faster on large convolutions and a
    little slower on tiny ones. `gpu_driver` is an optional argument wherever
    `device` is (operations that compute, jobs), the server's
    `gpu_driver` the default; the cuda backend in `server.capabilities` says
    that default, cuDNN's version or why it is missing, and how many
    convolution calls cuDNN computed. A server without cuDNN runs the native
    code for `cudnn` (the result is the same within float rounding), so the
    argument never fails a request that the server would otherwise compute.

P76. **`.nmzd` version 2: float64 columns** (capability `nmzd-f64`; the
    library's decision 215). A study's raw prices (gold at 2650.123) lost
    their last digits in float32 before a window was scaled from them. A
    `.nmzd` may now store chosen columns as float64 (§13.8, version 2: a
    dtype per column), and a server with `nmzd-f64` takes such a file in
    `datasets.upload`, keeps a CSV's inexact columns in double in its own
    parsed copy, and scales windows from the double values. A file
    without float64 columns is still version 1. A server without the
    capability answers a version-2 upload with `invalid_argument`
    (".nmzd version 2 (this library reads 1)"), so the program checks the
    capability first and names the server and its build instead of
    uploading.

P77. **Compressed uploads: one zstd frame, every offset in original
    bytes** (capability `upload-zstd`, §8.1). A study measured 82–88%
    smaller uploads with `zstd --long=27` on windowed time-series shards,
    and the program sent them raw. Choices:
    - **zstd 1.5.7, vendored** (`third_party/zstd`, BSD; VENDORED.md has
      the source, the tarball's SHA-256 and the files kept): no system
      library to install anywhere, the same C code on every platform
      (`ZSTD_DISABLE_ASM`), compiled with its own warning flags so the
      project's `-Werror` and `/W4 /WX` never meet vendored code. Only
      `src/zstd_wrap.c` includes it (`nmzp_zenc_*`, `nmzp_zdec_*`,
      `nmzp_call_upload_zstd`).
    - **One frame per stream, offsets in original bytes.** The server
      decodes as data arrives and keeps decoded bytes, so a link lost
      midway leaves a prefix of the file, `datasets.upload_offset` says
      its length, and a resume compresses the rest as a new frame. Offsets
      in compressed bytes would tie a resume to one compressor's exact
      output; this way the client may even resume uncompressed.
    - **The SHA-256 stays the original's.** The dataset, dedup, the
      client's hash cache and the server's parsed copies are keyed on what
      the file is, not on how it travelled; END checks the wire.
    - **Bounded on the server.** The frame must decode to exactly
      `size - offset` bytes (decoding stops at the bound: a 256 MiB bomb in
      30 KiB writes nothing past the size the upload announced), and its
      window may not pass the server's limit (`upload_zstd_window_mb`,
      128: each compressed upload being received holds at most that, or
      its file's size if smaller, since the frame records its content
      size).
    - **The window: 2^27 (128 MiB) with long-distance matching**, as
      `zstd --long=27`; the program's level is 9 (`compress_level`):
      measured on two real study CSVs and their `.nmzd` copies, sent to a
      local server, the remaining fraction and the time of the whole
      upload:

      | file | bytes | plain | zstd 1 | zstd 3 | **zstd 9** | zstd 19 |
      |---|---|---|---|---|---|---|
      | M15 study CSV (6,037 × 78) | 3,631,795 | 100% | 34.1% 0.09 s | 36.0% 0.12 s | **32.7% 0.20 s** | 29.7% 1.97 s |
      | the same, `.nmzd` float32 | 2,745,971 | 100% | 46.1% 0.09 s | 44.1% 0.10 s | **42.5% 0.13 s** | 40.6% 1.13 s |
      | the same, `.nmzd` float64 prices | 3,905,387 | 100% | 53.7% 0.11 s | 48.5% 0.15 s | **37.0% 0.25 s** | 34.7% 1.65 s |
      | M5 study CSV (6,037 × 146) | 7,764,079 | 100% | 15.0% 0.16 s | 16.3% 0.18 s | **13.8% 0.27 s** | 12.1% 4.51 s |
      | the same, `.nmzd` float32 | 9,026,555 | 100% | 11.9% 0.22 s | 11.8% 0.22 s | **10.7% 0.27 s** | 9.8% 2.77 s |
      | the same, `.nmzd` float64 prices | 10,596,759 | 100% | 15.8% 0.25 s | 14.4% 0.26 s | **11.5% 0.33 s** | 10.4% 4.66 s |

      Level 9 is within 2–4 points of 19 at a tenth of its time, and its
      compression (30–40 MB/s here) keeps ahead of most links.

P78. **Generation streamed, and its options** (capabilities `generate-2`,
    `generate-stream`; the library's decision 216). `models.generate` took
    character models only and answered when a text was whole. Now it
    takes BPE models too (GPT-2, imported or trained), with `top_p`, a
    list of `stop` texts, `repetition_penalty` and `end`; and
    `models.generate_stream` sends one text as it is produced. The stream
    is a download's framing (§8.2: RESPONSE MORE, DATA, END with size and
    SHA-256), so every client that can download can stream, and ABORT
    stops the generation. A new op rather than a flag on the old one: a
    server before it answers `unknown_operation`, never an answer of an
    unexpected shape, and the program checks the capability first. An
    older server without `generate-2` would ignore the new fields, so the
    program refuses to send them there (naming the server's build).

P79. **A server may keep models loaded; it says so** (capability
    `model-cache`; the server's S55). Nothing in a request changes: the
    cache is the server's business, bounded by its configuration, and a
    client cannot ask for it or around it (a request's `keep_alive` keeps
    a kept model longer, as it keeps the GPU). The answers add two fields,
    `model_cache` (`hit`, `miss`, `off`) and `load_s`, so a client can tell
    a slow first answer from a slow model; `server.capabilities` adds a
    `model_cache` map of counts and MiB, without names, since the cache
    spans projects. The protocol's promise is the part a client relies on:
    no answer from a copy older than the model's last write, and none from
    a model the caller may not read. Additive: an older client ignores the
    fields, an older server sends none.

P80. **A model is described from its structure, never downloaded for
    it** (capability `model-structure`; the library's decision 221, the
    server's S61, the program's C42). A client's `show` of a server's
    model downloaded the whole file to print a table (GPT-2 small: 476 MiB,
    228 s on a LAN). `models.download` with `"parameters": false` sends the
    structure (no values, no optimizer state: 1.1 MiB for GPT-2), and
    `models.parameters` the values a view prints (chosen layers, whole or
    their first N columns), in a binary layout of its own rather than a
    map of arrays: a tensor's values stay float32 bytes, as the protocol's
    other arrays do. Both are downloads (§8.2), so a large `--full` is
    streamed in chunks like a file. Only the client's `save` downloads a
    model. Additive: an older server lacks the capability (the client
    then downloads the model, and says so); an older client never asks.
    The same day: `server.capabilities` lists `nmzd` in `dataset_formats`
    (it was left out although `datasets.upload` takes it).

P81. **`holding` says why the GPU was released.** `release_reason`
    (`"idle"`: the server's idle minutes; `"request"`: `server.release`)
    and `released_s` (seconds since) when `released` is true, so a client
    does not call an explicit release an idle one. Additive: an older
    client ignores them, an older server does not send them.

P82. **Windows from the series, per batch; a validation mask.** A server
    cuts a run's windows from one copy of the series when each batch
    needs them (the server's S65), so `max_dataset_memory_mb` bounds the
    series, not the windows; `server.capabilities` reports
    `limits.max_dataset_memory_mb` and `datasets` (what jobs hold now).
    `window.val_rows` (capability `val-window-rows`): the validation
    dataset's column of window ends. Additive.

## The HTTP stage (withdrawn)

Kept for the record; where the protocol replaced a decision, it says so.

P1. HTTP/1.1 and JSON, under `/v1` — *replaced by P18–P21.*
P2. No TLS in the servers, a reverse proxy instead — *replaced by P25.*
P3. Progress as Server-Sent Events — *replaced by P28.*
P4. A bearer token, and `?access_token=` for GET — *replaced by P24* (the
    permissions `read`, `train`, `admin` and the anonymous mode stay).
P5. One error shape, with codes — *refined by P29.*
P6. **Models are described the way the program describes them** (the
    library's `nmz_model_new`) — *kept.*
P7. **Where a trained model goes is the request's choice, within the
    server's policy** (`save: server | client`, `NAME.jID`) — *kept.*
P8. **Names are file-name safe on every system** — *kept.*
P9. **Datasets are uploaded once, or registered from the server's disk**
    — *kept* (uploads are streams now, P27).
P10. **Inference is synchronous; training is a job** — *kept.*
P11. **Traces are the library's JSON lines** — *kept*, carried as bytes
    in a stream (P27).
P12. **Samples count from 0 on the wire** — *kept.*
P13. Lists are objects; unknown fields are ignored — *kept* as maps (P30).
P14. Browsers are first-class — *withdrawn*: browsers reach a server
    through a web application and its PHP client (P18).
P15. One C implementation of the wire format, in this repository (`nmzp`)
    — *kept*, for protocol 2.
P16. The conformance suite is a C program — *kept*, extended by P35.
P17. Fuzzed under sanitizers — *kept*, P36.

## Deferred

TLS (P25); per-model access lists
beyond projects and their roles; job types for `step`, `gradcheck` and `compare`;
the PHP client library (`neuromz-php`: pure PHP, then a C extension with
the same API).

## Open items

For the performance and polish phase:

- **Windows keepalive probe count** (P53): done in P61 — `TCP_KEEPCNT` 3
  where the system takes it; to verify on Windows.
