# neuromz-protocol — design

Why the NeuroMZ protocol is built the way it is. The wire rules themselves are in
[`PROTOCOL.md`](../PROTOCOL.md) (§N below is one of its sections); this document gives the rules
behind them and their reasons. The library's, the server's and the program's designs are in the
`docs/DESIGN.md` of [neuromz](https://github.com/mzprog/neuromz),
[neuromz-server](https://github.com/mzprog/neuromz-server) and
[neuromz-cli](https://github.com/mzprog/neuromz-cli). Names in `code` after a rule are capabilities.

Contents:
[Goals](#goals) ·
[Transport and frames](#transport-and-frames) ·
[Payloads](#payloads) ·
[Handshake and versions](#handshake-and-versions) ·
[Authentication](#authentication) ·
[Requests, errors and events](#requests-errors-and-events) ·
[Connections that fail](#connections-that-fail) ·
[Uploads and downloads](#uploads-and-downloads) ·
[Projects, roles and settings](#projects-roles-and-settings) ·
[Models](#models) ·
[Generation](#generation) ·
[Datasets](#datasets) ·
[Jobs](#jobs) ·
[The server's resources](#the-servers-resources) ·
[The C library](#the-c-library-nmzp) ·
[Testing](#testing) ·
[Versions and repositories](#versions-and-repositories) ·
[Not done yet](#not-done-yet)

## Goals

- **The clients are programs**: the `neuromz` program's remote mode (C, through `nmzp`) and a
  planned PHP library (`neuromz-php`: pure PHP, then a C extension with the same API) through which
  a web application reaches the server; a browser talks to the web application, never to the server,
  as with a database.
- **A server hosts models as a database hosts tables** and runs training as jobs on the CPU or a
  GPU.
- **Everything a local `neuromz` does with a model works remotely, in the same words**: the model
  grammar (the library's `nmz_model_new`), the training options and the library's refusals are the
  program's.
- **Additions are additive.** New fields are optional and unknown fields are ignored, so an older
  client ignores them and an older server sends none; a client checks a capability before relying on
  it and otherwise falls back or names the server and its build, and never sends fields an older
  server would silently ignore.

## Transport and frames

- **A binary protocol of its own over one TCP connection, no HTTP**, as MySQL, TDS or Redis do: one
  connection carries requests, files and subscriptions, and progress is pushed on it. *Why not HTTP
  + JSON* (the interface of early development): heads, chunked bodies, keep-alive rules, request
  smuggling, CORS and a second channel for Server-Sent Events at both ends, and one request at a
  time per connection. The price: `curl` and browsers cannot talk to a server.
- **Port 6769** (`NMZP_DEFAULT_PORT`), N-R-M-Z on a phone keypad. IANA lists it as `adi-gxp-srvprt`
  (ADInstruments GxP Server, 2005), as it lists the alternative 8470 (`cisco-avp`); NeuroMZ is not
  registered, so a machine running that service sets `port` in server.conf and the client profiles,
  and nothing depends on the number.
- **Frames have a 12-byte little-endian header, length first** (§3): four bytes tell how much
  follows, so an oversized frame is refused before it is read; little-endian because every server
  machine is, and PHP reads it with `unpack('V')`.
- **Anything unknown closes the connection** (a frame type, a flag other than `MORE`, a reserved
  bit), so an older peer never misreads a newer one: new behaviour comes with a capability.
- **Several requests at once, answered in any order** (§7.3): each runs in its own server thread, so
  a quick `health` is not stuck behind a long `test`, and frames of different requests interleave.
  `max_inflight` (WELCOME) bounds one connection's work; one more is `too_many_requests`, not a
  broken connection.

## Payloads

- **A documented MessagePack subset, not a TLV of our own** (§4). Both are easy in pure PHP, but
  MessagePack exists everywhere (pure-PHP libraries, the PECL extension a C extension could use,
  Python, JavaScript, Go, Java), so tools and third-party clients come free, and the vectors were
  checked against an independent implementation (msgpack-python agreed byte for byte).
- **The subset**: no extension types (not even the timestamp), `str` map keys, ints within PHP's
  signed 64 bits. MessagePack numbers are big-endian, the frame header little-endian; a payload is
  opaque to the framing, so the two orders never meet in one field.
- **A canonical form** (§4.3) makes the vectors deterministic and lets implementations compare
  bytes; readers accept any form of the subset.
- **Large arrays of numbers are raw little-endian float32 in a `bin`** (§4.4): 4 bytes and no
  conversion per number instead of a 9-byte float, and PHP passes it on as a string (a file, a
  response, a JavaScript `Float32Array`) or reads it with `unpack('g*')`. Fields carry their shape;
  small inputs may still be arrays of numbers.
- **Times are int seconds since 1970 UTC** (`new DateTime('@' . $t)`), simpler than RFC 3339 strings
  in a typed encoding; **a non-finite number is nil**.
- **A payload holds at most 262 144 values, 32 levels deep** (§4.2), because a decoded value costs
  memory out of proportion to its bytes: a 4 MiB frame of tiny integers could otherwise cost
  hundreds of MiB. Counts are checked against the bytes left before allocating, and duplicate keys
  are found with a hash set in large maps. The limits are the protocol's, so every client knows
  them.
- **Answers are maps, with lists inside them**, so fields can be added; **samples count from 0**.

## Handshake and versions

- **The server speaks first** (§5), as MySQL's does: a client learns at once whether it reached a
  NeuroMZ server, its version and the nonce, and a client of the wrong version fails at once and
  says why.
- **Greeting and hello start with a fixed magic and version** (§5.1): the magic `NMZP\r\n\x1a\n`
  shows mangled line ends and DOS end-of-file bytes (the PNG trick), and a later major may change
  everything after it, even the payload encoding, and still be refused cleanly.
- **The client picks within the server's range** (§5.4), else `unsupported_version` with that range;
  an HTTP client gets an ERROR saying the server does not speak HTTP, and a client that meets a peer
  that never greets says so.
- **An unauthenticated peer learns only the greeting**: the version, never the build.
- **This is protocol 1** (major 1; minor 2 since 1.2.0, `"1.2"`): the HTTP interface of early
  development was a stage, never a protocol version.
- **The major is the protocol's number; features are capabilities** (§16.1), announced in the
  greeting and `server.capabilities`; a server without one answers a clear error
  (`unknown_operation`, `invalid_argument`). The minor counts the additive releases of the major
  (1.0 with NeuroMZ 2.0, 1.1 with 2.1, 1.2 with 2.2) and gates nothing, because a second way to announce features
  is one more thing for two peers to disagree on; two peers speak the smaller minor (§5.4), and
  WELCOME, `health`, `server.info` and `server.capabilities` say that version, so a program shows
  the version it actually speaks (until 1.1.0 the minor stayed 0 and a 2.1 pair said "1.0").
- **An answer of a new shape is a new operation, not a flag**, so an older server says
  `unknown_operation` rather than answering in an unexpected shape.
- **Sizes past 2^31-1 need both sides' word** (§4.5, 1.3.0): the wire's ints were always 64-bit, but
  programs before 2.3 cut some sizes of data (dimensions, rows, element and parameter counts) to 32
  bits, and a value past 2^32 cut that way looks like a small, valid one. So the server announces
  `wide-sizes` and the client answers with HELLO's `wide_sizes` (the server must know too, since it
  sends such sizes in answers and events); the minor stays out of it, as it gates nothing. The newer
  side refuses the one request that would carry such a size to a peer that did not say it, with
  `payload_too_large`, a code every 2.x knows and shows with its message (naming what the peer lacks:
  "the server does not have the capability wide-sizes", "the client's HELLO did not say wide_sizes"),
  rather than a new code an older client would only know by its range. Byte sizes of streams and
  files were 64-bit everywhere already and need no word.

## Authentication

- **Tokens: an HMAC-SHA256 challenge and response keyed by the token's SHA-256** (§6.1). The server
  stores only that hash (`sha256:` lines), which is exactly the key, so the token never travels; a
  key id lets it find the entry without trying every key; both sides prove the key, so the client
  knows it reached its server; proofs are compared in constant time, and an unknown key id and a
  wrong proof get one answer.
- **The limits are written down** (§6.4): the tokens file is token-equivalent, a recorded handshake
  allows offline guessing of weak tokens (generated ones have 192 random bits), and nothing after
  the handshake is protected. A client with a token refuses a server offering no authentication
  unless told otherwise, so the challenge cannot be stripped to impersonate the server.
- **Permissions are `read`, `train`, `admin`**; a server may run with `auth` `none`, every client
  `anonymous`.
- **Passwords use SCRAM-SHA-256's construction with our own framing** (§5.5, §6.2): the client needs
  the salt before it can prove anything, and the greeting comes before it names the user, hence the
  extra CHALLENGE and PROOF frames. The server keeps StoredKey and ServerKey, so its file logs no
  one in (a password hash or derived key would be password-equivalent); the password never travels;
  the server proves itself; and the client runs PBKDF2, so a login flood costs the server HMACs, not
  600 000 iterations each. SCRAM's text format is left out because typed maps exist and one framing
  is enough. Setting a password sends the client-computed verifier.
- **The client accepts 4 096 to 10 000 000 iterations**, or an attacker on the path could ask for
  one and make a recorded login cheap to guess; the reference server asks 600 000 (OWASP 2023).
- **Unknown names look like known ones** (§6.3): a stable salt (an HMAC of the name under a server
  secret, the same across attempts and restarts) and a check on the same code path against a key
  with no preimage, refused in a wrong password's words.
- **Locks count names that do not exist**, per name and per address, and answer `too_many_failures`
  (109, `retry_after_s`) before any check, so a lock reveals nothing and stops guessing at once; its
  own code, because the client should wait rather than ask for another password.
- **TLS later, with the door open** (§16.2): TLS is a large dependency and, without HTTP, a reverse
  proxy cannot add it. A STARTTLS frame type (`0x04`) is reserved for MySQL's way: TLS on the same
  connection, the handshake restarted inside it, proofs that could bind the channel. Until then: a
  trusted network, an SSH tunnel or a VPN.

## Requests, errors and events

- **Operations have dotted names** (`models.create`, `jobs.train`) and the program's arguments, so
  semantics, save policy, limits and messages are a local run's.
- **One ERROR frame** (§11): a code for programs (and a future extension's exception classes), a
  name for people and logs (`invalid_name`, `queue_full`, …), the library's own message where it
  refused. Stable codes in ranges (1xx connection, 2xx request, 3xx permission, 4xx state, 5xx
  server) let a client handle an unknown code; a connection error has request id 0 and is followed
  by the close, so it is never taken for a refused request; an error about a job names it
  (`details.job`).
- **Progress is pushed on the same connection** (§9): a subscription is a request answered by
  events, the numbered ones kept with the job so a late or reconnecting client asks for those
  `after` its last, live `batch` events at most four a second, and `end` always last, so a client
  never guesses. Unsubscribing is ABORT; a quiet subscription gets a PING every 30 s, to find a dead
  client and keep NAT tables warm.
- **Traces are the library's JSON lines** carried as a byte stream, read as they are.
- **Every list comes in pages** (§7.5) of at most 1 000, because a few thousand jobs held more
  values than a payload may; a cursor is the last item's key, so pages stay consistent while items
  are added (`paging`).
- **A predict request is limited by the frames** (`max_frame` in, `max_frame_out` out), and clients
  split rows by them: a fixed count fails wide models (with 4 000 inputs, 262 rows fill 4 MiB).
- **A request or answer larger than a frame is a stream of its map (1.1, §8.3)**, not a new
  encoding: the server checks the head (op, permission, size, memory) before the first byte and then
  decodes the map with the payload's usual limits, so every operation takes any size at once and a
  server that does not announce `large-messages` sees nothing new. The two alternatives were worse:
  per-operation pieces (a text in chunks, rows in parts) would have had to be designed and tested for
  each operation, and a larger `max_frame` would hold every connection's reader for the whole message
  and make every frame's limit that large. Values that grow with the input also travel compactly:
  ids as `bin (i32)` (a view's target as classes instead of one-hot rows: 4 bytes a position instead
  of 4 × the vocabulary), numbers as `bin (f32)` or `bin (f64)`.

## Connections that fail

- **A heartbeat** (§10): the server answers a PING within `heartbeat_s` whatever it does (its
  connection reader does no work), so a waiting client pings after 2 s of silence and calls the
  connection lost after 10 s without any frame; without it a dead link looks like a slow server for
  minutes. The library swallows only answers to its own (`nmzp heartbeat`), and with it on a client
  can wait for a job's events as long as the job takes.
- **TCP keepalive under it** (10 s, then every 5 s, 3 probes; in `sock.c`) finds a dead peer when
  neither side sends; Windows takes the count (`TCP_KEEPCNT`) only from 10 1703 on (older: 10).
- **Jobs outlive connections** and errors name their job, so a client can ask after a drop.
- **A failed connect says why**: the socket's own error, or no answer within the client's own 10 s
  connect timeout (`connect_timeout_ms`), with what to check, because `errno` after a non-blocking
  connect only says "in progress". On Windows the failure shows in `select`'s exception set and the
  reason in `SO_ERROR`, since a successful `select` leaves `WSAGetLastError()` at 0.
- **A lost link is noticed while sending**: an upload into a dead link blocks until the system gives
  up (1,088 s measured), so the client sets `SO_SNDTIMEO` (`send_stall_ms`, 10 s) and calls a send
  without progress a lost connection. Nothing on the wire changes.

## Uploads and downloads

- **Files are DATA frames with an END carrying size and SHA-256** (§8): no frame holds a whole file,
  the receiver checks what arrived (`integrity_error`), and an upload announces its size so a too
  large one is refused before a byte is sent. Downloads, traces, outputs and generation streams
  share the shape; ABORT stops either direction.
- **Uploads resume from what the server received** (`upload-resume`, §8.1): the server writes a
  resumable upload to a file as bytes arrive, so a lost link loses nothing that arrived, even before
  the server notices; a resumed upload takes over from a still-open connection, so the client need
  not wait for the old one to time out; the whole file is checked at the end, and the bytes are kept
  24 hours. An older server ignores `resume` and takes the upload whole.
- **Compressed uploads are one zstd frame per stream, with offsets and SHA-256 of the original
  bytes** (`upload-zstd`, §8.1), because zstd makes windowed time-series shards 82–88% smaller:
  - decoded bytes are kept as they arrive, so a resume after a lost link compresses the rest as a
    new frame, or sends it plain; offsets in compressed bytes would tie a resume to one compressor's
    output;
  - the dataset, dedup, hash caches and parsed copies are keyed on what the file is, not how it
    travelled;
  - the server stops decoding at the announced size (a 256 MiB bomb in 30 KiB writes nothing past
    it) and bounds the window (`upload_zstd_window_mb`, 128), so each upload in progress holds at
    most that, or its file's size;
  - window 2^27 (128 MiB) with long-distance matching, as `zstd --long=27`; level 9 by default
    (`compress_level`): on measured CSVs and `.nmzd` files it is within 2–4 points of level 19 (e.g.
    13.8% vs 12.1% of the size) at a tenth of its time (0.27 s vs 4.51 s), and its 30–40 MB/s keep
    ahead of most links.
- **Downloads resume** (`download-resume`): a download takes `offset` and its head gives the whole
  file's size and SHA-256, so after a cut a client fetches the rest and checks the whole.

## Projects, roles and settings

- **Every request names its project** (§6.5), defaulting to the session's: one connection works in
  several, and a stateful "use project" would hide where a request acts.
- **Another's project is `not_found`, never `forbidden`**, so its existence is not told.
- **Roles (reader, trainer, owner) are per project, capped by the session's scope**, so a read token
  stays read-only in its owner's projects. A tokens-only server has the one project `"default"`;
  both kinds of server are valid and told apart by `auth_methods` and the `users` and `projects`
  capabilities.
- **Settings are inherited from system to user to project and only ever tightened** (§12.9), so an
  administrator's limit stays a limit: smaller numbers (0, unlimited, is the loosest), a superset of
  retention conditions; a project's chain runs through its owner, a request obeys the stricter of
  project and acting user, and `settings.show` says where each value comes from.
- **`server.info` says what concerns the caller** (its `role` in a project and `usage`), not every
  limit of the server.

## Models

- **Names are file-name safe everywhere**; `@` never appears in one, so a version's `MODEL@LABEL`
  cannot clash.
- **Where a trained model goes is the request's choice within the server's policy** (§14).
- **A download may leave the optimizer state out, stripped by the server**: less over the wire
  (Adam's moments are twice the weights), the same bytes as a local `save --no-optimizer`; an older
  server ignores it and the client strips the file. A slim download does not count as a download for
  retention, so `downloaded` never deletes the only training state.
- **A model is described from its structure, never downloaded for it** (`model-structure`): a whole
  GPT-2 small is 476 MiB (228 s on a LAN), its structure 1.1 MiB. `models.parameters` sends the
  values a view prints in a binary layout, so they stay float32 bytes; both stream like downloads,
  and only `save` downloads a model.
- **The same file is not uploaded twice** (`model-dedupe`): a model carries the SHA-256 of the
  uploaded file it is, and a client uploads only when its file's hash differs, or every command on a
  local file would make a new version. No new operation: the describe a client sends anyway answers
  it, as content hashes already do for datasets.
- **A model names the job that wrote it.**
- **Step, gradient check, settings and new weights work on the server** (`model-ops`), so a server's
  model can be followed one step at a time:
  - a step changes the current version in place: a version per step would bury the history under
    thousands of near-identical versions, and the optimizer state in the file lets the next step
    continue;
  - `models.set` keeps the version (same weights), `models.reinit` makes a new one, as training
    would;
  - all three are `conflict` while a training job of the model waits or runs (it would overwrite or
    half-read the change) and hold the model for the request, so changes do not race;
  - `compare` needs no operation: it is `models.trace` with `last_only` on each model, and the
    program computes the rest as it does locally.
- **Saved versions are read-only models named `MODEL@LABEL`** (`model-versions`), so each stage of a
  staged plan stays usable while the next trains: every reading operation takes them unchanged, they
  never wait in their model's queue, and read-only keeps them what their label says.
- **A model is deleted with its versions** (`model-delete`), since left behind they fill a quota no
  one sees; `latest` undoes the last training without a download and an upload, the reply names
  everything deleted, and nothing a job uses is deleted (`conflict`).
- **A model is renamed with its versions** (`model-rename`) for the same reason: a stage's
  `NAME@stage1` keeps meaning a stage of that model. Renaming takes `save` as creating does, so a
  model made for a client (a random name, kept until downloaded) can become a named model of the
  server's store without a download and an upload.

## Generation

- **Character and BPE models generate** (`generate-2`), with nucleus sampling, stop texts, a
  repetition penalty and an end text (§12.5); the program does not send these to a server without
  the capability, which would ignore them.
- **One text can stream as it is produced** (`generate-stream`) in a download's framing, so every
  client that downloads can stream and ABORT stops generation.
- **A text model carries its generation settings** (`generate-settings`): length, temperature and
  end text are part of the model, so every client generates the same way, and a request's fields are
  for that request. There is no default length, because an invented one (300 characters) hid a
  missing setting; the end text is stopped at and not returned, so a conversation format
  (`_agent_done_`) needs no client logic.

## Datasets

- **Datasets are uploaded once, or registered from the server's disk.**
- **Datasets are parsed once, and may travel in binary** (§13.8): re-parsing dominated small jobs
  (2.4 s of a 3 s call re-read 70 MB of CSV; training took 0.03 s), so a server keeps a parsed copy
  of each CSV by content hash, and a client may send `.nmzd`, the table a CSV becomes (the program's
  `pack`). It is not compressed: the CSV text was only 2–3 times larger, and the cost was parsing.
- **`.nmzd` version 2 adds float64 columns** (`nmzd-f64`), because float32 loses the last digits of
  a raw price such as 2650.123 before a window is scaled from it; such a server keeps inexact CSV
  columns in double and scales windows from them, and the program checks the capability before
  uploading (an older server says ".nmzd version 2 (this library reads 1)").
- **Columns are chosen by name** (§12.3), so one file serves many experiments without copies; the
  grammar reads like the program's `--inputs`, and the default split is unchanged.
- **Windows are cut on the server**: a 500-row window per CSV row repeats each bar about 60 times
  (4.8 GB instead of about 80 MB). Common per-window scalings are named so the server applies them,
  and a `series` column keeps windows inside one symbol; `data-windows-2` adds the library's further
  scaling options.
- **Windows are cut per batch from one copy of the series**, so `max_dataset_memory_mb` bounds the
  series, not the windows; `val-window-rows` names the validation set's window ends.
- **A text model trains on a CSV of input and output rows** (`text-rows`), named by `inputs` and
  `targets` like a table's columns.
- **Several validation datasets are joined on the server** (`train-validations`), each read on its
  own so windows never cross files; the uploads and their hashes stay reusable, where joining CSV
  text would need one upload per combination.
- **Datasets are derived, never changed** (`datasets-derive`): changing one in place would break
  what its hash promised a queued job, a resume and a cached parse; a derived dataset gets a new
  name and hash from a small upload of the new columns.
- **Duplicates are found by content** (`datasets.list` by `sha256`), as models by their upload hash.

## Jobs

- **Inference is synchronous; training, predicting over a dataset and importance are jobs** (§12.4),
  sharing the queue, limits and devices: a million rows at one request each (0.21 s) is too slow, so
  the job runs where the model and its GPU are and its rows download like a file.
- **One run can span several datasets**, with one schedule, validation and patience, instead of a
  call per file and epoch (66 for monthly files); `train-curriculum` keeps the listed order for
  early epochs, and the result says whether patience ended the run.
- **Jobs outlive the server**: after a restart a running job is `interrupted` and requeued by itself
  only if its model and datasets are unchanged (so the result is what it would have been), else left
  for `jobs.retry`; a stop writes nothing, for the same reason.
- **States keep their names** (`queued`, `succeeded`), because renaming breaks every client for
  nothing; an older client shows a newer state as a word.
- **Progress counts in a unit** (batches, rows or passes), and a batch adds up its jobs'
  mini-batches.
- **Setup is a visible phase** (`job-preparing`): reading the model and data (2 s of CSV, 191 s for
  66 files on a first run) hid behind `0/?` while the GPU clock ran, so `preparing` comes before
  `running` and the GPU budget starts at `running`.
- **Jobs on one model queue in submission order** (`model-queue`), readers too, so dependent jobs (a
  curriculum and its next step, a predict after training) can be submitted together; the server
  schedules other models around them and holds the model for the whole queue, so it cannot be
  deleted or replaced in a gap. A failed or cancelled job cancels its model's later jobs, which
  counted on it.
- **A batch is accepted whole** (`queue-hold`): its jobs past the queue's limits are `held` and join
  in order as places free, so a sweep (20 jobs against a per-user queue of 16) is not fed by hand;
  `max_held` bounds the held jobs, and otherwise a held job behaves like a waiting one.
- **Holding is not a way around the limits** (`hold-limits`): a user's held jobs are limited and
  count outside a batch, and `batches.create` can reserve room for a whole sweep first (a batch is
  submitted job by job), so a client never starts half a sweep it cannot finish.
- **Waiting jobs can be paused, resumed and moved** (`job-queue`), for a plan's next stage while one
  looks at the last result; the order is a number of its own, so ids and creation order never
  change, and a running job is cancelled, not paused, keeping its model's last saved state.
- **Finished jobs and batches can be deleted** (`jobs-delete`), so a project can be left as found;
  the permission is cancel's, unfinished ones are `conflict`, and deleting aborts nothing.
- **Jobs carry at most 4 tags** (`job-tags`) to group experiments across models and batches without
  a batch's queue semantics; few and plain names keep the list readable and the filter exact.
- **The epoch events are the job's history** (`job-metrics`), returned by `jobs.status`, so a curve
  is one request; `val_auc` rides on them because accuracy at 0.5 hides ranking quality on
  unbalanced targets; a checkpoint is a saved version with a fixed label, so everything that reads a
  model reads it.
- **Training jobs report collapse** (`job-warnings`): dead relu units or a constant output look like
  any run in the losses for hours, so the checks ride on the epoch event that finds them (an older
  client sees nothing new) as a code with numbers each client can word.
- **Importance groups may overlap and the result splits by target** (`importance-outputs`): each
  group is permuted on its own pass, and per-target loss terms that add up to the loss show which
  output a group matters for.
- **Importance can be cut short** (`importance-partial`): a repeat is the complete unit, so a cancel
  keeps the finished repeats; `sample` bounds the cost without taking only the start of the data,
  and a per-target interval shows which increases are noise.

## The server's resources

- **The GPU is given back when idle**, as Ollama does, because a kept CUDA context, cuBLAS handles
  and buffers hold hundreds of MiB of a shared card: idle release after 5 minutes by default,
  `keep_alive` for a series of jobs, `server.release` at once, and `holding` reports it (and why it
  was released) without starting the device.
- **Per-thread GPU state is visible**, because a thread per request once kept about 8 MiB per
  finished thread on Windows until epochs ran 28 times slower, unseen on the wire.
- **The CPU code a server runs is visible**, because results differ between the library's reference
  loops (bit-identical to earlier releases) and its fast kernels (deterministic, within tolerances).
- **The request chooses the GPU code** (`gpu-driver`): native kernels with cuBLAS or cuDNN for
  convolutions (2–4× faster on large ones, a little slower on tiny ones); without cuDNN the server
  runs native code for `cudnn` (the same result within float rounding), so the choice never fails a
  request.
- **A server may keep models loaded** (`model-cache`): the cache is the server's business, so a
  request cannot ask for it or around it; answers say hit or miss and the load time, so a slow first
  answer is told from a slow model, and cache counts carry no names, since the cache spans projects.
  It never answers from a copy older than the model's last write or one the caller may not read.
- **Every component says its build** (`build-id`, "SHA DATE", `unknown` for a tree that is not its
  own checkout), so a client warning about a missing capability names the build it talks to without
  an extra call.
- **Storage is kept like a database server's** (`storage`): nothing a user made goes away by itself
  (retention policies exist, every default keeps), so each user watches their own usage against a
  `quota_mb`.

## The C library (`nmzp`)

- **One C implementation of the wire format**, here, shared by the server and the program.
- **JSON only for what is JSON**, apart from the wire (`nmzp_json.h`): trace lines, and the server's
  metadata files that people read.
- **Every choice works in pure PHP** — `pack`/`unpack` widths, 64-bit signed ints, string-keyed
  maps, `hash`/`hash_hmac('sha256')`, `random_bytes`, `stream_socket_client` and `stream_select` —
  so no extension is needed, and PROTOCOL.md and the vectors suffice to build `neuromz-php`.
- **PBKDF2, HMAC and SHA-256 are its own**, checked against RFC 7914 and RFC 6070 vectors.
- **zstd 1.5.7 is vendored** (`third_party/zstd`, BSD, provenance in `VENDORED.md`): nothing to
  install, the same C on every platform (`ZSTD_DISABLE_ASM`), its own warning flags so `-Werror` and
  `/W4 /WX` never meet it, included only by `src/zstd_wrap.c`.
- **Warnings are errors only when this is the top-level project** (`NMZP_WERROR`): a warning a newer
  compiler adds (as GCC 12's `-Wrestrict` did) must not stop a build from the pins; `linux-check.sh`
  turns it on, so the checks still see every warning.

## Testing

- **Shared test vectors** (§17), written by the C code and checked in CI against fresh output: every
  encoding boundary, accepted non-canonical forms, refused inputs, every frame type and the
  handshake with test proofs, in typed JSON so no number is lost between languages; another
  implementation passes the same files, and msgpack-python and Python's `hashlib` agreed with them
  when written.
- **The conformance suite, a C program, checks the protocol, not only the operations**: it sends
  what a careless or hostile client would (bad magic, unknown versions, HTTP, wrong tokens, replayed
  proofs, oversized or truncated frames, unknown bits, reused ids, too many requests, wrong hashes,
  disconnects mid-stream) and checks the server answers per the spec and stays up.
- **Fuzzed under sanitizers where bytes come in**: `fuzz_wire` runs mutated frames and payloads
  through the parsers under ASan + UBSan and checks that what decodes re-encodes canonically; the
  server's tests send mutated frames to a live server.

## Versions and repositories

The same rules hold in every NeuroMZ repository (neuromz, neuromz-cli, neuromz-protocol,
neuromz-server).

- **Releases only when the project is ready**, and nothing reaches GitHub (pushes, branches, tags,
  releases, settings) without explicit approval; NeuroMZ 1 keeps its tags (`v1-legacy`, the
  library's `v1.0`).
- **The library, the program and the server share a MAJOR** (2.x), as will any later repository;
  MINOR and PATCH are each one's own. Any 2.x works with any 2.x through capabilities, a missing
  feature giving a clear error, never a crash; a breaking change (a new protocol among them) is
  3.0.0 for all three.
- **neuromz-protocol versions the protocol**: its MAJOR is the handshake's major, which changes only
  when the wire changes incompatibly, and its MINOR is the handshake's minor. `--version` lines name
  the repositories' versions; the wire carries the protocol's version (`1.2`).
- **Version strings end in `-dev` before a release**; since CMake's `project(VERSION)` holds numbers
  only, the full string sits in a variable beside it and a macro in the code, checked to agree (and
  the MAJOR against the protocol's) when configuring.
- **Development happens on a branch named after the next release**, the default branch; `master` is
  the release branch and moves only at a release.
- **Testing is local**: Windows with MSVC (plain, OpenMP, CUDA) and, on Linux, the library's
  `scripts/linux-check.sh`, which builds all four repositories side by side; CI stays for the badge,
  and a change is done when the local checks pass.
- **`linux-check.sh` passes before any push**: GCC and Clang, Release and ASan + UBSan, warnings as
  errors, every suite of every repository (the program's smoke test against the server just built);
  a GPU test that skips without a GPU is no failure, and the script never reads `client.conf`, so no
  check reaches a real server.
- **Repositories pin each other by full commit SHA** in FetchContent and CI's default refs, never a
  tag or branch, so a build is reproducible; local-path options (`-DNMZ_LOCAL_PATH`,
  `-DNMZP_LOCAL_PATH`) and manual CI inputs (`protocol_ref`, `server_ref`) serve cross-repository
  work, and one program CI job builds against the library's development branch to show breakage
  early.
- **A dependency's change moves the dependents' pins in the same piece of work**, built and tested
  against those commits (through the local paths before they are pushed); a commit touching only CI
  or docs needs no new pin, which also ends the protocol–server pin cycle.
- **Platform code stays in each repository's portability layer** (the library's
  `src/platform/platform.c`, the program's `src/platform.c`, the protocol's `src/sock.c` (sockets,
  randomness, sleeping, clocks), the server's `src/plat.c` and `src/service.c`, one helper per test
  suite); everything else is plain C11 with no `#if` on the operating system beyond compiler
  attributes, strict-C11 feature macros and device backends behind the library's op table.
- **Nothing depends on Python** to build, test or run; Python appears only in local experiments, in
  their own virtual environment.

## Not done yet

- TLS; per-model access lists beyond project roles; job types for `step`, `gradcheck` and `compare`;
  the PHP client library; verifying the Windows keepalive probe count on Windows.
