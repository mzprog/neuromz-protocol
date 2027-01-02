# Changelog

All notable changes to the NeuroMZ protocol and its C wire library. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This repository versions the protocol: its MAJOR is the protocol's number
([PROTOCOL §16](PROTOCOL.md#16-versions-and-extensions)).

## 1.3.0 — unreleased (with NeuroMZ 2.3.0)

### Added

- A training job's `result` and its `epoch` events say `measured_in_training`
  (§13.3): a job of one epoch measures its loss and accuracy as it trains,
  with no pass over the training data after it. An older server never sends
  it: its jobs always made that pass.
- `checkpoint-batches` (§12.4): `jobs.train` `checkpoint_batches`, a
  checkpoint every N mini-batches. A checkpoint now holds its job and its
  place with the weights, and a job resumed from it after a stop ends as
  the run that never stopped; a job whose result was saved before the stop
  ends with it, without training again.
- `plan-pause-failed` (§12.4): a training job that fails while training
  jobs of its model wait after it is paused with the failure as its reason
  (`waiting`: `paused: it failed (CODE): MESSAGE`); `jobs.resume` runs it
  again, `jobs.cancel` cancels it and the jobs after it.
- `.nmzd` version 3 (§13.8): version 2 with 64-bit column counts, string and
  section lengths and line numbers, written only when a size needs it (more
  than 2^31-1 rows or columns, a line past it, a string or section of 4 GiB
  or more); every other table is version 1 or 2 as before, and a server that
  reads only those refuses version 3 with its library's words.
- `wide-sizes` (§4.5): sizes of data past 2^31-1 (a dimension, a count of
  rows, elements or parameters, an index) go only between peers that both
  read them whole. A server announces the capability; a client that reads
  them says `"wide_sizes": true` in its HELLO (§5.2). To a peer that did
  not say it (a program before 2.3 cuts such a size to 32 bits, and one
  past 2^32 comes out as a small number that looks right), the newer side
  refuses that one request with `payload_too_large`, saying what the other
  side lacks by name ("the server does not have the capability
  wide-sizes", "the client's HELLO did not say wide_sizes"; round 5c's
  text named a version, 2.3 or later, which read wrongly against a
  2.3.0-dev peer); everything within 32 bits works as before, and
  older peers ignore the capability and the key. Byte sizes of streams and
  files were 64-bit already and are not affected. The handshake's minor
  gates nothing (§5.4) and does not change for it.
- The C client sends `wide_sizes` to a server with the capability
  (`nmzp_client.wide_sizes_in`, 1 by default; a program that still cuts
  sizes clears it), says whether the server has it
  (`nmzp_client.wide_sizes`), and checks a size before a request carries
  it: `nmzp_client_size_fits` (0 with `payload_too_large` and the message
  for a server without it); `NMZP_NARROW_MAX` is 2^31-1. The new fields
  are at the end of `nmzp_client`. nmz-conformance checks a server that
  announces `wide-sizes` (and skips one that does not): the capability in
  `server.capabilities`, a HELLO with and without the key, and a shape
  past 2^31 and past 2^32 refused as the shape it is, not cut to [1, 2].
- `models.parameters` and `models.survival` (§4.5): 64-bit sizes and `"wide": true` only when one does not fit 32 bits.
- `no-fixed-limits` (§1, round 5c): names, tags and a HELLO's `client` and
  `version` have no fixed length, and tags, validation datasets and an
  import's files no fixed number (they were names of 1-64 characters, a
  version's label of 24, 4 tags of 24, 1-64 validations, 1-16 files, 64
  and 32 bytes). A name that becomes a file name on the server is bounded
  by its file system's limit for a file name, and a longer one is
  `invalid_name` with a message saying how long it is and how long it may
  be. A client facing a server without the capability keeps to the old
  bounds itself, before it sends, saying what the server lacks ("the
  server does not have the capability no-fixed-limits"; it named a
  version). `checkpoint_every`, `checkpoint_minutes` (100000), `sample` and
  `sample_length` (4000), importance `repeats` (1000), `models.test`
  `batch` (1000000) and the server's 100000 samples of `models.predict`
  are gone too (a server of 1.2 still refuses past them with its own
  message). `nmzp_name_valid` checks a name of any length (it refused one
  past 64 characters). nmz-conformance checks a server that announces it:
  100 tags of 300 characters and an `as` of 100, 200 validation datasets,
  an import of 40 files, a model's name of 200 characters, and one of 300
  refused as longer than a file name takes.
- §4.5: `jobs.list` to a client without `wide_sizes` lists every job; one
  with a size past 2^31-1 is listed without that size (the whole list was
  refused). `jobs.retry` checks the job as the retry makes it, so a retry
  that fits is no longer refused for the run before it (server fixes).
- (round 5d) More bounds of 1.2 gone with `no-fixed-limits`: a list's page
  limit is the server's own (§7.5: 1 000 unless its admin sets a larger one,
  never less, as clients of 1.2 ask for 1 000 in one request; the reference
  server's `[limits] max_page`), and a job's `datasets` (10000),
  `batches.create` `jobs` (100000), an import path's depth (4), the images
  of an `images.missing` or `images.upload` (10 000 and 256 MiB a call), a
  diffusion model's `count` (1024), the stop texts of a generation (16),
  `repetition_penalty` (100), a diffusion `guidance` (100) and an image
  model's `noise` (255) have no fixed bound (any finite value). A job keeps the newest 10 sample texts, or as many as
  its server keeps, and a batch's announced room lasts 10 minutes, or as
  long as its server keeps it. A server of 1.2, or a 2.3.0-dev one, still
  refuses past the old bounds with its own message.
- (round 5d) The C library's client keeps every text whole: `nmzp_client`'s
  `token`, `login`, `password`, `user`, `default_project`, `client_name` and
  `client_version` are malloc'd (`nmzp_client_program(c, name, version)`
  sets the last two; they were 64 and 32 bytes, the user and the project
  cut at 64), so the HELLO sends the program's name and version whole.
  `nmzp_error`'s job id is whole too (`job_id`, read with
  `nmzp_error_job`; it was `job[32]`) and its `retry_after_s` is an
  `int64_t` (a `long`, 32-bit on Windows). `nmzp_recv`, `nmzp_send_some`
  and `nmzp_read_fn` return an `int64_t` (they returned a `long`). To a
  server without `no-fixed-limits` a password login with a user name of
  more than 64 characters is refused before the password is sent
  (`bad_request`, naming the capability), as a 1.2 server refuses it.
  Kept: `name[40]` (an error's word, §11) and `host[256]` (a DNS name).
- (round 5d) The C library's PBKDF2 and password-proof functions
  (`nmzp_pbkdf2_sha256`, `nmzp_pw_keys`, `nmzp_pw_proof`,
  `nmzp_pw_server_proof`, `nmzp_pw_check`) take the iterations as a
  `uint32_t`, the u32 they are on the wire (§5.5); they were an
  `unsigned long`. A caller that passes an `unsigned long` of a valid
  count gets the same keys.

- (round 5e) Capabilities `split-on-demand`, `datasets-delete-many`,
  `delete-preview`, `weights-only-versions` and `payload-limits`:
  - a plan's parts cut when their stage runs, and the plan's and the jobs'
    `parts` (§12.4);
  - `datasets.delete` `names` (patterns) and `models`, `datasets.truncate`,
    and a dataset's `models`, `part_of` and `parts` (§12.3, §13.2);
  - `dry_run`, `listed`, `freed` and `kept` of the deletes (§12.2);
  - weights-only versions: a model's `weights_only`, a job's
    `optimizer_state` and `notes`, the `note` event (§12.2, §9);
  - HELLO's and WELCOME's `max_values` and `max_depth`: payloads past
    262 144 values or depth 32 when both sides say so (§4.2).
- (round 5e) `limits.max_page`, `max_payload_values` and `max_payload_depth`
  in `server.info` and `server.capabilities`, and `server.info`'s `storage`
  (§12.1).
- (round 5e) The C library: `nmzp_decode_ex` (a reader's own value count and
  depth, 0 = none), `nmzp_payload_within`, `nmzp_client_set_limits` and
  `nmzp_client_limits_out`. The writer nests past 32. A client refuses a
  request past the server's limits itself (`too_large`), and reads answers
  within its own.

- (round 6a) Capability `split-messages`: HELLO's and WELCOME's `split`; a
  message past the other side's limits (a frame, `max_values`) goes split
  and is joined, both ways: requests, answers, the heads of downloads and
  subscriptions, and events; bounded by memory and `max_depth` only (§8.4).
  The C library: `nmzp_needs_split`, `nmzp_send_split`,
  `nmzp_decode_joined`, `nmzp_decoded_cost`, `nmzp_memory_available`, and
  the client's `split_in` (default 1) and `split`.
- (round 6a) Capabilities `tokenize` (`models.tokenize`), `vocab-review`
  (`models.vocab`, `models.vocab_remove`), `model-summary` (a model's
  `kind` and `context`), `batch-pause` (`batches.pause`, `batches.resume`,
  a batch's `paused`, plan items' `version`), `project-info` (a project's
  `usage_detail`, `description`, `last_used`; `projects.set`),
  `val-per-file` (`val_losses`, `val_accuracies`) and `count-options`
  (`models.predict` `top`, `models.test` `confusion_max`, `jobs.train`
  `health_rows`) (§12, §13, §16.1).
- (round 6b) Capability `predict-ids`: `models.predict` takes a text
  model's sequence as `ids` (`bin (i32)`) instead of `text`, for
  step-by-step generation (the prime sent once as text, then the answer's
  `ids` with the chosen unit appended); a text model's answer carries the
  sequence used (`ids`) and every `next` item its `id`, raw `bytes` and
  visible `label`; `special` reads a special token's text in `text` as that
  token; `top` has no bound but the vocabulary. An empty `text` or `ids`
  begins after the model's end of a text (the answer's `ids` is that one id),
  as generation begins from an empty prime; a model with none refuses it in
  a sentence, as it refuses an id outside the vocabulary. Every
  `models.predict` answer carries the stored model's `revision` (an opaque
  str that every write of the model changes), so a client building a text
  step by step sees the model change between two steps (§12.5).
- (round 6d) Capability `collections`, retrieval (§12.11, §13.9): `models.embed`
  (a text's embedding: its model's last hidden state, mean or last pooled, length
  1), collections of texts and their vectors in a project (`collections.create`,
  `.list`, `.describe`, `.sources`, `.items`, `.add`, `.upload` with
  `.upload_offset` — a resumable upload whose `collect` job cuts the file into
  chunks of the model's units and adds them, going on after a restart —
  `.remove`, `.search` (exact below the server's size, through an HNSW index from
  it on, `exact` to ask; exact while the index is built beside the requests, a
  collection's `index_building` true) and `.delete` with `dry_run`), the job type `collect`
  (§13.3; its progress in bytes, chunks and added items, in its object and its live `batch` events; the live
  `batch` events of every job that is not a train's now carry its `done`, `total` and `unit`), `collections` in `storage.usage` and `usage_detail`, and a text model's
  RAG layout in `models.set` (`context_layout`, `context_item`, `context_k`).
  The handshake stays 1.2; a server without it answers the operations
  `unknown_operation`.
- (round 6c) Capability `explore`, the network explorer (§12.2): `models.stages`
  (the model as stages, the groups of neurons a view draws as columns: each
  one's name, layer, source stage, units, source units, links, kernel size,
  bias and activation, read from the model's structure), `models.stage_weights`
  (one slice of a stage's weights and biases: a range of its units and of its
  source units) and `models.stage_values` (one pass over a text, its `ids` or an
  input, and the asked units' Input, Z and A at one position). Only the slice
  asked for travels: a model is never sent whole, and a server reads a weights
  slice from the model's file at its place. A server without the capability
  answers them `unknown_operation`.
- (round 6a) Writers send valid UTF-8 whatever text they are given (§4.2):
  `nmzp_mw_str`, `nmzp_mw_strn`, `nmzp_mw_key` and the JSON writer replace
  each maximal bad subpart with U+FFFD. `nmzp_utf8_unit`, `nmzp_utf8_fix`,
  and `nmzp_decode_repair` (a str that is not UTF-8 repaired, for bytes a
  program kept itself). The JSON parser reads a bad sequence in a string as
  U+FFFD instead of refusing the file.

### Changed

- (round 6a) The client's own error messages are plain sentences (an
  answer "not of its announced size" names no protocol key).
- (round 5e) A list's `limit` above the server's page limit gets a page of
  the page limit with `next` (it was `bad_request`); a server may set a page
  limit below 1000, which a client without `wide_sizes` never sees (§7.5).
- (round 5e) A waiting job's `after` is the waiting job just before it on its
  model, else the one running (it was the running one first) (§13.3).

### Fixed

- (round 6d) §16.1 says a server writes new capabilities after the ones it
  had: clients older than round 5a keep the first 1023 bytes of the list (joined
  by commas), and the reference server had written its newer ones in the
  middle, so a round-4a client lost generate-settings, chat, users and more.
- (round 6d) `models.stage_values`' `pos` is the position read for every model:
  a numeric model's −1 came back as −1 (a text model's was resolved). Each
  item of `values` says its `pos` too (§12.2).

- After a server restart, a job queued after a job that had been stopped
  in the middle (a clean stop) could fail with "model … is being trained
  by job …": it waits for it now (§12.4, a server fix).
- §12.4: a training job that fails or is cancelled cancels the same
  owner's later training jobs on its model; other users' jobs run on the
  model as it is (it cancelled them too, a server fix).
- `models.grow`'s `add` is any int of 1 or more (it was 1 .. 1000): the
  memory the new blocks take is the only bound.

### Changed (the C library: no fixed limits, round 5a)

- `nmzp_error`'s message is text of any length (`char *text`, read with
  `nmzp_error_message`); it was cut at 1,023 bytes. An error starts as
  `{0}`, a call that fills it frees what it held, and `nmzp_error_clear`
  frees it; `nmzp_error_set` and `nmzp_error_say` fill one.
- `nmzp_client` keeps the password, what the server said of itself (its
  name, version, session, permissions, capabilities, login methods) and
  the last error as text of any length; they were cut at 64 to 1,024
  bytes, so a server with many capabilities lost the last of them.
  `nmzp_client_close` keeps them, as before, for connecting again; the
  new `nmzp_client_free` frees them, for a client that is not used any
  more or before `nmzp_client_init` makes it new again. The connection's
  own messages are no longer cut either.
- A JSON number of any length is read (one of 64 characters or more was
  refused), a closing connection's last bytes are read until the peer
  closes or the time is up (not at most 8 MiB), and the conformance
  tool keeps a test's whole reason, takes a password and a cursor of any
  length.
- Kept, as the format: the handshake's 64 KiB, the names of 1..64 bytes
  (until 5c's `no-fixed-limits`), the HELLO's client name (64 bytes) and
  version (32) in `nmzp_client`, the error's code
  word (`name`, §11's words), a job id, the host (a DNS name), the token
  (`nmz_` and 48 hex digits), `NMZP_MAX_VALUES`/the depth of a payload,
  and a list's page of 1..1000.

### Changed (the C library: every size 64-bit, round 5b)

- The payload writer never cuts a length or a count to 32 bits: a str or
  bin longer than 2^32-1 bytes, an array or map of more than 2^32-1
  members (what the format's u32 holds), or a `nmzp_mw_f32`/`f64`/`i32`
  whose byte size overflows makes the payload bad (`nmzp_mw_done` says
  so) instead of writing a header that names fewer bytes than follow.
  `nmzp_mw`'s member counts are `uint64_t` (they were `unsigned long`,
  32-bit on Windows; the same layout on Linux and macOS).
- Byte offsets in decoding errors (MessagePack and JSON) and the size in
  "the request is larger than the server takes" are printed whole past
  4 GiB (they were cast to `unsigned long`).
- An upload of more than 2^63-1 bytes is refused (`payload_too_large`)
  before anything is sent, since END's size is an int.
- Kept, as the format: a frame's length is a u32 (§3; larger messages
  are streams, whose sizes are 64-bit), as are a str's, a bin's, an
  array's and a map's (§4.1). The `long` that `nmzp_read_fn`,
  `nmzp_recv` and `nmzp_send_some` return holds at most a chunk (256 KiB
  and 1 MiB), so it is enough on every platform.

## 1.2.0 — 2026-12-21 (with NeuroMZ 2.2.0)

### Release notes

**New**

- Training plans (`train-plans`): stages, and data too large for one job
  cut into parts by the server, with one learning-rate schedule over all
  of them.
- Gradient accumulation (`train-accumulate`), jobs resumed from their
  checkpoint after a server stop (`train-resume`), a sample after each
  epoch (`train-sample`) and checkpoints by the clock
  (`checkpoint-minutes`).
- Image models: PNG images uploaded by SHA-256 (`image-text`),
  text-to-image models (`diffusion`) and image-output models
  (`image-output`); generation returns PNG files' bytes.
- `models.copy` (`model-copy`), `models.grow` (`model-grow`), `jobs.prune`
  (`jobs-prune`) and `models.test` `batch` (`test-batch`).
- Importance a group at a time, each bce output's accuracy, class labels
  matched by name, a running job's phase, a waiting job's `after`, ABORT
  for `models.generate`, and the C client's `interrupt` flag.

**Changed**

- The handshake's minor is 2: this is protocol 1.2.
- Training always updates the model it trains, as a new version,
  whatever `save` says (`train-updates`); `output_model` trains a copy.
- `models.generate` refuses a `count` above the server's limit at once.
- A generation stream ended by ABORT, or failing after some text, ends
  with its ERROR.

**Upgrading**

- The protocol is 1.2: 2.2 programs and servers say "1.2" to each other,
  "1.1" with a 2.1 program or server and "1.0" with a 2.0 one; what 2.2
  adds is announced as capabilities.
- A training job updates its model whatever `save` says; a client that
  wants a copy sends `output_model`.
- A `models.generate` `count` above the server's
  `[limits] max_generate_count` (64 by default) is `invalid_argument`.

### Every change

#### Changed

- The handshake's minor is 2: this is protocol 1.2 (`NMZP_PROTOCOL` "1.2"),
  and WELCOME, `health`, `server.info` and `server.capabilities` say "1.2"
  between two 2.2 peers. Peers still speak the smaller minor (§5.4): "1.1"
  with a 2.1 program or server, "1.0" with a 2.0 one. The vectors with a
  prefix or a "protocol" key were written again (the minor byte and "1.2",
  nothing else).
- `models.generate`: a `count` above the server's limit is `invalid_argument`
  at once, the message giving the limit (neuromz-server's
  `[limits] max_generate_count`, 64 by default).
- Training always updates the model it trains, as a new version, whatever
  `save` says (capability `train-updates`); `jobs.train` `output_model`
  trains a copy; a job's `from_model` and `model_gone`.
- A generation stream ended by ABORT, or failing after some text, ends with
  its ERROR.

#### Added

- `train-plans`: `jobs.train` `stages` and `split` make a plan of stages
  (data too large for one job cut into parts by the server), with one
  learning-rate schedule over all of them; stage numbers count on.
- `train-accumulate`: gradient accumulation (`--accumulate N`); a result's
  `batch_size` and `accumulate`.
- `train-resume`: a job running when the server stopped resumes from its
  checkpoint; a job's `resumed`.
- `train-sample`: `jobs.train` `sample`; `sample` events; a job's `sample`.
- `test-batch`: `models.test` `batch`.
- `jobs-prune`: `jobs.prune`, finished jobs deleted now.
- `image-text`: image models' data and generation: `images.missing` and
  `images.upload` (a project's PNG images, by SHA-256); a `csv` of
  image,text rows names them `sha256:HEX`; `models.describe` `image`;
  `image` in `models.generate` and `models.generate_stream`; `resize`
  (bool): an image of another size fitted instead of refused.
- `diffusion`: text-to-image models (`--diffusion`): `models.describe`
  `diffusion`; a `csv` of text,image rows, each read with a random step and
  noise drawn from `noise_seed`; `models.test` the mse of the predicted
  noise; `models.generate` `prime`, `steps`, `guidance`, `seed` and `count`
  return `images`, PNG files' bytes (`kind` `images`).
- `image-output`: image-output models (`C:out`, loss `l1`): `noise` (sigma
  on 0..255) and `noise_seed` where their data is read (each image the input
  with new Gaussian noise, the clean image the target); `models.describe`
  `image_output`; `psnr` and `val_psnr` in epoch events and a train job's
  result; `models.test` `psnr` and `input_psnr`; `models.generate` returns
  the image as PNG bytes (`kind` `image`). Without `noise` such a request
  is `invalid_argument` (a `jobs.train` when it is submitted).
- `importance-groups`: importance a group at a time; a running job's
  `partial`; a cancelled job keeps its finished groups.
- `output-accuracy`: `val_output_accuracy` in epoch events, `models.test`
  `output_accuracy`.
- `class-match`: class labels matched by name to the model's classes.
- `jobs.predict` without `targets` ignores the columns that are not
  inputs.
- `job-phases`: a running training job's phase and its progress.
- `checkpoint-minutes`: checkpoints by the clock, also within an epoch.
- A waiting job's `after`: the id of the earlier job on its model.
- `model-copy`: `models.copy`, a model or a saved version as a new model.
- `model-grow`: `models.grow`, Transformer blocks added to a model, its
  outputs unchanged.
- `"window"` in generation answers past the context window; ABORT stops
  `models.generate` at its next step.
- The C client's `interrupt` flag: a signal handler's flag sends ABORT for
  the request being waited for.

## 1.1.0 — 2026-12-13 (with NeuroMZ 2.1.0)

### Release notes

**New**

- Requests and answers of any size as streams (`large-messages`), and a
  server that sends PING while an upload waits on its disk.
- Chat sessions, imports, model renames, saved versions, the views of
  text models made on the server, training settings and generation
  settings stored with a model, and the storage use, each announced as a
  capability.

**Changed**

- No fixed memory limits: the limits give the memory available, and the
  storage quota is the only limit on what is stored.
- `models.reinit` without a seed draws one and returns it.
- The handshake says 1.1 (minor 1): WELCOME, `health`, `server.info` and
  `server.capabilities` give the version both sides speak, 1.1 between
  2.1 peers and 1.0 when either side is 2.0.

**Fixed**

- A `datasets.upload`'s `sha256` is checked without a resume too.

**Upgrading**

- Transformer blocks of width 128 or more written without `heads=` now
  get more heads, one per 64 of the width (256 → 4); the parameter count
  is the same, and stored models keep the heads they were saved with.
- 2.0 programs and servers can still stall on uploads to a busy disk:
  the fix needs both sides at 2.1.
- The protocol is 1.1: 2.0 and 2.1 programs and servers still talk to
  each other, and what 2.1 adds is announced as capabilities.
- One change is not additive: `models.create` refuses `preset`, and
  `server.capabilities` no longer lists presets; a client sends the
  preset's arguments instead.

### Every change

Additive within protocol 1, with one exception: presets (below).

- **Minor 1:** `NMZP_PROTOCOL` is `"1.1"` and the greeting and HELLO carry
  minor 1 (§5.4: the minor counts the additive releases of a major and
  gates nothing; peers speak the smaller minor, so 1.0 peers are
  unchanged). The `"protocol"` of WELCOME, `health`, `server.info` and
  `server.capabilities` is that agreed version; nmz-conformance checks
  `health` against its connection's. The vectors with a prefix or a
  `"protocol"` key were written again (the minor byte and `"1.1"`, nothing
  else).
- **The sanitizer build at `-O1`:** `NMZP_SANITIZE` compiles with `-O1 -g` and
  the frame pointers, as the library does there.
- **`model-rename`:** `models.rename` (`name`, `new_name`, `save`?) gives a
  model and every saved version of it a new name (`NAME@LABEL` becomes
  `NEW@LABEL`), kept where `save` says: a client model renamed with
  `"save": "server"` becomes a model of the server's store. All or
  nothing; `conflict` while a job uses any of them or when a new name is
  taken. nmz-conformance checks it.
- **Requests and answers of any size (capability `large-messages`, §8.3):**
  a request larger than the server's `max_frame` goes as a stream of its
  map: `REQUEST` (MORE) `{"op", "request_size"}`, `DATA` frames, `END`
  `{size, sha256}`; the server checks the operation, the permission, the
  size against its `max_message` and the memory available before the first
  byte. An answer larger than the client's frame comes the same way,
  `RESPONSE` (MORE) `{"response_size"}`, to a client whose HELLO gave its
  own `max_message`. WELCOME gives `max_message` (the largest request) and
  `max_message_out` (the largest answer). Before, a request over the frame
  (4 MiB by default) was refused: a `trace` of a text of more than about
  21 SmolLM tokens, a prediction row of more than a million inputs, a
  generation prime or a `show gates` text of more than 4 MiB. The reference
  client sends and reads them as needed (`max_message_in`, 1 GiB by
  default); a 1.0 server, or one with `max_message_mb = 0`, keeps the
  frame's limit.
- **Compact arrays (§4.4):** `bin (i32)` and `bin (f64)`, little-endian like
  `bin (f32)`. A view's target `t` may give classes instead of one-hot rows,
  `{"shape", "ids": bin (i32)}` (−1: no target at that position; §12.6): a
  SmolLM trace of 132 tokens sent 26.0 MB of one-hot targets, now 528
  bytes. `models.survival` takes its `ids` as `bin (i32)` and answers `h`,
  `c`, `gate_prod` and `x` as `bin (f64)` and `n_keep` as `bin (i32)`, and
  takes texts longer than 100,000 ids (the cap is gone). `models.survival`
  came after 1.0 (capability `trace-views`), so no released client sends
  its old form; a target as `data` (one-hot) is still accepted.

- **The text views for models that read tokens:** `models.attention` and
  `models.gates` take a BPE model's text through its tokenizer and answer
  its length as `tokens` (a character model's stays `characters`); the
  attention patterns are counted over tokens (§12.6). `models.step`,
  `models.gradcheck` and `models.trace` take such a model's `text` too, and
  `models.predict` answers its next token as `{"token", "id", "p"}`.
- **nmz-conformance's XOR model has a fixed seed** (`--seed 6` in its
  `args`): its weights and the order of its samples are the same on every
  server, so the training job's check that XOR converges tests the server's
  training and no longer fails by chance (an unseeded start could end in
  XOR's local minimum). Seed 6 converges after 146 of the default 1000
  epochs with the reference CPU kernels, the fast ones and the GPU.
- **A busy server is not a lost link (§10):** while a frame holds a
  connection's reader (an upload's bytes written to a disk that holds back
  writes, a file checked at END), the server sends PING every second; the
  reference client counts a connection lost only when nothing goes out and
  nothing comes in for 10 s (`send_stall_ms`; 0 now means never), reading
  what arrives while it waits to send (`nmzp_send_some`). Uploads of 1.6 GB
  to a server whose disk held a write for 20 s were given up after 10 s;
  they now finish at the disk's pace. A 1.0 server sends no such PING.
- **A `datasets.upload`'s `sha256` is checked without a resume too:** the
  server checks the stored file against it at END (`integrity_error`
  otherwise), so a file that changed between hashing and sending is refused
  (§8.1).

- **`models.upload` keeps the file as it was sent:** the server checks it as
  it reads it (layout, sizes, checksum) without loading its values, and
  stores those bytes; a file it cannot read is `invalid_argument`, saying
  why. Conformance checks that a file cut short and a file with a changed
  byte are refused and that an uploaded model predicts.

- **`trace-views`:** `models.trace` and `models.step` with `view` answer
  the lines the program's trace and step print, made by the server from
  the program's own sample (`x`, `t`) with the library's views, instead of
  every recorded value as JSON lines (a 256-unit LSTM over 4 characters:
  from 50 MB to the printed lines); `models.survival` answers a
  comparison's numbers for one model. Conformance checks both.
- **No fixed memory limits:** `server.info`'s limits no longer have
  `max_layer_size` and `max_dataset_memory_mb` and give
  `memory_available_mb`; `server.capabilities`' `datasets` gives
  `available_mb` instead of `limit_mb`. A model, training or a dataset that
  does not fit in the memory available is `out_of_memory`, saying what it
  needs and what is available. Conformance checks a model beyond any memory.
- **`model-inspect`:** `models.gates` and `models.attention`, what a
  character text model does over a text or its training data on the
  server (the dataset its job trained on), computed where the model is:
  the answer is the numbers (gate sums and bins, each head's attention by
  kind of position, one head's weights over the first window), never the
  model. Conformance checks both over a text and over the training data.
- **The storage quota is the only limit on what is stored:** an upload
  that does not fit the user's or the project's quota, or the server's
  disk, is `quota_exceeded` before its first byte (the message gives the
  size, the use and what is free); `server.info`'s `limits` no longer have
  `max_upload_mb` and `max_model_mb`, nor the settings `max_upload_mb`.
  `storage.usage` counts every kind and says so: `client_models`,
  `uploads` (not finished), `imports` (kept for an import), `disk_free`,
  and the item kinds `client_model`, `upload`, `import`. A model too big
  for the server's memory (or the GPU's, to train) is `payload_too_large`
  when it is loaded or trained.
- **`model-import`:** `models.import_offset`, `models.import_upload`
  (resumable, by content) and `models.import` (the files at their relative
  paths, imported as the program imports them). Conformance checks a
  resumed file, the refusals and that a failed import keeps its files.
- **`server.info`:** `limits` no longer has `client_model_hours` (the
  reference server keeps every kind by default; a policy says otherwise).
- **`chat`:** `chat.open`, `chat.turn` and `chat.close`. A chat session
  keeps a text model and its attention cache for one connection, so a turn
  encodes only the text after what it shares with the last one; a turn's
  answer streams as `models.generate_stream`'s does, its END adds `reused`
  and `cached`; `prime` may be a bin (a byte-level model's answer need not
  be UTF-8). Sessions end with `chat.close`, the connection, or the server's
  idle time, and a user holds a limited number. `chat.open` takes
  `device` (and `gpu_driver`): a session's model and cache stay on its
  device between turns, and one on the GPU holds the GPU until it ends
  (`holding.sessions`; `server.release` is `conflict` meanwhile).
  `models.set` takes the chat format (`chat_user`, `chat_agent`).
  Conformance checks a session's reuse and its end.
- **`nmzp_call_download_end`:** a download that also returns its END map.
- **`training-settings`:** `models.set` takes `settings`, the training
  settings by name with str values as the program's `set` takes them; a bad
  name or value is `invalid_argument` naming it and changes nothing; the
  reply's `training` lists every setting. Conformance checks it.
- **Presets are the program's, not the server's:** `models.create` refuses
  `preset` (a field, or `--preset` in `args`) with `bad_request`, saying to
  send the preset's arguments; `server.capabilities` no longer lists
  `presets`. A program of NeuroMZ 2.0 that sends `--preset NAME` to a 2.1
  server gets that message.
- **`models.reinit` without `seed`** draws a random seed and returns it
  (it was 42); a client that wants the same weights again sends the seed.
- **`model-dedupe`:** a model's object has `upload_sha256` when its current
  version is an uploaded file, so a client does not upload the same file
  again as a new version.
- **`server.info`:** the caller's `role` in a project (`role_project`, the
  request's optional `project`) and `usage`, the bytes the caller owns.
- **`model-ops`:** `models.step` (one training step, in place: no new
  version), `models.gradcheck`, `models.set` (the training settings, in
  place) and `models.reinit` (a new version); `conflict` while a training
  job of the model waits or runs; `last_only` in `models.trace`.
- **The C client waits for a job's events until its end** when the
  heartbeat is on (`nmzp_call_events`): it gave up after its timeout
  (600 s in the program) while the job waited in the queue. A lost
  connection is still noticed by the heartbeat.
- **`generate-settings`:** a text model's `length`, `temperature` and `end` are stored with it (`models.create`, `models.set`); `models.generate` uses them, a request's fields override them for that request, and a request with no length for a model with none is `invalid_argument` (there is no default length any more; the temperature's default is 0.7); `end` is a str, no longer a bool; `models.create` takes the library's new text-model syntax and answers `line`.
- **`datasets-derive`:** `datasets.derive`, a new CSV dataset with columns added or replaced by name.
- **`job-warnings`:** collapse warnings of training jobs in epoch events and job objects.
- **`hold-limits`:** `batches.create` `jobs`, refused whole when they do not fit; a batch's `expected`; held jobs limited per user.
- **`train-validations`:** `jobs.train` `validations`, several validation datasets joined in order.
- **`model-delete`:** `models.delete` of a model deletes its saved versions too; `latest` goes back to the newest version; the reply names what was deleted.
- **`importance-partial`:** `jobs.importance` `sample`, `targets_ci95`, a cancelled job's finished repeats.
- **`storage`:** `storage.usage`, `datasets.list` `sha256`; nothing deleted by default.
- **`job-metrics`:** `checkpoint_every` (`MODEL@checkpoint`), `val_auc` in epoch events, `jobs.status` `history`.
- **`job-queue`:** `jobs.pause`, `jobs.resume`, `jobs.move`; a waiting job's `order` and `paused`.
- **`model-versions`:** `jobs.train` `as` saves the trained model as the read-only `MODEL@AS` too; reading operations take `NAME@LABEL`.
- **`job-tags`:** `tags` in job requests and objects, `jobs.list` `tag`.
- **`download-resume`:** downloads take `offset`; their head has the whole
  file's `sha256`; a model names the job that made it (`job`).
- **`text-rows`:** a text model trains on a `csv` dataset of input,output
  rows, and builds its vocabulary from one.

## 1.0.0 — 2026-12-02

The first release of the NeuroMZ protocol, protocol 1 (NeuroMZ 1.0 of 2017
had no network protocol): how the `neuromz` program and `neuromz-server`
talk, and the C library both use for it.

- **The wire:** framed messages over one TCP connection (port 6769), with
  payloads in a MessagePack subset, byte streams for uploads and downloads
  (zstd-compressed when both ends agree), pushed events for job progress,
  keep-alive and errors with stable names.
- **Authentication:** an HMAC-SHA256 challenge–response for tokens and
  for passwords (PBKDF2): neither ever crosses the network.
- **Operations:** models, datasets, training and inference jobs, batches,
  projects, users and quotas, with capabilities for additions within
  protocol 1.
- **Checked:** the specification (`PROTOCOL.md`), test vectors, a fuzzer
  and a conformance suite run against the reference server.

The version numbers 1.0.0 and 2.0.0 in the entries below were development
snapshots, withdrawn on 2026-11-28. In those entries "protocol 1" is the
HTTP interface of early development and "protocol 2" the binary protocol,
which was renumbered protocol 1 on 2026-11-28; the entries dated after that
are the development of this release.

### CI — 2026-12-02

- CI's conformance run uses the server at 2216b56 (the library's Linux
  check of the CUDA module); its failure details work under macOS's bash
  3.2; the README badge shows `master`, the release branch.

### A model's structure — 2026-12-01

- **Windows per batch**: windows are cut per batch on the server (`max_dataset_memory_mb`
  bounds the series); `datasets` in `server.capabilities`;
  `window.val_rows` (capability `val-window-rows`).
- **Why the GPU was released**: `holding` has `release_reason` and `released_s` when the GPU
  was released.
- **A model's structure** (capability `model-structure`): `models.download` with
  `"parameters": false` sends a model's structure without its values, and
  `models.parameters` the values of chosen layers (whole, or their first
  N columns), so a client describes and shows a server's model without
  downloading it. `server.capabilities`' `dataset_formats` lists `nmzd`.

### The model cache — 2026-11-30

- **A server may keep models loaded for inference** (capability
  `model-cache`, §12.1, §12.5): inference answers and a generate stream's
  head add `model_cache` (`hit`, `miss`, `off`) and `load_s`;
  `server.capabilities` adds a `model_cache` map (limit, idle minutes,
  models held, MiB, hits, misses). Never a copy older than the model's last
  write, never one the caller may not read.

### Streamed generation, compressed uploads, float64 datasets — 2026-11-30

- **Generation streamed, and its options** (§12.5): `models.generate`
  takes BPE models and `top_p`, `stop` (a list), `repetition_penalty`,
  `end` (capability `generate-2`); `models.generate_stream` sends one text
  as DATA frames while it is generated (capability `generate-stream`).
- **Compressed uploads** (capability `upload-zstd`, §8.1): a
  `datasets.upload` may carry one zstd frame (`"encoding": "zstd"`); sizes,
  offsets and the SHA-256 stay the original bytes', so dedup, caches and
  resume are unchanged. zstd 1.5.7 is vendored under `third_party/zstd`
  (BSD; `VENDORED.md`), built with `ZSTD_DISABLE_ASM` and its own warning
  flags; `nmzp_call_upload_zstd`, `nmzp_zenc_*`, `nmzp_zdec_*` (bounded:
  window and output). Level 9 by default, with a 128 MiB window.
- **`.nmzd` version 2: float64 columns** (capability `nmzd-f64`,
  §13.8): a dtype per column, float32 or float64, so raw prices keep
  their digits until a window is scaled. Version 1 is unchanged.

### Build ids of nested source trees — 2026-11-30

- **The build id of a tree inside another repository**: a source
  tree without its own `.git` was stamped with the enclosing repository's
  commit; its SHA is now `unknown`.

### Build ids, held jobs, the GPU driver; the Windows check — 2026-11-30

- **Build ids** (capability `build-id`): `build`, `library_build`,
  `protocol_build` in `server.info`; `version`, `build`, `library_build` in
  `server.capabilities`, each "SHA DATE". The library has
  `nmzp_build_id()` (stamped at every build by `cmake/build_id.cmake`).
- **A batch is accepted whole** (capability `queue-hold`): a batch's
  job past the queue's limits is `held` (a new job state, its `waiting`
  naming the limit) and joins the queue in order as places free, instead
  of `queue_full`.
- **`gpu_driver`** (capability `gpu-driver`): `native` or `cudnn` in
  operations and jobs that compute; the cuda backend's `gpu_driver`,
  `cudnn`, `cudnn_reason`, `cudnn_convs` in `server.capabilities`.

### Job deletion, preparing, resumable uploads, model queues — 2026-11-29

- **`cpu_kernels` and `cpu_isa`** for the CPU in `server.capabilities`:
  which CPU code the server runs.
- **Jobs on one model queue in order** (capability `model-queue`)
  instead of `conflict`; a failed or cancelled job cancels its model's later
  jobs, naming it.
- **`jobs.delete`, `batches.delete`** (capability `jobs-delete`):
  finished jobs and batches are forgotten; running ones are `conflict`; a
  reader may not.
- **The job state `preparing` and `setup_s`** (capability `job-preparing`): the setup (model and data) is visible, and a GPU budget starts
  after it; predict jobs count rows, importance jobs passes (`unit`).
- **Resumable uploads** (capability `upload-resume`):
  `datasets.upload_offset`, and `resume`, `offset`, `sha256` in
  `datasets.upload`; the server keeps an interrupted upload's bytes for 24
  hours, checked whole against the SHA-256 at the end.
- **The client notices a lost link while sending**: no progress for
  10 s (`send_stall_ms`) is a lost connection, instead of the system's
  retransmission timeout (1,088 s on one lost link).
- **Importance groups may overlap; `seeds`, `repeats`, `targets` and
  `target_base` in the result** (capability `importance-outputs`).
- **Window scalings** (capability `data-windows-2`): `scale_range`,
  `scale_only`, a `scale_targets` mode per target, `rows`.
- **`shuffle_files_from`** (capability `train-curriculum`);
  `early_stopped` and `target_loss` in a training job's result.
- **Corrected**: `models.predict` takes as many samples as fit `max_frame`
  (and their answer `max_frame_out`), not "100 000"; `jobs.list`'s
  `total` counts the jobs its filters let through.
- `nmzp_client.capabilities` holds 1024 bytes (more capabilities).

### The GPU's per-thread states; connecting on Windows — 2026-11-29

- **`thread_states`, `thread_states_busy`, `thread_states_mb`** per GPU in
  `server.capabilities` (§12.1): optional; a number that grows with
  the requests is a leak (the library has fixed one such leak).
- **Fixed on Windows**: a refused connection said "The operation completed
  successfully (error 0)"; the reason now comes from `SO_ERROR` there too
  ("nothing listens on that port"). `test_wire` waits 5 s for the
  refusal, which takes about 2 s on Windows.
- A failed wait for the connection keeps its own error: it was read after
  `getsockopt`, which may change `errno` even when it succeeds (POSIX).

### Datasets in binary, columns, windows, several files, predict and importance jobs, the GPU's release — 2026-11-29

- **`.nmzd`** (§13.8): a binary table (float32 rows, shape, column
  names, CRC); `datasets.upload` takes `format` `"nmzd"`; servers parse a
  CSV once and keep it (capability `datasets-nmzd`).
- **Columns and windows** (§12.3): `inputs` and `targets` (index,
  `A-B`, name, `NAME..NAME`) and `window` (`size`, `stride`, `horizon`,
  `series`, `scale` `minmax`/`zscore`/`last`, `scale_columns`, `scale_ref`,
  `scale_targets`) on `jobs.train`, `jobs.predict`, `jobs.importance` and
  `models.test` (capabilities `data-columns`, `data-windows`).
- **`jobs.train`** takes `datasets` (one run over several),
  `shuffle_files`, `seed`, `normalize_from`, `normalize_groups`, and the
  option `lr_steps` (capability `train-datasets`).
- **`jobs.predict`, `jobs.output`, `jobs.importance`**; the job
  object's `type` and `datasets`.
- **`keep_alive`, `server.release`, `holding`** (§12.1, §12.5;
  capability `gpu-release`).
- **Connecting**: the reason a connection could not be made and
  what to check, `connect_timeout_ms` (10 s) apart from the reply
  timeout, `TCP_KEEPCNT` 3 on Windows where the system takes it.
- Conformance: a part for each; vectors `payload-request-train-datasets`,
  `-predict`, `-importance`.

### Downloads without the optimizer state — 2026-11-29

- **`models.download` and `jobs.model` take `optimizer`** (bool, default
  true; §12.2): false sends the model without its optimizer state,
  and the RESPONSE's `optimizer` says what the file holds. Only a
  download with the state is a whole download for retention.
- **`models.test`'s `confusion` is nil for regression** (§12.5): a
  confusion matrix is for classifiers, where `accuracy` is defined.

### Users, projects, settings, paging, a heartbeat, persistent jobs — 2026-11-29

- **Password logins** (§5.5, §6.2): HELLO with `"auth": "password"`
  and the user, then the new frames CHALLENGE (`0x05`: salt, iterations)
  and PROOF (`0x06`); SCRAM-SHA-256's construction (PBKDF2-HMAC-SHA256,
  ClientKey, StoredKey, ServerKey). The password never travels; the
  server keeps StoredKey and ServerKey. `nmzp_pbkdf2_sha256`,
  `nmzp_pw_keys`, `nmzp_pw_proof`, `nmzp_pw_server_proof`,
  `nmzp_pw_check`; the client logs in with `nmzp_client_login`. PBKDF2 is
  checked against RFC 7914 §11 and RFC 6070's inputs with SHA-256; the
  whole login was checked against an independent implementation.
- **Unknown names and locks** (§6.3): an unknown user gets a fake,
  stable salt; error `too_many_failures` (109) with
  `details.retry_after_s`.
- **Greeting `auth_methods`**; WELCOME's `auth`, `project`,
  `heartbeat_s`.
- **Projects and roles** (§6.5): `"project"` in every request on
  models, datasets, jobs and batches; reader, trainer, owner, capped by
  the session's scope; `projects.*`, `users.*`, `tokens.*` (API tokens,
  drawn by the client: only their SHA-256 travels).
- **Settings** (§12.9): quotas, limits, the GPU budget and retention
  policies, system → user → project, only ever tightened; `settings.show`,
  `settings.set`; error `budget_exceeded` (404).
- **Paging** (§7.5): `limit`, `cursor`, `next`, `total` on every
  list — a `jobs.list` of a few thousand jobs, too many values for one
  payload, is read in pages now.
- **The heartbeat** (§10): the server answers PING within
  `heartbeat_s`; the client pings after 2 s of silence and reports a lost
  connection after 10 s (`ping_ms`, `lost_ms`); TCP keepalive in
  `sock.c` (`nmzp_keepalive`). Errors carry `details.job`;
  `nmzp_error.job` and `.retry_after_s` read them.
- **Persistent jobs and batches** (§12.4, §12.10, §13): the state
  `interrupted`, `jobs.retry`, `attempt`, `done`/`total`; `batches.*`.
- **Retention** (§14): `keep`, `ttl:HOURS`, `downloaded`,
  `delete_after_training`; client models survive restarts.
- Capabilities `paging`, `heartbeat`, `settings`, `retention`,
  `persistent-jobs`, `batches`, `users`, `projects`, `api-tokens`.
- Vectors: the test user's login in `auth.json` (with PBKDF2's vectors) and
  the frames `frame-greeting-users`, `frame-hello-password`,
  `frame-challenge`, `frame-proof`, `frame-welcome-password`; every
  earlier vector is unchanged.
- Conformance: paging, the heartbeat, the password login (with `--user`
  and `--password -` for a known account, `NMZP_PASSWORD`), projects and
  settings, batches and errors naming the job; its raw sessions turn the
  client's heartbeat off. The fuzzer reads CHALLENGE and PROOF frames.

### GCC 12 and Clang warnings, linux-check.sh — 2026-11-28

- **Fixed: undefined behaviour when a connection broke** (`src/client.c`).
  `broken(c, e, c->err)` passed the client's own error text to `set_err`,
  which `snprintf`'d it into `c->err` itself: source and destination
  overlapped (GCC 12 `-Wrestrict`). The text is now copied with an
  overlap-safe, explicitly bounded copy that cuts at a UTF-8 character
  boundary, into `nmzp_error.message` first and then into `c->err`
  (also GCC's `-Wformat-truncation` at the two copies).
- **Warnings are errors only when this is the top-level project**
  (`NMZP_WERROR` defaults to `PROJECT_IS_TOP_LEVEL`): a newer
  compiler's new warning no longer stops the program or the server from
  building from their pins. `linux-check.sh` still builds with
  `-DNMZP_WERROR=ON`.
- **Docs:** shared by every repository: before any push,
  `linux-check.sh` passes on Linux (GCC and Clang, plain and with ASan +
  UBSan, warnings as errors, every suite).
- **Warning fixed in `src/json.c`** (GCC 12 at `-Os`,
  `-Wmaybe-uninitialized`): `parse_number` sets its result on every path.
  No change in behaviour.

### Protocol 1, version 1.0.0-dev, port 6769 — 2026-11-28

- **The binary protocol is protocol 1**: the handshake says major 1,
  minor 0, WELCOME and `health` say `"1.0"`, `min_major` is 1. The
  HTTP stage of early development never counted as a protocol version.
  The test vectors and PROTOCOL §18 carry the new bytes; nothing else on
  the wire changed.
- **This repository versions the protocol**: `1.0.0-dev` (`NMZP_VERSION`;
  CMake's VERSION 1.0.0, checked against `nmzp.h` and against the
  protocol's number), its first release 1.0.0, its development branch
  `1.0.0-dev`.
- **Port 6769** (`NMZP_DEFAULT_PORT`; N-R-M-Z on a phone keypad), instead
  of 8470. IANA lists 6769 for ADInstruments GxP Server.
- Randomness, sleeping and the clock moved from `util.c` to `sock.c`, the
  library's only file with operating-system code.
- The msgpack-python cross-check of the vectors left the repository (no
  NeuroMZ repository depends on Python); testing is local.

### Versions and branches — 2026-11-28

- **Version `2.0.0-dev`** of this repository (`NMZP_VERSION`; CMake's
  `project(VERSION)` 2.0.0 with the full string in `NMZP_VERSION_STRING`
  next to it, checked against `nmzp.h` when configuring). The wire protocol
  is still **2**, its bytes unchanged.
- **Additions within protocol 2 come with capabilities**; the handshake's
  minor stays 0 (PROTOCOL §5.4 and §16).
- The test vectors' greeting and hello carry the version `2.0.0-dev`
  instead of withdrawn version numbers: `frame-greeting` and `frame-hello`
  are 4 bytes longer, and PROTOCOL §18 shows the new bytes.
- The client's message for a peer that sends no greeting names protocol 1
  instead of a withdrawn server version.
- **Development on the branch `2.0.0-dev`**, the default branch; CI runs on
  pushes to it and to `master` and on pull requests; the conformance jobs
  build neuromz-server at a pinned commit.
- **No releases and no version tags** until the project is ready for its
  first release.

### 2.0.0 — development snapshot, 2026-11-27 (withdrawn)

Protocol 2: a binary protocol of its own over TCP. **HTTP is removed
completely** — servers of protocol 2 do not speak HTTP, `openapi.yaml` is
gone, and protocol 1 lives on only in this history (tag `v1.0.0`). Design:
[`docs/DESIGN.md`](docs/DESIGN.md).

#### Added
- **The protocol** ([`PROTOCOL.md`](PROTOCOL.md), byte by byte): one TCP
  connection (port 8470) of length-prefixed frames (`u32 length, u8 type,
  u8 flags, u16 reserved, u32 request id`, little-endian; 12 frame types,
  a `MORE` flag, a strict frame limit); payloads in a documented
  MessagePack subset with a canonical form; raw little-endian float32
  arrays in `bin`; a handshake in which the server speaks first (magic,
  version, nonce, capabilities) and versions are negotiated with clear
  refusals; authentication by HMAC-SHA256 challenge and response keyed by
  SHA-256 of the token — the token never travels, both sides prove the key,
  the limits are documented; several requests at once with answers in any
  order; uploads, downloads and traces in DATA frames with an END carrying
  their size and SHA-256; training progress pushed as EVENT frames
  (numbered and replayable with `after`, live batch events); ABORT; PING
  and PONG; idle and handshake timeouts; one ERROR frame with stable
  numeric codes in ranges and protocol 1's names; times as ints. The
  operations are protocol 1's under dotted names with the same arguments
  (`models.create`, `jobs.train`, `jobs.subscribe`, `models.trace`, …).
  STARTTLS is reserved (frame type `0x04`) for TLS later.
- **Shared test vectors** ([`tests/vectors/`](tests/vectors/)): 129
  vectors (values at every encoding boundary, non-canonical forms, payloads
  and frames a reader must refuse, every frame type, the handshake with its
  proofs) and `auth.json`, described in typed JSON; `nmz-vectors` writes
  and checks them; CI checks them with msgpack-python and Python's `hmac`
  too.
- **nmzp**: the frame codec, the payload codec (decoder: UTF-8, depth 32,
  262 144 values, duplicate keys found by hashing, counts checked before
  allocation), the handshake and its HMAC-SHA256, and a client (calls,
  uploads, downloads, subscriptions, PING answered).
- **nmz-conformance** for protocol 2: 25 areas, among them bad magic,
  unsupported versions, HTTP clients, wrong tokens and replayed proofs,
  oversized, truncated and unknown frames, interleaved request ids,
  in-flight limits, aborts, upload integrity and disconnects in the middle
  of streams.

#### Changed
- `nmzp_parse_hostport` takes `host` or `host:port` (`[v6]:port`); URLs are
  refused.
- JSON is no longer part of the wire: `nmzp_json.h` keeps the parser and
  writer for the trace's JSON lines and for files.

#### Removed
- HTTP/1.1 (heads, chunked bodies, the keep-alive client), Server-Sent
  Events, bearer tokens and `?access_token=`, CORS, `openapi.yaml`.

### 1.0.0 — development snapshot, 2026-11-27 (withdrawn)

The first version. Design: [`docs/DESIGN.md`](docs/DESIGN.md).

#### Added
- **The protocol** ([`PROTOCOL.md`](PROTOCOL.md), `openapi.yaml`,
  OpenAPI 3.1, removed in 2.0.0): HTTP/1.1 + JSON under `/v1`; a bearer token (and
  `?access_token=` for GET, for `EventSource`) with the permissions `read`,
  `train` and `admin`; one error shape with codes; `X-Request-Id` and
  `X-NeuroMZ-Protocol` on every response.
  - server: `health`, `server`, `capabilities` (backends, devices, GPU
    memory, presets, save policy, limits, trace settings, features);
  - models: create from the program's arguments or the same in fields
    (preset or layer spec, with the explanation of every default), list,
    describe, delete, upload and download `.nmz` files;
  - datasets: upload (CSV, text, MNIST IDX), register a file under a root
    the server allows, list, describe, delete;
  - jobs: training with every option of the program, a device and a save
    policy; status, list, cancel; progress as Server-Sent Events (`state`,
    `batch`, `epoch`, `end`, replayable with `Last-Event-ID`); the trained
    model file;
  - inference: predict (samples, a dataset sample, the next character),
    test (loss, accuracy, perplexity, confusion matrix), generate (every
    option of the program);
  - trace: one sample forward and backward, the library's JSON-lines events;
  - where models are kept: `save: server | client`, within the server's
    policy.
- **nmzp**, the wire format in C11 for servers and clients: JSON (checked
  UTF-8, a depth limit), HTTP/1.1 heads (request-smuggling forms refused),
  chunked bodies, Server-Sent Events, Winsock/POSIX sockets, a keep-alive
  HTTP client, SHA-256, constant-time comparison, random bytes, names,
  times.
- **nmz-conformance**: the protocol's checks against a live server (16
  areas), TAP-like output, safe on a shared server.
- Tests: `test_wire` (241 checks) and `fuzz_wire` (random and mutated
  inputs into every parser), run under ASan + UBSan in CI; CI on Linux
  (GCC, Clang) and Windows (MSVC), and the conformance suite against a live
  neuromz-server on both.
