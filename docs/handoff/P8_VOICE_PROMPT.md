# Phase 8 brief: Voice in the cockpit

Plan: [LEFTOVERS_BUILD_PLAN.md](LEFTOVERS_BUILD_PLAN.md), phase 8. Read `Build_Learnings.md` §1 (§1.17, §1.18, §1.20,
§1.22 and §1.24 matter most here), §2.3 to §2.4, §2.7, §2.8, §3.4, §3.6 to §3.9 before starting: this brief assumes
them. Security-sensitive: the cockpit asks for the microphone for the first time and accepts uploaded files from the
computer and from a paired phone.

## The owner's decisions (2026-12-04)
- **Phase 8 runs now,** alongside the planning of phase 6 (small cockpit items) in another chat. Phase 6 will change
  `web/src/App.tsx` and the Settings screen on `main`: this phase keeps its frontend in its own files and changes
  only the microphone button's lines in `App.tsx`, and rebases on `main` before its PR (rebuilding the committed
  frontend assets after the rebase).
- **The team for this phase:** the builder is the command-line coding agent with its fastest low-cost model (run
  notes); the reviewer is the third-family agent, read-only, only through its cage (`scripts/agy-contained.sh`).
- **The recording sits in a private temp folder,** not the state folder: the helper sandbox hides the state folder
  from every program it runs (probed below), and the sandbox stays as it is.
- **A recording is at most 60 seconds,** and an upload at most 2 MB (60 s of Safari's AAC at 128 kbit/s is under
  1 MB; WebM/Opus is about a quarter of that).
- **The real check may download the `base` Whisper model (about 140 MB)** into the test Atlas's own temp home on
  the external drive; nothing is installed system-wide.
- **A second reviewer joins** (the second model family, read-only, on the same commit range at the same time as the
  reviewer; findings merged into one list before fixing, §1.19).

## What the user gets
- In a conversation, the microphone button next to the message box is live. Tap it: the browser asks for the
  microphone (the first time only, and only because of the tap), and the button turns into a red **Stop** with a
  running time ("0:07 of 1:00"). Tap **Stop**, or reach the limit, and the button shows **Transcribing…**.
- Atlas turns the recording into text **on this computer** with the speech-to-text step `atlas voice` already uses
  (Whisper). The text lands in the message box of the conversation where the recording started, after anything
  already typed there, with the cursor at the end. **Nothing is sent**: the person reads it, edits it, and presses
  Send as usual.
- It works the same from a paired phone (phase 5): the phone records, the computer transcribes.
- When it can't work, one plain sentence says why and what to do, next to the button: the microphone was refused
  ("Atlas can't use the microphone. Allow it for this page in your browser's settings."), there's no microphone,
  this browser can't record, speech-to-text isn't installed on the computer ("Speech-to-text isn't set up on this
  computer. Install Whisper and ffmpeg, then try again."), the recording was too long or too big, nothing was heard
  ("Atlas didn't hear any words. Try again, a little closer to the microphone."), it took too long, Atlas is
  paused (suspended), or another recording is still being transcribed.
- Escape while recording, switching conversation, or leaving the page throws the recording away and frees the
  microphone; nothing is uploaded.

## How it fits today (probed on this Mac, macOS 27.0.1, 2026-12-04)
- **Whisper and ffmpeg are installed here** (`/opt/homebrew/bin/whisper`, `ffmpeg`, `ffprobe`; whisper is the
  Homebrew `openai-whisper` package). **No Whisper model is downloaded** (`~/.cache/whisper` doesn't exist): the
  first transcription downloads the model named by `voice.stt_model` (default `base`, about 140 MB) from the
  model's publisher. Only the model comes in; no audio goes out.
- **The existing step:** `atlas.tools.voice.transcribe_file(audio, model, language)` runs `whisper <file> --model
  <m> --output_format txt --output_dir <tmp> --verbose False` through `run_cli` with a 600 s timeout, reads
  `<stem>.txt` from a fresh `tempfile.mkdtemp` folder and deletes that folder; failures come back as strings that
  start with `ERROR`. `atlas voice` (`interfaces/voice.py`) records with ffmpeg, refuses while suspended, and
  prints "heard nothing" for an empty transcript.
- **The helper sandbox (`run_cli`)** wraps every helper program in the shell sandbox (`tools/shell_sandbox.py`)
  with the settings from `browser.actions.current_settings()`, and refuses in `strict` mode when no sandbox exists.
  In `standard` mode the **state folder is unreadable and unwritable inside the sandbox**. Probed: `ffprobe` on a
  file under a denied state folder fails with "Operation not permitted"; the same file in a private folder in the
  per-user temp folder (`$TMPDIR`, `drwx------` on macOS) is read fine. So **the uploaded audio can't sit in the
  state folder and still be read by the sandboxed transcriber** without punching a hole in the sandbox (see the
  open question, and the decision below).
- **What browsers record** (MediaRecorder): Chrome and Edge `audio/webm;codecs=opus`, Firefox `audio/ogg;codecs=opus`
  (and webm), Safari on macOS and iOS `audio/mp4` (AAC). ffmpeg here decodes all three (`opus`, `libopus`, `aac`,
  `aac_at`, `vorbis`). Their first bytes: WebM `1A 45 DF A3`; Ogg `4F 67 67 53` (`OggS`); MP4 `ftyp` at offset 4.
  A WebM file from MediaRecorder has **no duration in its header** (it is written as a stream), so the length can't
  be read reliably before decoding; it is enforced while decoding instead (rule 4).
- **The cockpit takes no multipart uploads** (`python-multipart` isn't a dependency). The upload is the raw
  recording as the request body with its `Content-Type`; no new dependency.
- **The front door** (`web_auth.py`): every `/api/` route needs a computer session cookie or the Bearer token at
  loopback (a write also needs the exact Origin), or a phone session at the private name (a write needs
  `Origin: https://<name>`); a phone gets 403 on a fixed list of computer-only paths. A new `/api/voice/…` route
  gets all of this without change, and a phone may use it (it is chat). Every response carries a strict CSP; there
  is **no `Permissions-Policy` header** today.
- **The microphone button** is in `App.tsx` (the composer), `disabled`, titled "Voice in the cockpit comes later";
  the draft is per conversation (`drafts[sid]`, `setDrafts`).
- `getUserMedia` works only in a secure context: `http://127.0.0.1` and `http://localhost` count as secure, and so
  does the phone's `https://<name>.ts.net`. Not checked yet on a real device (run notes).

## Decisions (the lead; the owner can reopen them at review)
- **Tap to start, tap to stop,** with a hard limit of 60 seconds. Not hold-to-talk: it is
  awkward on a phone and loses the recording when a finger slips.
- **One route:** `POST /api/voice/transcribe`, body = the recording, `Content-Type` = what MediaRecorder gave.
  Answer `{"text": "…", "seconds": 12.3}` or an error with a plain-English `detail`. It never starts a run, writes
  to a conversation or touches the agent.
- **Two steps, both in the helper sandbox:** first **ffmpeg** turns the upload into a 16 kHz mono WAV, with the
  input format named from the sniffed type (`-f matroska`/`ogg`/`mov`, never ffmpeg's own guessing), only the
  `file` protocol allowed, and a time cap (`-t <limit + 1>`), so a crafted file can't make it read other files or
  the network, and decoding can't run past the limit. Then **Whisper** on that WAV, through the existing
  `transcribe_file` (given a timeout and a runner seam; its behaviour for `atlas voice` stays the same).
- **The audio lives in a private folder in the system's per-user temp folder** (the owner's choice):
  `tempfile.mkdtemp(prefix="atlas-voice-")` (owner-only), the file created owner-only with exclusive create, both
  deleted in a `finally` whatever happens; at cockpit start, leftover `atlas-voice-*` folders of this user older
  than an hour are removed (after a crash).
- **One transcription at a time** per Atlas: a second upload while one runs gets 429 with a plain reason.
- **Refused while suspended,** like `atlas voice`: nothing is written or transcribed.
- **The transcript is the person's own words:** it is returned through the same masking as every other API answer
  (`redact_payload`), and never written to a log, the audit log or a conversation. The audit log gets one line per
  transcription: who (computer or phone), how many seconds, and whether it worked; never the text.
- **A `Permissions-Policy` header** on every response: `microphone=(self), camera=(), geolocation=()`, so only the
  cockpit's own page may ask for the microphone.

## Rules (each needs a failing test first, run against the base commit)
1. **Only a signed-in session may upload.** Without a session cookie or the Bearer token: 401. A computer session
   with a foreign Origin: 403. A phone session at the private name: allowed (with `Origin: https://<name>`); a phone
   cookie at loopback: 401. Nothing is written and no program runs on any refusal. Tests: each case through the real
   ASGI app with a recording runner; §2.3b guard: move the route outside `/api/` (or exempt it at the door) and
   the tests fail.
2. **Size is checked before anything is written or decoded.** A `Content-Length` over the limit gets 413 without
   reading the body; a body without a length (chunked) is read in pieces and refused at the limit + 1 byte; an empty
   body gets 400 ("Nothing was recorded"). On refusal no file exists and no program ran. Tests: each case; a 50 MB
   chunked body is refused quickly and the reading stops at the limit (count the bytes the app pulled).
3. **Only the expected audio types.** The `Content-Type` (ignoring parameters such as `codecs`) must be
   `audio/webm`, `audio/ogg` or `audio/mp4`, **and** the first bytes must match that container. Anything else gets
   415 with a plain reason; nothing is written and no program runs. Tests: a WAV, an HTML page, an HLS playlist
   (`#EXTM3U`) and an ffconcat file each labelled `audio/webm`; an MP4 labelled `audio/webm`; a WebM labelled
   `audio/mp4`; `video/webm`; no `Content-Type`. §2.3b guard: let the label alone decide and the playlist test fails.
4. **The length limit holds whatever the file says.** The ffmpeg step names the input format from rule 3, allows
   only the `file` protocol, and stops decoding at the limit + 1 s (`-t`); a WAV longer than the limit is refused as
   too long and Whisper doesn't run. Tests: the argv holds `-f <format>`, `-protocol_whitelist file`, `-t`, `-nostdin`
   and no URL; a fake runner that writes a WAV 2 s over the limit gets "too long"; a real-ffmpeg test (skipped when
   ffmpeg isn't installed) turns a generated 3-second WebM into a WAV of about 3 s.
5. **The file is private and always deleted.** The folder is owner-only (POSIX `0700`), the file owner-only
   (`0600`), created exclusively (an existing file or link there is never followed or reused). After every ending,
   no `atlas-voice-*` folder is left: success, each refusal after writing, ffmpeg failing, Whisper failing, a
   timeout, an exception from the runner, the client going away mid-upload. The start-up sweep removes only this
   user's `atlas-voice-*` folders older than an hour, never anything else, and never follows a link. Tests: each
   ending with the temp folder pointed at a test folder; permissions on POSIX (skipped on Windows, §3.4); a sweep
   with a young folder, an old one, an old one that is a link, and a foreign-named folder.
6. **Nothing goes to an outside service.** The route's whole path makes no network connection: with sockets
   refused (a fixture that fails `socket.connect` and every `httpx` send) the upload still works with the fake
   runner. No setting chooses a cloud transcriber. Tests: that fixture; a search of the new code for `httpx`,
   `urllib`, `requests` and `http://`/`https://` finds only the docs.
7. **Both programs run in the helper sandbox, with timeouts, with the cockpit's settings.** ffmpeg (30 s) and
   Whisper (120 s) go through `run_cli` under the cockpit's own settings; in `strict` mode with no sandbox,
   the upload is refused with the sandbox's own sentence and the file is deleted. A timeout gives the plain "took
   too long" sentence. Tests: the runner sees the cockpit's settings (a test sandbox mode, not the default); on macOS
   the real wrapped argv starts with `sandbox-exec` (skipped elsewhere); strict without a sandbox; timeouts.
8. **One at a time, and not while suspended.** A second upload while one runs gets 429 and leaves the first alone;
   an upload while Atlas is suspended gets the suspension's message, writes nothing and runs nothing. Tests: a
   runner that waits on an event; a suspended state folder.
9. **The text is never sent by itself.** The API only returns text. In the cockpit, the text is added to the draft
   of the conversation where recording started (even if the person switched since), the box gets focus, and no
   message is sent; Send works as before. Tests (frontend): after a transcription, the only request is the upload,
   the draft holds the old text + a space + the new text, `/run` was never called; switching conversation during
   transcription puts the text in the first one's draft.
10. **Plain-English errors, never raw program output.** Each failure gets one fixed sentence (the list in "What the
    user gets"); Whisper or ffmpeg missing, too long, too big, wrong type, nothing heard (empty or only
    punctuation), timeout, sandbox refusal, busy, suspended. Raw stderr goes only to the service log, masked and
    cut. Tests: each case; a fake runner whose stderr holds a path and a secret-shaped value, and neither reaches the
    response or the screen.
11. **The microphone only on a tap, and released.** Nothing calls `getUserMedia` when the page loads, a
    conversation opens or the button renders; only the button's click does. Every track is stopped when recording
    ends, at the limit, on Escape, on switching conversation, on leaving the page and when the component unmounts.
    No recording without a visible Stop. Tests (frontend, with a stub `mediaDevices` and `MediaRecorder`): load and
    render make no call; one tap makes one call; each ending stops every track; the limit stops it by itself (fake
    timers).
12. **The transcript stays out of the records.** After a transcription, the service log, the audit log and the
    session store hold no part of the text (a planted phrase); the audit holds one voice line with the caller and
    the seconds. Tests: scan each after a transcription with a distinctive phrase.
13. **Only the cockpit's page may use the microphone.** Every response carries `Permissions-Policy:
    microphone=(self), camera=(), geolocation=()`, at both doors and on refusals. Tests: the header on an HTML
    page, an API answer, a 401 and a 421.

## Sections (one commit each, with tests)
1. **`atlas.speech`** (new package, `src/atlas/speech/`): `upload.py` (types, first-bytes sniffing, the size
   limit, reading a body in pieces), `inbox.py` (the private folder: create, write, delete, sweep),
   `transcribe.py` (the ffmpeg step and Whisper through one injected runner; plain-English results), `__init__.py`
   naming the interface, a README. `tools/voice.py`'s `transcribe_file` gains `timeout=` and `run=` keyword
   arguments, defaults unchanged (rules 2 to 8, 10, 12).
2. **The route and the header:** `POST /api/voice/transcribe` in its own small module
   (`interfaces/web_voice.py`, mounted by one line in `web.py`), the one-at-a-time lock, the suspension check, the
   audit line, the start-up sweep; `Permissions-Policy` in `web_auth.py`; `docs/web/API.md` (rules 1, 8, 12, 13).
3. **The cockpit:** `web/src/voice/recorder.ts` (MediaRecorder and `getUserMedia` behind one injectable seam, the
   limit timer, choosing a type the browser supports from the three), `web/src/voice/MicButton.tsx` (the states:
   idle, recording with time, transcribing, error), and a small change in `App.tsx` replacing the disabled button.
   Phone layout checked at 375 px. Built assets committed as today (rules 9, 11).
4. **Docs:** `docs/web/VOICE.md` (setting up Whisper and ffmpeg, what happens to a recording, from a phone, the
   limits), `docs/KNOWN_LIMITS.md` (below), the user guide's link, `LEFTOVERS.md`'s line.

## Built to be maintained
- One job per module, each under about 300 lines; the route module stays thin and calls the package.
- A small, stated interface in `atlas/speech/__init__.py`; each public function's docstring says what it does, what
  it refuses and what it must never do ("never keeps the audio after returning", "never sends audio anywhere").
- One seam for every outside effect: the program runner (ffmpeg and Whisper), the temp folder's location, the
  clock (the sweep's age) and, in the frontend, `mediaDevices`/`MediaRecorder` and the timer. No test runs real
  Whisper or touches a real microphone; one marked test may run real ffmpeg when it's installed.
- Its own tests, in files named after each module (`tests/test_speech_upload.py`, `test_speech_inbox.py`,
  `test_speech_transcribe.py`, `test_web_voice.py`; `web/src/voice/*.test.ts(x)`), security guards marked.
- A README in `src/atlas/speech/`: what it's for, how to run its tests, the rules it keeps, its known limits and
  where it's used (the cockpit; later the Telegram voice note could use it too).
- `atlas.speech` imports nothing from `atlas.interfaces`; no reaching into another module's private names.

## Tests that must exist
- For every rule: a failing-first test, run against the base commit and shown failing in the builder's report.
- Security guards shown to fail with the guard switched off (§2.3b): the door (rule 1), sniffing (rule 3), the
  ffmpeg format and protocol arguments (rule 4), deleting the file (rule 5), the microphone-on-tap rule (rule 11).
- A whole-path test (§1.13): through the ASGI app, a computer session uploads a generated WebM; a recording runner
  stands in for ffmpeg (writes a short WAV) and Whisper (writes the `.txt`); the answer holds the text; the temp
  folder is empty; the audit holds the voice line without the text. The same through the private name with a
  phone session (the phase 5 fixtures).
- Adversarial input (§2.4): a 50 MB body, a 10 000-part `Content-Type`, a `Content-Length` that lies (smaller and
  larger than the body), a body that stops mid-way. Each is refused quickly.
- Cross-platform (§3.4): every OS runs every test with the fake runner; permissions and the `sandbox-exec` check
  skip where they don't apply; no test needs Whisper, a model or a microphone. No test depends on wall-clock speed
  (§3.6).
- Frontend: the states of the button, each error sentence, the draft rule, Escape, switching conversation, the
  limit, and the button's label for screen readers in each state.
- Browser test (the lead runs it, §1.24): Chromium with a fake microphone (`--use-fake-device-for-media-stream
  --use-fake-ui-for-media-stream`) records, uploads to a test cockpit with a fake transcriber, and the text appears
  in the box unsent.

## Not in this phase
- Atlas speaking its answers in the cockpit (text-to-speech), a wake word, or listening without a tap.
- Sending the recording straight as a message; keeping recordings; voice notes in Telegram.
- Any cloud speech service, or a setting to choose one. Streaming (live) transcription.
- Downloading or managing Whisper models from the cockpit; installing Whisper or ffmpeg for the person.

## Run notes
- **Never install anything on this Mac (owner's rule).** Whisper and ffmpeg are already here; no new Python or npm
  dependency is added. No test downloads a model.
- **Isolation, always (§1.6):** a temp HOME and XDG folders under the clone's `.build/` folder, a null keyring,
  local fakes only. Never a real model API, Telegram bot, push service or token. **Never read `~/.config/atlas`,
  `~/.local/state/atlas`, `~/.ssh` or keychains.** Never touch a real microphone.
- **Where to write:** only inside your full clone on the external drive (§1.18), on branch `build/p8-voice`. Commit
  each section there. No push, nothing on `main`.
- **The builder:** the command-line coding agent, headless, in a throwaway full clone under
  `/Volumes/External_SSD/atlas-work/worktrees/`, with its fastest current low-cost model, its safety switched off
  only there (the owner's rule, §1.20), input closed (§1.17), a turn cap. Fallback: the same agent with the larger
  model of the same family; then the lead finishes from the builder's commits.
- **Tests:** `.venv/bin/python -m pytest -q -p no:cacheprovider <files>`; the full suite once at the end; the
  frontend's `npm test` and `npm run build`. The lead runs the full local gate (`scripts/local_ci.sh`).
- **Self-review before handing over:** reread the brief rule by rule against the diff; list each rule with the test
  that covers it and whether it failed first.
- **The builder's review round (step 2a):** a separate run with the plan's checklist and the maintenance rules,
  plus, for this phase: every way an upload can end (each refusal, each program failure, a timeout, a client that
  goes away, the cockpit stopping mid-transcription) and what is left on disk after each; every way a recording can
  end in the browser and whether the microphone is released; what a phone session can reach through the new route.
- **Report:** each section's commit, the exact test commands and their summary lines, what couldn't be run and why.
  The lead re-runs everything.
- **Commit messages** describe the change in plain English and name roles, not products or models (§5).
- **Review:** the reviewer, read-only, in its cage, on a copy of the branch with no secrets, and the second
  reviewer, read-only, both on the same commit range at the same time (after the gate, §1.21), each given this
  brief, the commit range and what the lead verified. Findings are merged, fixed with failing-first tests and
  re-reviewed once.
- **The real check (§2.8), before asking to merge:** a test Atlas with HOME, config and state under
  `/Volumes/External_SSD/atlas-work/`, real ffmpeg and Whisper; record from the computer's browser and see the text
  arrive unsent; then from a paired phone if phone access is set up. Facts to check there: Safari's recording type
  on iOS and macOS, the microphone prompt in an installed phone app, the first-run download of the `base` model into the test home, how long a
  60-second recording takes to transcribe with the chosen model on this Mac.
- **Time cap:** three hours for the build, one for the review round.

## Known limits to add
- Voice needs Whisper and ffmpeg installed on the computer; the first transcription downloads the speech model.
- Transcription runs on the computer's processor: a long recording can take a while with larger models.
- Recordings are limited to 60 seconds; one is transcribed at a time.
- Until the real check is done, voice from a phone is "built, not yet tried on a real phone".
