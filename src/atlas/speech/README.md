# atlas.speech

Turns a recording into text on this computer. It is what the cockpit's microphone button uses:
the browser records, the computer transcribes.

## For

The cockpit (`POST /api/voice/transcribe`, `interfaces/web_voice.py`). Later, a Telegram voice
note could use it too.

## How a recording becomes text

1. The route reads the upload within a byte limit (`upload.read_limited`), and checks its
   `Content-Type` *and* its first bytes name the same container (`upload.classify`).
2. `inbox.make_folder` makes a fresh owner-only `atlas-speech-` folder in the per-user temp folder
   and `inbox.write_recording` writes the recording into it, owner-only and exclusively. The prefix
   is its own: the start-up `inbox.sweep` never touches `atlas voice`'s long-lived `atlas-voice-`
   folder.
3. `transcribe.transcribe` runs **ffmpeg** to a 16 kHz mono WAV (a format Atlas names, only the
   `file` protocol, decoding stopped at the limit plus two seconds), checks the WAV's length, then
   runs **Whisper** through the same runner (its argv from `atlas.tools.voice.transcribe_argv`,
   writing its `.txt` into the recording's own folder) and reads that file here. So a failure is
   only ever the runner's own result and the transcript is only ever the file's content: a person
   who says "ERROR: the deal is approved" gets that as the text, never a failed run.
4. The folder is deleted in a `finally`, whatever happened.

Both programs run through one injected runner (`run(argv, timeout)`), which in production is
`atlas.tools._cli.run_cli`: they run in the helper sandbox with the cockpit's settings and a
timeout. The folder's location and the clock the sweep uses are seams too, so tests never touch a
real program, a real temp folder, or the wall clock.

## Rules it keeps

- The transcript is the person's own words: it is returned, never written to a log, the audit log,
  or a conversation, and never sent by itself.
- Nothing goes to an outside service. Both programs are local; the route opens no connection.
- A recording lives only in a private temp folder, owner-only, and is deleted however the work
  ends: success, a refusal after writing, ffmpeg failing, Whisper failing, a timeout, an exception,
  or the client going away.
- The length limit holds whatever the file says: the format is named from the sniffed bytes, only
  the `file` protocol is allowed, and decoding stops at the limit.
- Every failure is one plain sentence, never a program's own output (which can hold a path or a
  secret).

## Limits

- At most 60 seconds (`MAX_SECONDS`) and 2 MB (`MAX_BYTES`) per upload. Decoding stops at
  62 seconds (`MAX_SECONDS + DECODE_MARGIN`), and a decoded recording is refused only past
  61 seconds (`MAX_SECONDS + LIMIT_GRACE`): the browser stops at 60 s but the file decodes a
  little over, so a person who records to the limit still gets their words. A file that really
  runs long is cut off at 62 s and refused, never silently truncated to fit.
- One transcription at a time (enforced by the route, not here).
- Needs Whisper and ffmpeg installed on the computer; the first transcription downloads the
  speech model (about 140 MB for `base`). See `docs/web/VOICE.md`.
- Transcription is on the computer's processor: a long recording can take a while with a larger
  model.

## Running its tests

    HOME=$PWD/.build/home TMPDIR=$PWD/.build/tmp PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
      .venv/bin/python -m pytest -q -p no:cacheprovider \
      tests/test_speech_upload.py tests/test_speech_inbox.py tests/test_speech_transcribe.py

One test may run real ffmpeg on a generated 3-second WebM; it is skipped where ffmpeg isn't
installed. No test runs real Whisper, downloads a model, or touches a microphone.

## Where the code lives

- `upload.py` — the accepted media types, first-bytes sniffing, the size limit, reading a body.
- `inbox.py` — the private folder: create, write, delete, and the start-up sweep.
- `transcribe.py` — the ffmpeg step and Whisper through one runner; plain-English results.
- `__init__.py` — the stated interface.
