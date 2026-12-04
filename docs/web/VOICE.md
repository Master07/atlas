# Voice in the cockpit

The microphone button next to the message box records a short voice message and turns it into
text **on this computer**, so you can speak instead of typing. The text lands in the message box,
unsent; you read it, edit it, and press **Send** as usual.

**Switched off for now.** The local speech model isn't accurate enough yet (see
[KNOWN_LIMITS](../KNOWN_LIMITS.md)), so the button ships switched off: tapping it only says so. To try
it anyway, add `cockpit = true` under `[voice]` in your settings and restart the cockpit. While it is
off, the computer also refuses uploads (403, the same sentence), before reading or running anything.

## Setting it up

Voice needs two programs on the computer:

- **ffmpeg** (`brew install ffmpeg`, or your system's package manager), which turns the recording
  into a WAV;
- **Whisper** (`brew install openai-whisper`, or `pip install openai-whisper` in a virtual
  environment on your `PATH`), which turns the WAV into text.

The **first** transcription downloads the speech model named by `voice.stt_model` (default `base`,
about 140 MB) from the model's publisher into the Whisper cache. Only the model comes in; no audio
goes out. After that it works offline.

**Names it should hear right:** `voice.stt_hint` (default `"Atlas"`) tells Whisper which words to
expect. Without it, the `base` model heard "Hey Atlas" as "Hey, at least". Add other names you say
often, separated by commas, for example `stt_hint = "Atlas, Juno, Mira"` under `[voice]` in your
settings. It is used by the cockpit's microphone and by `atlas voice`.

If either program is missing, the button says so in one sentence:
"Speech-to-text isn't set up on this computer. Install Whisper and ffmpeg, then try again."

## What happens to a recording

1. Tap the microphone. The browser asks for the microphone the **first time only**, and only
   because of your tap; allow it for this page.
2. The button turns into a red **Stop** with a running time ("0:07 of 1:00").
3. Tap **Stop**, or reach the limit, and the button shows **Transcribing…**.
4. Atlas uploads the recording to the cockpit, writes it to a private, owner-only
   `atlas-speech-` folder in this computer's temp folder, and turns it into text with ffmpeg and
   Whisper, both in the helper sandbox (`policy.shell_sandbox`) with a time limit. The folder's
   prefix is its own, so the cockpit's start-up sweep never touches the folder `atlas voice` uses.
5. The text appears in the message box of the conversation where the recording started, after
   anything you had already typed, with the cursor at the end. **Nothing is sent.**
6. The recording is deleted, whatever happened.

The transcript is your own words. It is never written to a log, the audit log or a conversation,
and it is never sent by itself: being text Atlas did not choose, it waits for you. The audit log
gets one line per transcription: who (computer or phone), how many seconds, and whether it worked.

## Escape, switching conversation, leaving the page

Escape while recording, switching to another conversation, or leaving the page throws the
recording away and frees the microphone. Nothing is uploaded. If you switch conversation while a
recording is already being transcribed, its text still lands in the conversation where the
recording started.

## From a phone

The same button works from a paired phone (see [PHONE.md](PHONE.md)): the phone records, the
computer transcribes. The phone's address (`https://<name>.ts.net`) counts as a secure page, so
the microphone works there. **Built, not yet tried on a real phone.**

## Limits

- A recording is at most **60 seconds** and **2 MB**. One is transcribed at a time; a second tap
  while one runs says so in a sentence.
- Atlas refuses while it is **suspended**. Resume it first.
- Transcription runs on the computer's processor, so a long recording can take a while with a
  larger model (`voice.stt_model`).
- A WebM file from the browser has no length in its header, so the limit is enforced while the
  recording is decoded, not before. Decoding stops at **62 seconds** (60 + 2), and a decoded
  recording is refused only past **61 seconds** (60 + 1). That one-second grace is deliberate: the
  browser stops at exactly 60 s, but the file it makes decodes a little over 60 s, and a person who
  records to the limit should still get their words. A file that really runs long is cut off at
  62 s and refused as too long, never silently shortened to fit.

## The one sentence each failure shows

| What happened | What it says |
|---|---|
| The microphone was refused | Atlas can't use the microphone. Allow it for this page in your browser's settings. |
| There's no microphone | This computer has no microphone Atlas can use. Plug one in, then try again. |
| This browser can't record | This browser can't record. Try a current Chrome, Edge, Firefox or Safari. |
| Speech-to-text isn't installed | Speech-to-text isn't set up on this computer. Install Whisper and ffmpeg, then try again. |
| The recording was too long | That recording is too long. Keep it to a minute or less, then try again. |
| The recording was too big | That recording is too big. Record a shorter one, then try again. |
| Nothing was heard | Atlas didn't hear any words. Try again, a little closer to the microphone. |
| It took too long | That took too long. Try again with a shorter recording. |
| Another recording is still being transcribed | Atlas is still transcribing another recording. Wait for it to finish, then try again. |
| Voice is switched off | Voice messages are switched off for now, because speech recognition isn't accurate enough yet. The voice guide explains how to switch them on. |
| Atlas is paused | Atlas is suspended… Resume it to send messages (the suspension's own sentence). |

## The route

`GET /api/voice` answers `{"on": true|false}`: whether the cockpit's voice switch is on.

`POST /api/voice/transcribe` takes the raw recording as the request body (no multipart) with the
`Content-Type` the browser's MediaRecorder gave (`audio/webm`, `audio/ogg` or `audio/mp4`) and
answers `{"text": "…", "seconds": 12.3}`. Who may call it and every refusal are in
[API.md](API.md#voice-phase-8--post-apivoicetranscribe). The code is `atlas.speech`, with its own
README at `src/atlas/speech/README.md`.

Every response also carries `Permissions-Policy: microphone=(self), camera=(), geolocation=()`, so
only the cockpit's own page may ask for the microphone. That is why the first tap can ask at all:
macOS and iOS also want a permission, which the browser only requests after a tap.
