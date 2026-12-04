"""Turning a recording into text on this computer: the cockpit's voice step.

`atlas.speech` is what the cockpit's microphone button uses to make a recording into text: the
route reads the upload (:mod:`atlas.speech.upload`), writes it to a private temp folder
(:mod:`atlas.speech.inbox`), and decodes and transcribes it with local programs in the helper
sandbox (:mod:`atlas.speech.transcribe`). It never sends audio to an outside service, and it never
returns anything but the person's own words (or one plain sentence saying why not).

Its stated interface:
- :func:`classify` — is this upload one of the three types Atlas accepts? `(container, reason)`.
- :func:`media_type`, :func:`sniff` — the label alone, and the first bytes alone.
- :func:`declared_length` — the length a client promises (an early refusal only).
- :func:`read_limited` — read a request body within a byte limit, stopping past it.
- :func:`Heard` — the result: `text` when it worked, else a plain `reason` (and `seconds`).
- :func:`transcribe` — one upload to `Heard`, through an injected program runner.
- :func:`make_folder`, :func:`write_recording`, :func:`discard`, :func:`sweep` — the private
  folder: create, write, delete, and the start-up sweep of stale ones.

The limits are `MAX_SECONDS` (60) and `MAX_BYTES` (2 MB). See `README.md` here for how to run
its tests, the rules it keeps, and its known limits. `atlas.speech` imports nothing from
`atlas.interfaces`.
"""
from __future__ import annotations

from .inbox import discard, make_folder, sweep, write_recording
from .transcribe import Heard, transcribe
from .upload import (
    CONTENT_TYPES,
    MAX_BYTES,
    MAX_SECONDS,
    WRONG_TYPE,
    classify,
    declared_length,
    media_type,
    read_limited,
    sniff,
)

#: :func:`classify`'s name at the package boundary: does the label and the first bytes agree?
validate = classify

__all__ = [
    "CONTENT_TYPES",
    "Heard",
    "MAX_BYTES",
    "MAX_SECONDS",
    "WRONG_TYPE",
    "classify",
    "declared_length",
    "discard",
    "make_folder",
    "media_type",
    "read_limited",
    "sniff",
    "sweep",
    "transcribe",
    "validate",
    "write_recording",
]
