# atlas.phone — Atlas on your phone

What it's for: reaching your own Atlas cockpit from your phone, over
your private network (Tailscale), with an installable app and empty
notifications. No employee ever gets a phone link from this package.
The owner control process (E3b in the employee plan) is meant to host
this same package later instead of rebuilding it, which is why it
imports nothing from `atlas.interfaces`: the cockpit calls into it.

## What each module does (one job each)

| Module | Job | Rules it keeps |
|---|---|---|
| `tailnet.py` | The private-network seam: installed, signed in, private name, serve/funnel status, add/remove the one serve entry (removal only when the recorded name's HTTPS 443 root handler proxies exactly the recorded target) | 2, 5 |
| `access.py` | Phone access on/off, its manifest record, status, the undo (one-transaction door wipe first, then the serve entry, the manifest and the key; a serve entry is removed only for a complete, valid record and only when its 443 target matches exactly; a door wipe that cannot commit stops the undo with nothing else moved, an unchecked serve entry keeps the manifest for a later retry, and whether access is on follows the door when the two disagree; `on`/`off` serialised by the state folder's `phone.lock` file) | 1, 2, 13, 14 |
| `devices.py` | Stored phone sessions (hashed, 30 days, at most 5), their push subscriptions, and the shared door record (open/closed plus a generation number, in the same database file); expired phones are pruned, with their subscriptions and push records, before the cap, the list and any push | 8 |
| `pairing.py` | One-time pairing codes (10 chars, 5 minutes, stamped with the door generation) and the guessing limit (5 tries → 15-minute lock); making a code and redeeming one both check the door inside their own immediate transaction, and redemption also checks the generation | 6, 7 |
| `push.py` | VAPID keys in the keyring, the endpoint allowlist, the empty push, the quiet minute | 11, 12 |

Turning off and pairing share one door record in the phone store's
database file (one row: open or closed, and a generation number).
`off` (and the safety shut-off) first, in one immediate transaction,
closes the door, bumps the generation and deletes every pending
code, guessing record, phone session, subscription and push record;
only then does it remove the manifest, the key and the serve entry.
`on` opens the door only after the manifest and serve entry are in
place; opening a closed door also wipes whatever the close left
behind and moves to a fresh generation, and opening an open door
drops a code stamped under an older generation, so a later `on`
cannot revive an old code or session. If opening the door fails,
a manifest that was already there is restored, and on a first `on`
the serve entry is rolled back or the new manifest kept so `off`
can still remove it. If `off`'s door wipe cannot commit, `off`
(and the safety shut-off) stops before the manifest, the key or
the serve entry move and says the phones could not be signed out.
A serve status that is malformed where Atlas's entry would be
(a non-string proxy target, a missing map, a list where a map is
expected) counts as unchecked: nothing is removed, the manifest
is kept, and a later `off` retries. Whether access is on follows
the door: an `off` interrupted after the wipe reports off (status
says turning off didn't finish) and finishes on its next run.
Making a code checks the door is open inside its insertion
transaction, and redeeming one checks the door is open and that
the code was made under the current generation, inside the
transaction that would make the session. `on` and `off` are
serialised by a lock file in the state folder (`phone.lock`, via
`atlas._filelock`), not by the background service's instance lock,
so two such calls at once cannot leave the door open with no
manifest or remove an entry a later `on` added.

The front door itself (`WebGuard`/`WebAuth`, rules 3, 4, 5, 9) stays in
`interfaces/web_auth.py` and uses only the functions named in
`atlas/phone/__init__.py` and each module's docstrings. Every public
function's docstring says what it does, what it refuses, and what it
must never do.

## Seams (tests never touch the real thing)

- the `tailscale` runner: `runner(argv) -> (exit code, output)`, one
  call, with a timeout, in `tailnet.default_runner`;
- the push poster: `poster(url, headers, body) -> status code` in
  `push.default_poster` (httpx);
- the keyring: `atlas.secrets` (a null-but-recording fake in tests);
- the clock: a `now`/`now_fn` argument everywhere time matters;
- the random source: the pairing code's `choice_fn`.

## How to run its tests

```
HOME=$PWD/.build/home TMPDIR=$PWD/.build/tmp \
  PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
  .venv/bin/python -m pytest -q -p no:cacheprovider \
  tests/test_phone_tailnet.py tests/test_phone_access.py \
  tests/test_phone_devices.py tests/test_phone_pairing.py \
  tests/test_phone_web.py tests/test_phone_app.py tests/test_phone_push.py \
  tests/test_phone_e2e_path.py
```

## Tailscale facts (checked on a real setup, 2026-12-04)

Checked on a Mac with Tailscale 1.104.7 and an iPad; items 1, 3, 4
and 5 held as written, and the 443 proxy target was written without
a trailing slash. Item 2's funnel marker is still from the
documentation only (see `docs/KNOWN_LIMITS.md`):

1. `tailscale status --json` reports `BackendState` (`"Running"` when
   signed in) and `Self.DNSName` like `machine.tailnet.ts.net.`
2. `tailscale serve status --json` reports the serve entries, with any
   internet sharing (funnel) marked by an `AllowFunnel` entry naming
   the port. Atlas also scans the document for funnel markers naming
   port 443 or the cockpit's port; anything unparseable is "not safe".
3. `tailscale serve --bg --https=443 http://127.0.0.1:<port>` serves
   HTTPS on 443 at the private name to the loopback cockpit, and
   `tailscale serve --https=443 off` removes exactly that entry.
   Removal first reads `tailscale serve status --json` and runs only
   when the HTTPS 443 handler for the recorded private name (the
   `Web["<private name>:443"].Handlers["/"].Proxy` shape) is exactly
   `http://127.0.0.1:<port>` for the recorded cockpit port. The
   trailing-slash spelling `http://127.0.0.1:<port>/` counts as the
   same target, in case the status writes it that way; any other
   target (another port, a longer port, an extra path, or the
   cockpit port only on another handler) removes nothing.
4. Requests passed through arrive at the cockpit from loopback with
   the private name as Host (with or without `:443`); the phone's
   browser sends `Origin: https://<private name>` for writes.
5. Only devices signed in to the same tailnet can resolve or reach
   the private name. Atlas never runs a funnel command.
6. Push services check the signature's subject: Apple refuses
   (`BadJwtToken`) an email address without a real-looking domain,
   so the subject is `mailto:atlas@example.com`, which names no one.

## Known limits

- Phone notifications say only "Atlas has something for you"; the
  details are in the cockpit. On iPhone they need the cockpit added
  to the home screen.
- If the computer sleeps or Atlas isn't running in the background,
  the phone can't reach it.
- Tried for real on a Mac and an iPad only: Android phones (Google's
  and Mozilla's push services), iPhones and the funnel refusal are
  not yet tried for real.

## Where it's used

`atlas phone on|off|status|add|remove` (`cli.py`), the cockpit's
second door and `/api/phone/*` routes (`interfaces/web_auth.py`,
`interfaces/web.py`), Settings → Phone access and the pairing page
(`web/src/Phone.tsx`), and the background service's notification
fan-out (`service/run.py`, `notifier.py`).
