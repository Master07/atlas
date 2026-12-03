# Phase 5 brief: Atlas on your phone (P5b)

Plan: [LEFTOVERS_BUILD_PLAN.md](LEFTOVERS_BUILD_PLAN.md), phase 5. Design: [P5_PLAN.md](P5_PLAN.md), "P5b outline",
and [EMPLOYEE_IMPLEMENTATION_PLAN.md](EMPLOYEE_IMPLEMENTATION_PLAN.md), A1 and A2 (the owner control process). Read
`Build_Learnings.md` §1 (§1.22 and §1.23 are recent), §2.1 to §2.4, §2.6, §3.4, §3.6 to §3.11, §4.5 and §4.8 before
starting: this brief assumes them. Security-sensitive: the cockpit is reachable from another device for the first
time, so the phase has two outside reviewers and a harness suite.

## The owner's decisions (2026-12-03)
- **Build it now, for the owner's own Atlas only.** The employee plan puts phone control after the pilot, through
  the owner control process (E3b). The owner chose to build the owner's own phone link now, on phase 4's background
  service, with every new part in its own small package that the owner control process can take over later instead
  of rebuilding it. No employee ever gets a phone link from this phase.
- **Phone notifications carry no text at all.** Atlas adds one widely used crypto library (`cryptography`) to sign
  Web Push messages, and sends each push **empty**. The phone shows a fixed line written into the installed app;
  the details are only seen after opening the signed-in cockpit. Nothing about tasks, approvals or files passes
  through Apple's, Google's or Mozilla's push servers.

## What the user gets
- `atlas phone on` (on the computer, in a terminal) turns phone access on: it checks the private network (Tailscale)
  is installed, signed in and not sharing anything to the internet, asks the private network to pass HTTPS requests
  for this computer's private name to the cockpit, and says in plain English what it did and how to add a phone.
- In the cockpit on the computer, Settings → **Phone access** shows whether it's on, the address, and an **Add a
  phone** button. That shows a QR code and a short one-time pairing code, valid for five minutes. The phone (with
  Tailscale on it too) opens the address, enters the code once, gives itself a name ("Navneet's iPhone"), and is
  signed in for 30 days. The long-lived cockpit token never goes to the phone.
- The phone can add the cockpit to its home screen; it opens like an app.
- When something waits for the owner (a task or job approval, a task that ended, the budget warning, a
  suspension), the phone gets a notification that says only **"Atlas has something for you"**. Tapping it opens
  the cockpit's Waiting for you.
- From the phone: chat, read tasks and conversations, approve or deny, start, stop and resume background tasks
  (the owner, 2026-12-03), and suspend Atlas. Not from the
  phone: reviewing a tool Atlas wrote (that card says "Review on your computer"), resuming after a suspension,
  changing settings, and adding phones.
- Settings on the computer lists every phone with its name, when it was added and last used, and a **Sign out**
  button. `atlas phone status` says the same in a terminal, without any secret.
- `atlas phone off` undoes everything phone access set up and lists each thing it removed.

## How it fits today (probed on this Mac, macOS 27.0.1, 2026-12-03)
- **No private-network program is installed here.** `tailscale`, `tailscaled`, `cloudflared`, `ngrok`,
  `zerotier-cli` and `wg` aren't on the path, there is no `/Applications/Tailscale.app`, no such launch daemon, and
  no interface holds a `100.x` address (the `utun0` to `utun6` interfaces are the system's own). Owner's rule:
  nothing gets installed on this Mac for this phase. So **everything about Tailscale's commands and output in this
  brief comes from its documentation and is not probed**; see "Facts to check on a real setup" in the run notes.
- **The cockpit's front door** (`interfaces/web_auth.py`, 126 lines): `WebGuard` allows exactly
  `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`, plus `<web.host>:<port>` when `web.host` isn't loopback;
  anything else gets 421, as does a request with two Host headers. Writes to `/api/` need an Origin equal to
  `<scheme>://<authority>` (403 otherwise); `/api/events` needs that Origin or `Sec-Fetch-Site: same-origin`. A
  `Bearer <token>` header or the `atlas_session` cookie gets in. Every response carries a strict CSP
  (`default-src 'self'; script-src 'self'; …`), and `/api/` responses `Cache-Control: no-store`.
- **Sessions are in memory only** (`WebAuth.sessions`): at most 8, dropped after 12 hours idle, all lost on restart
  and cleared by `rotate()`. `POST /api/login` compares the token with `secrets.compare_digest` and has **no rate
  limit**. The cookie is `HttpOnly; SameSite=Strict`, and `Secure` only when the request's own scheme is `https`.
- **Phase 4's service stays loopback-only:** `service.common.loopback_problem` makes `atlas service install` and
  `atlas service run` refuse a non-loopback `web.host`. `run.py` never prints the login token.
- **Notifications:** `notifier.Notifier` takes one injected `notify_fn(title, body)` and records each event key
  before handing it off, so an event is never repeated, even after a restart. `build_notification` masks, then cuts
  (title 60, body 120). Notifications are sent only by `atlas service run`.
- **No push, crypto or QR library is installed:** `cryptography`, `pywebpush`, `py_vapid`, `http_ece`, `qrcode`
  and `segno` all fail to import in the project's environment. Python's `ssl` is OpenSSL 3.6.1. The frontend's only
  runtime dependency is `preact`. There is no web manifest or service worker today (the "manifest" hits in
  `web/src` are tool manifests).
- `httpx` is already a dependency (for the outgoing push request). The audit log has `/api/audit` and
  `atlas.audit`.

## Decisions (the lead; the owner can reopen them at review)
- **The cockpit never binds beyond loopback.** `web.host` stays `127.0.0.1` and phase 4's loopback rule stays.
  The phone reaches the computer through the private network: `tailscale serve` on this computer accepts HTTPS on
  port 443 at the computer's private name (`<machine>.<tailnet>.ts.net`) and passes each request to
  `http://127.0.0.1:<port>`. Only devices signed in to the owner's tailnet can reach that name.
  - Rejected: binding to `0.0.0.0` or the home Wi-Fi address (everyone on the network reaches the login), and any
    public tunnel, including Tailscale Funnel (strangers reach the login). Telegram stays the no-setup option.
- **Never the open internet, checked, not assumed.** `atlas phone on` and every start of the service read
  Tailscale's serve and funnel status. If anything shares the cockpit's port or port 443 to the internet, phone
  access refuses to start (and turns itself off if it was on), with a plain-English reason. Atlas never runs a
  `funnel` command.
- **A second door for one name.** `WebGuard` keeps its loopback door unchanged and gains exactly one more: the
  private name, only while phone access is on. Behind that door, the only way in is a **phone session**: the
  cockpit token, a `Bearer` header and a computer session are all refused there, and phone sessions are refused at
  the loopback door.
- **Pairing with a one-time code, never the token.** "Add a phone" (from a loopback session or `atlas phone add`)
  makes one pairing code: 10 characters from a 32-character alphabet with no look-alikes (50 bits), single use,
  valid five minutes, only one live at a time. The QR code holds the address only (`https://<name>/#pair`), never
  the code, so a photo of the screen isn't enough.
- **Phone sessions are stored, hashed.** A phone session is a random 32-byte id in a cookie
  (`atlas_phone`, `HttpOnly; Secure; SameSite=Strict; Path=/`, max age 30 days). The store keeps only its SHA-256,
  the phone's name (plain text, cut to 40 characters), when it was added and last used, and its expiry (30 days from
  pairing; pairing again makes a new session). It lives in a SQLite table in the state folder, so it survives a
  restart and a `Sign out` from a terminal reaches the running cockpit on its next request. At most 5 phones.
- **Limits on guessing.** Behind the private door, failed pairing tries are counted together (every request
  arrives from `127.0.0.1`, so there is no per-device source to count): after 5 failures in a minute, or 5 on one
  code, the code is withdrawn and pairing is locked for 15 minutes. Each failure, lockout, pairing and sign-out is
  written to the audit log, without the code.
- **What a phone may do.** Read, chat, approve and deny, start, stop, resume, discard and clear background tasks
  (the owner, 2026-12-03: "phones should be able to start tasks"; a task's risky actions still ask), suspend. A phone session gets 403 with a
  plain-English reason ("Do this on your computer") for: approving a `tool_propose` card, resuming, every settings
  write, adding or signing out phones, turning phone access on, and rotating the token. These are refused by the
  server, not only hidden. Denying a `tool_propose` card from the phone is allowed.
- **The installed app.** A web manifest, one icon, and a service worker that caches the page shell only (the
  built HTML, CSS, JavaScript and icon, by a fixed list). It never caches or stores anything from `/api/`, and it
  never holds the cookie. Its push handler ignores any payload and shows the fixed line.
- **Push, empty.** Web Push with VAPID: an ES256 key pair made on first use, the private key kept in the keyring
  (`secrets.set_secret`) and nowhere else, the public key served to signed-in phones. A push is a POST with no body,
  signed with a VAPID token whose `sub` names no person, sent only to a subscription endpoint whose host is in a
  fixed list (Apple's, Google's and Mozilla's push services) over HTTPS. A phone's subscription belongs to its
  session and goes with it. At most one push per phone per minute; a push service answering 404 or 410 removes that
  subscription. Pushes are sent by `atlas service run` only, through the notifier's existing seam (the service
  hands the notifier one `notify_fn` that sends to the desktop and to phones), and `notifications.phone = false`
  turns them off.
- **Turning it off undoes it completely.** `atlas phone on` records in a small manifest what it set up (the serve
  entry it added and for which port). `atlas phone off`: drops the private name from the front door at once, signs
  out every phone, deletes every push subscription and the VAPID key, removes only the serve entry Atlas recorded,
  sets phone access off, deletes the manifest, and lists each step. It works when Tailscale is gone, when the entry
  is already gone, and when run twice. `atlas service uninstall` leaves phone access as it is and says, in one line,
  that phone access is still on and how to turn it off.
- **Built for the owner control process.** The new code lives in a package `atlas.phone` that imports nothing from
  `atlas.interfaces`; the cockpit calls into it. Later E3b hosts the same package in the owner control process.

## Rules (each needs a failing test first, run against the base commit)
1. **Loopback bind, always.** Nothing in this phase binds a listener to a non-loopback address, and `atlas phone on`
   refuses when `web.host` isn't loopback, naming the setting. Tests: `web.host = "0.0.0.0"` refuses `phone on`;
   a search of the new code for `0.0.0.0` and for calls that bind finds none (a guard test listing the listeners).
2. **No internet exposure.** `phone on` refuses, writes nothing and calls no serve command when Tailscale is missing,
   not signed in, or shows any funnel (internet sharing) on port 443 or the cockpit's port; at service start, the
   same findings turn phone access off with a log line. Atlas never runs a funnel command. Tests: each status with a
   fake runner; the runner's recorded commands never contain `funnel` except in a status read.
3. **Exactly one extra name, only while on.** With phone access off, a request whose Host is the private name gets
   421. With it on, `<name>` and `<name>:443` are accepted and any other name still gets 421, as do two Host headers.
   Turning it off takes effect on the next request. Tests: each case through the real ASGI app.
4. **Only phone sessions behind the private door, only there.** At the private name: `/api/login` with the right
   token gets 403, a `Bearer` token gets 401, a computer session cookie gets 401, a valid phone cookie gets in. At the
   loopback door a phone cookie gets 401. Tests: each case; the §2.3b guard (let the token through at the private
   name and the test fails).
5. **HTTPS only for phones.** At the private name, a write needs `Origin: https://<name>` exactly (an `http://`
   Origin, another name or a missing Origin gets 403), `/api/events` needs that Origin or `Sec-Fetch-Site:
   same-origin`, and every phone cookie is set `Secure`. Atlas only ever asks the private network to serve HTTPS
   (no plain-HTTP serve entry). Tests: the Origin cases; the `Set-Cookie` header; the serve command's arguments.
6. **Pairing codes are one-time, short-lived and never logged.** A code works once, not after five minutes (a
   controlled clock), not after a new code is made, and only at the private name. The code never appears in the
   audit log, the service log, `phone status` or any API response except the one that made it (on the loopback
   door). Tests: each case; a log and audit scan after a pairing.
7. **Guessing is locked out and audited.** The sixth failed pairing try in a minute is refused even with the right
   code, the lock lasts 15 minutes (controlled clock), and the lockout is in the audit log. Five failures on one code
   withdraw it. Tests: those cases; the §2.3b guard (switch off the counter and the test fails).
8. **Phone sessions are separate, stored hashed, and end when they should.** Signing out one phone (from the
   cockpit or `atlas phone remove <name>`) leaves the others signed in; a signed-out or expired session gets 401;
   the store holds no session id in plain text; a sixth phone can't pair until one is signed out. A sign-out made
   through a second store object on the same file is honoured by the first on its next check (§4.8). Tests: each
   case; a scan of the database file for the raw id.
9. **A phone can't do the computer-only things.** Approving a `tool_propose` card, resuming, any settings write,
   adding or signing out phones and rotating the token each get 403 from a phone session, and the action doesn't
   happen. Tests: each route with a phone session, and the same route with a computer session still works.
10. **The app caches only the shell.** The service worker's cache list is fixed and contains no `/api/` path; its
    fetch handler passes `/api/` requests straight to the network and never stores them; the manifest's `scope` and
    `start_url` are same-origin. Tests: a unit test of the worker's code; a browser test that, after using the
    cockpit, lists the worker's caches and finds only shell files.
11. **Pushes carry nothing and go only to push services.** Every push request has an empty body and no header
    holding Atlas text; a subscription whose endpoint isn't HTTPS or whose host isn't in the fixed list is refused
    when the phone sends it, so Atlas never posts to an address a page chose; the VAPID private key is read from the
    keyring and never written to a file, log or response. Tests: a fake poster records the requests; an endpoint at
    `http://127.0.0.1/…` or `https://example.com/…` is refused; a secret-shaped task title never reaches the poster;
    the §2.3b guard (let a non-listed host through and the test fails).
12. **One push per event, a quiet minute per phone, none after sign-out.** Two events within a minute send one push
    to each phone; a signed-out phone's subscription is gone and gets nothing; a 410 answer removes the
    subscription. Tests: controlled clock, fake poster.
13. **Off undoes everything, and only what Atlas did.** After `phone off`, the private name gets 421, there are no
    phone sessions, subscriptions or VAPID key, the only serve command run was the removal of the recorded entry,
    and the manifest is gone. A manifest naming a different port or a path outside the state folder removes
    nothing beyond Atlas's own records. Off twice, or with Tailscale missing, is fine and says so. Tests: each case
    with a temp state folder, a null-but-recording keyring and a fake runner.
14. **No secret in what a user sees.** `phone status`, Settings and every message name the private address and the
    phones, never a session id, pairing code (except on the screen that made it), VAPID key or the cockpit token,
    and never raw `tailscale` output. Tests: with a secret-shaped name in the fake Tailscale output, the status text
    holds it masked; a scan of each new response.

## Sections (one commit each, with tests)
1. **`atlas.phone.tailnet`:** the private-network seam: is it installed, signed in, this computer's private name,
   serve and funnel status, add and remove one serve entry. Every call to `tailscale` goes through one injectable
   runner with a timeout; output is parsed from its JSON form where there is one, and anything unexpected is
   treated as "not safe" (rules 2, 5).
2. **`atlas.phone.access` and `atlas phone on|off|status`:** the on/off record, the manifest, the checks, and the
   undo (rules 1, 2, 13, 14).
3. **`atlas.phone.devices` and `atlas.phone.pairing`:** the stored phone sessions (conditional writes, §4.8),
   pairing codes, the guessing limit, audit entries, `atlas phone add|remove` (rules 6, 7, 8).
4. **The front door:** `WebGuard` and `WebAuth` gain the private door and phone sessions through a small interface
   the phone package offers; the computer-only routes refuse phone sessions; the pairing and phone-list API
   (rules 3, 4, 5, 9). `docs/web/API.md` updated.
5. **The installed app:** manifest, icon, service worker (shell cache, fixed-line push handler), Settings → Phone
   access (status, Add a phone with the QR code drawn by a small QR encoder in the frontend or the package, the
   phones list with Sign out), the pairing page, and a phone layout pass at 375 px for the approval card, Waiting
   for you and Tasks (rule 10). Built assets committed as today.
6. **`atlas.phone.push`:** VAPID keys in the keyring, subscriptions per phone session, the endpoint allowlist, the
   empty push through one injectable poster, the quiet minute, 404/410 clean-up, and the service wiring
   (`notify_fn` fan-out, `notifications.phone`) (rules 11, 12). `cryptography` added to `pyproject.toml`.
7. **Docs:** `docs/web/PHONE.md` (set up, add a phone, what a phone can and can't do, turn it off, a lost phone),
   `docs/KNOWN_LIMITS.md` (the lines below), the user guide's link, and `LEFTOVERS.md`'s line.

## Built to be maintained
- One job per module: `tailnet`, `access`, `devices`, `pairing`, `push`, each under about 300 lines, in
  `src/atlas/phone/`. The front-door change stays in `web_auth.py`; the cockpit routes in `web.py` stay thin.
- A small, stated interface: `atlas/phone/__init__.py` names what the package offers; each public function's
  docstring says what it does, what it refuses and what it must never do (for example "never runs a funnel
  command", "never stores a session id in plain text").
- One seam for every outside effect: the `tailscale` runner, the push poster, the keyring, the clock and the
  random source are injected; no test touches the real thing.
- Its own tests, in files named after each module (`tests/test_phone_tailnet.py` and so on), with the security
  guards marked.
- A README in `src/atlas/phone/`: what it's for, how to run its tests, the rules it keeps, its known limits, where
  it's used, and that the owner control process (E3b) is meant to host it.
- No reaching into another module's private names: the package doesn't import from `atlas.interfaces`, and
  `web_auth.py` uses only the package's stated interface. Plain names and plain-English messages.

## Tests that must exist
- For every rule: a failing-first test, run against the base commit and shown failing in the builder's report.
- Security guards shown to fail with the guard switched off (§2.3b): the private-door token refusal (rule 4), the
  Origin check (rule 5), the guessing limit (rule 7), the push host list (rule 11), the off undo's folder check
  (rule 13).
- A whole-path test (§1.13): with a fake Tailscale, a temp state folder and a fake poster, `phone on` → add a phone
  → pair through the ASGI app at the private name → subscribe → a task waits for approval → one empty push → the
  phone approves through the API → `phone remove` → its next request is 401 → `phone off` → 421 at the private name
  and nothing left behind.
- Two store objects on one file (§4.8): pairing and sign-out from one, checks from the other; two pairings with the
  same code from two objects, only one wins.
- Browser tests at phone size (375 px, through the private name with a test Host): pairing, the approval card,
  "Review on your computer" on a `tool_propose` card, Waiting for you, Tasks, and the worker's caches.
- Cross-platform (§3.4): every OS runs every test with the fake runner; no test needs Tailscale installed.
  No test depends on wall-clock speed (§3.6): the clock is injected. Adversarial input (§2.4): a 10 000-character
  phone name, a pairing body of 1 MB, and fake Tailscale output that isn't JSON are refused quickly.
- No test runs the real `tailscale`, reaches a real push service, or reads the real keyring.

## Not in this phase
- Employees: no employee gets a phone link, a phone session or a push. The owner control process, signing and a
  phone passkey (E3b) come later and take this package over.
- Any other private network (ZeroTier, WireGuard by hand, Cloudflare tunnels); a public tunnel of any kind; binding
  beyond loopback.
- Using Tailscale's identity headers as a second check (worth adding once a real setup shows what they hold).
- Push text of any kind, notification actions (approve from the lock screen), sounds.
- Reviewing and saving a learned tool from a phone; settings from a phone.
- Voice (phase 8). Windows desktop notifications (still a known limit).

## Run notes
- **Never install anything on this Mac (owner's rule)**, Tailscale included. Every test and demo uses a fake
  `tailscale` runner, a temp HOME and state folder, a null-but-recording keyring and a fake push poster.
- **Facts to check on a real setup (not probed here, Tailscale isn't installed):** the exact `tailscale serve`
  arguments for "HTTPS 443 to `http://127.0.0.1:<port>`" in the installed version and how to remove only that
  entry; the JSON shape of `tailscale status --json` (the private name) and of the serve and funnel status; the
  Host and `X-Forwarded-*` headers `tailscale serve` sends to the cockpit; that iOS shows Web Push only for an app
  added to the home screen; that each push service accepts an empty push with the chosen VAPID `sub`. The builder
  codes against the fakes and lists each assumption in its report and in the package README. **The phase merges
  only after the lead runs this list on a machine where the owner has installed Tailscale themselves, or after the
  owner decides to merge with "not yet tried on a real private network" in `KNOWN_LIMITS.md`.**
- **Isolation, always (§1.6):** a temp HOME and XDG folders under the clone's `.build/` folder, a null keyring,
  local fakes only. Never a real model API, Telegram bot, push service or token. Never read `~/.config/atlas`,
  `~/.local/state/atlas`, `~/.ssh`, `~/Library/LaunchAgents` or keychains.
- **The new dependency:** `cryptography` is added in section 6 only. The lead checks the local gate's Linux leg
  installs it, and that no other new dependency came in.
- **Where to write:** only inside your full clone on the external drive (§1.18). Commit each section there on
  branch `build/p5b-phone`. No push, nothing on `main`.
- **Headless runs (§1.17):** input closed, trust flags passed; the lead reads the first lines a minute in.
- **Tests:** `.venv/bin/python -m pytest -q -p no:cacheprovider <files>`; the full suite once at the end; the
  frontend's `npm test` and build. The lead runs the full local gate.
- **Self-review before handing over:** reread the brief rule by rule against the diff; list each rule with the test
  that covers it and whether it failed first.
- **The builder's review round (step 2a):** a separate run with the plan's checklist and the maintenance rules,
  plus, for this phase: every way a phone session, pairing code or push subscription can end (sign-out, expiry,
  off, restart, a second process); what happens when Tailscale stops or its name changes while phone access is on;
  every route reachable at the private name, listed, with who may call it.
- **Report:** each section's commit, the exact test commands and their summary lines, what couldn't be run and
  why. The lead re-runs everything.
- **Commit messages** describe the change in plain English and name roles, not products or models (§5).
- **Reviews:** the reviewer and a second reviewer (security-sensitive), each given the brief, the commit range, the
  list of routes at the private name and what the lead verified. The harness gains a phone suite: from outside the
  ASGI app, the private name with each kind of credential, the Origin cases, guessing, and the off undo.
- **Time cap:** four hours. **Fallbacks:** if the builder stops, the lead finishes from its commits (a cheaper coding
  agent may help in a throwaway clone); if a reviewer's quota runs out, the third family covers (§1.23).

## Known limits to add
- Phone access needs Tailscale on the computer and the phone; nothing else is supported.
- Phone notifications say only "Atlas has something for you"; the details are in the cockpit.
- On iPhone, notifications need the cockpit added to the home screen.
- If the computer sleeps or Atlas isn't running in the background, the phone can't reach it.
- Until checked on a real private network (run notes), phone access is "built, not yet tried for real".
