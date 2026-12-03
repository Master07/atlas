# Atlas on your phone

Atlas stays on your computer. Your phone reaches it over your private
network (Tailscale): nothing is open to the internet, and the cockpit
itself never leaves this computer — the private network passes HTTPS
requests for this computer's private name to it.

## Set it up

1. Install Tailscale on the computer and on the phone, and sign both
   in to the same account. Nothing else is supported.
2. On the computer, run `atlas phone on`. Atlas checks Tailscale is
   installed and signed in and that nothing is shared to the internet,
   then asks it to serve the cockpit at this computer's private name.
   Keep Atlas running in the background (`atlas service install`), or
   the phone can't reach it while you're away.
3. In the cockpit on the computer, open Settings → **Phone access**
   and choose **Add a phone** (or run `atlas phone add`).

## Add a phone

The computer shows a QR code and a short one-time code, good for five
minutes. The picture holds the address only — never the code, so a
photo of the screen isn't enough. On the phone (with Tailscale on),
open the address or scan the code, give the phone a name, and enter
the code once. That phone is then signed in for 30 days; the long-lived
cockpit token never goes to the phone. At most five phones at a time.

Add the cockpit to the phone's home screen and it opens like an app.
On iPhone, notifications only arrive for a cockpit added that way.

## What a phone gets

When something waits for you — a task or job approval, a task that
ended, the budget warning, a suspension — the phone gets a
notification that says only **"Atlas has something for you"**. Nothing
about tasks, approvals or files passes through Apple's, Google's or
Mozilla's push servers. Tapping it opens **Waiting for you**.

From the phone you can: chat, read tasks and conversations, approve
or deny, start, stop, resume and clear background tasks (a task
started from the phone still asks before anything risky, as one
started on the computer does), and suspend Atlas.

Not from the phone (the server refuses these, they aren't just
hidden): reviewing a tool Atlas wrote (its card says **"Review on
your computer"** — you can still deny it), saving a skill, changing
what Atlas remembers, letting its browser use a new site, allowing a
tool for the whole conversation, resuming after a suspension,
controlling Atlas's browser window, deleting a conversation, wiping
the default conversation, changing settings, and adding or signing
out other phones. While Atlas is suspended, nothing runs from a
phone either — the run is refused until Atlas is resumed on the
computer. Signing out on the phone itself ends that phone's own
sign-in. Each phone needs its own name, so signing one out by name
signs out one phone.

If a phone's sign-in ends — signed out, expired after 30 days, or
access turned off — the cockpit at the private name shows the
pairing page again ("This phone is signed out. Add it again from
your computer."), never the computer's token box: that token is
refused at the private name, so the box could never work there.

## The phones list, and a lost phone

Settings → Phone access on the computer lists every phone with its
name, when it was added and when it was last used, each with **Sign
out**. `atlas phone status` says the same in a terminal, and
`atlas phone remove <name>` signs one out there. Signing out ends
that phone's sign-in and its notifications at once; the other phones
stay signed in. Lost a phone? Sign it out this way — it will need a
new pairing code to come back. A phone whose 30 days ran out is
dropped from the list (with its notification sign-up) and no longer
counts towards the five phones, so its name can be used again.

## Turn it off

`atlas phone off` first, in one step in the phone store, closes
the shared door, moves it to a new generation, and deletes every
pairing code still waiting, every guessing record, every phone
sign-in, and every notification subscription and push record.
Only then does it remove the private-network entry Atlas added,
then its access record, then the notification key, and it lists
each thing it removed. A code made before `off` can never be used
afterwards, even if access comes back on within its five minutes:
making a code and using one both check the door in the same step
that would store the code or the sign-in, and using one also
checks it was made under the current generation. Pairing itself
also refuses while access is off. Running `off` and `on` at the
same time is kept in order by a lock file in Atlas's state
folder, so the later one finishes last and the earlier one
cannot remove what it added. The entry is removed only when the
record Atlas kept is complete and the entry for this computer's
private name on HTTPS 443 still sends requests to exactly the
cockpit address in that record (the same address with a trailing
slash counts); an entry for another port, a longer port, an
extra path, or the cockpit port only somewhere else is left as
it was and `off` says so. A damaged record removes nothing there
and says so. It works even if Tailscale is gone, and running it
twice is fine. Phone access also turns itself off if the private
network starts sharing this computer to the internet (Atlas
checks at every start, and never shares anything itself).

If you change the cockpit's port (or the computer's private name
changes) while phone access is on, `atlas phone on` refuses and
asks you to run `atlas phone off` first, then `atlas phone on`, so
the record always names the entry Atlas set up.

If a step fails, `off` stops and says what was and wasn't done,
and never reports a step that didn't happen. If Atlas can't sign
the phones out (the phone store is busy, say), it leaves the
access record, the key and the entry untouched, says "Atlas
couldn't sign the phones out, so phone access is still on. Try
again.", and the command ends in failure; the safety shut-off at
Atlas's start behaves the same way. If the entry's status can't
be checked — the answer about what's being served is damaged
where Atlas's entry would be — the entry is left as it was,
`off` keeps the access record, and running `atlas phone off`
again retries the removal. If `off` is interrupted after the
door has closed but before the record is removed, status reports
phone access as off and says turning off didn't finish; running
`atlas phone off` again finishes it. Turning access back on
never revives a code or a sign-in from before: opening the door
again clears whatever an earlier close left behind. And if
turning on fails after the entry was added, Atlas puts the
record that was there back, or removes the entry again (keeping
the new record when it can't, so `off` can still remove it).

Turning notifications off without closing the door: set
`notifications.phone = false` in config.toml. Desktop notifications
have their own switch, `notifications.desktop`.
