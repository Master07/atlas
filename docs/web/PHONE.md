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
controlling Atlas's browser window, deleting a conversation,
changing settings, and adding or signing out other phones. Signing
out on the phone itself ends that phone's own sign-in. Each phone
needs its own name, so signing one out by name signs out one phone.

## The phones list, and a lost phone

Settings → Phone access on the computer lists every phone with its
name, when it was added and when it was last used, each with **Sign
out**. `atlas phone status` says the same in a terminal, and
`atlas phone remove <name>` signs one out there. Signing out ends
that phone's sign-in and its notifications at once; the other phones
stay signed in. Lost a phone? Sign it out this way — it will need a
new pairing code to come back.

## Turn it off

`atlas phone off` closes the private door at once, signs out every
phone, deletes every notification subscription and the notification
key, removes only the private-network entry Atlas added, and lists
each thing it removed. It works even if Tailscale is gone, and running
it twice is fine. Phone access also turns itself off if the private
network starts sharing this computer to the internet (Atlas checks at
every start, and never shares anything itself).

Turning notifications off without closing the door: set
`notifications.phone = false` in config.toml. Desktop notifications
have their own switch, `notifications.desktop`.
