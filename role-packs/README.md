# Role packs

One folder per employee role. Each holds the owner's written job description (`never.md`, `playbooks/`,
`checklists/`, `standards/`, `examples/`) and a pointer to its evaluation suite (`evaluation/pointer.toml`).
The layout, and everything the loader refuses, is in `src/atlas/employees/role_pack.py`.

**What is not committed:** `pack.toml` and `pack.sig`. The owner generates both when signing a pack, with a
key that lives only in the owner's keychain:

    atlas emp pack sign role-packs/juno --version <version>

That lists the SHA-256 of every file in `pack.toml` and signs it. `atlas emp pack verify` checks a signed pack;
`atlas emp pack install` copies it, read-only, into the employee's control folder. Every change to a pack is a
new signature, and a new signature means a new evaluation run before the employee works again
(`docs/handoff/E6_CONTRACT.md`).

**Placeholder:** `juno/evaluation/pointer.toml` carries an all-zero `compat_sha256` until the evaluation suite
publishes its `COMPAT.json` (E6b). The suite refuses to run against the placeholder, so the real value has to be
put in before the first evaluation.

The design of Juno's pack is `docs/handoff/JUNO_ROLE_PACK.md`.
