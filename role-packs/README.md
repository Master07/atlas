# Role packs

One folder per employee role. Each holds the owner's written job description (`never.md`, `playbooks/`,
`checklists/`, `standards/`, `examples/`) and a pointer to its evaluation suite (`evaluation/pointer.toml`).
The layout, and everything the loader refuses, is in `src/atlas/employees/role_pack.py`.

**The code, one job per module** (`src/atlas/employees/`):

- `role_pack_tree.py`: reads a pack's files without following links, and checks characters (raw and after
  YAML/TOML decoding), folders and layout.
- `role_pack.py`: the manifest, the pointer and the playbooks; signing and verifying; the employee's static
  prompt (`employee_static_prompt`) and its hash (`employee_prompt_sha256`).
- `role_pack_install.py`: signs a copy and installs it in an employee's control folder (folders `0750`, files
  `0640`, the control folder's group).
- `role_pack_runtime.py`: loads the pack the employee's newest signed hire names, from the owner's control
  folder, for the prompt and the playbook store; checks a model request's messages and rebuilds it so the
  signed prompt is its only system message.
- `employees/hire_attempt.py`: one hire of an employee at a time, and recovery from a hire that stopped part-way.
  Each attempt keeps a journal of its steps in its marker, written before each step. Recovery decides from
  that journal alone: a hire recorded as runnable is finished in place; one that stopped while its suspension
  state was being written is left for the owner to look at; otherwise only the files the attempt wrote are kept
  in `control/.interrupted-hire-<id>-<attempt>/` (reopened if recovery itself stopped, never overwritten) and an
  older pack it moved aside is put back. A marker from before the journal is never acted on.

Where it is enforced: the pre-action gate (`checks.py`), the worker at start (`worker.py`), and the broker on
every model, connector and push call, whether or not `hire.json` is present (`broker/broker.py`). On a model
call the broker sends exactly the signed prompt as the system message; anything the employee added after it
goes as an ordinary message, labelled as context; every tool call must be answered exactly once, right after
it, and its arguments must be plain JSON values; and the provider adapter checks, on every payload it
builds (retries too), that the signed text is still exactly the system text after the secret filter. A call
refused before anything was sent gives back its task step. The gate the broker runs judges the same
decision state the broker read. An installed pack is read from the control folder (at most `0750`, no
access-control list that grants rights, in the employee's control group); its path is resolved as the
system would, one name at a time, following only root's system links, and every folder on the way must be
owned by root or the owner and not writable by others. Provisioning checks the same access-control rule. An employee's
system prompt never includes workspace files (`SOUL.md`, `MEMORY.md` and the rest), and a resumed session's
system message is rebuilt. Tests: `tests/test_e7_*.py`; run `uv run pytest -q tests/test_e7_*.py`.

**What is not committed:** `pack.toml` and `pack.sig`. The owner generates both when signing a pack, with a
key that lives only in the owner's keychain:

    atlas emp pack sign role-packs/juno --version <version>

That lists the SHA-256 of every file in `pack.toml` and signs it. `atlas emp pack verify` checks a signed pack
(with the installed-pack rules for a `control/role-pack` folder, or with `--installed`, expecting the Atlas
owner, so it can be run from an administrator's shell);
hiring (`atlas emp hire`) signs a fresh copy and installs it, read-only, in the employee's control folder. Every change to a pack is a
new signature, and a new signature means a new evaluation run before the employee works again
(`docs/handoff/E6_CONTRACT.md`).

**Placeholder:** `juno/evaluation/pointer.toml` carries an all-zero `compat_sha256` until the evaluation suite
publishes its `COMPAT.json` (E6b). The suite refuses to run against the placeholder, so the real value has to be
put in before the first evaluation.

The design of Juno's pack is `docs/handoff/JUNO_ROLE_PACK.md`.
