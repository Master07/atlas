# Setup notes

- Commands run in a sandbox with no network: no package installs, no localhost services, no keychain.
- Git hooks and repository-local git settings are off; run every check yourself (P4).
- Tests use SQLite (`TEST_DB=sqlite`); there is no external database.
- Write only inside the task folder and the temporary folder you are given.
- A sandbox refusal is not a bug in the repository: if a command is refused, read the refusal, and use
  p6-when-stuck if the task can't be done without it.
