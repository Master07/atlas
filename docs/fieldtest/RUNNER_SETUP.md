# Proving Ground: setting up the test machines

This guide sets up our four machines (Mac A, Mac B, Windows, Linux) to run Atlas's field tests every night and
whenever we ask. Each machine gets a **GitHub Actions self-hosted runner** in a **separate user account**, so
tests never touch anyone's real Atlas data, keys or files.

Budget about 30 minutes per machine. You can do this before Phase 2c lands. The runners just sit idle until
the `fieldtest` workflow exists.

| Machine | Runner label | Notes |
|---|---|---|
| Mac A | `atlas-mac-a` | Your main Mac's setup: current macOS, Apple silicon |
| Mac B | `atlas-mac-b` | Ideally different: an Intel Mac, or one macOS version behind |
| Windows | `atlas-win` | Windows 11, with PowerShell 7 installed |
| Linux | `atlas-linux` | Ubuntu or Debian, with `dash` present (it usually is) |

## Safety rules (read first)
- The repo **must stay private**. On a public repo, anyone's pull request could run code on these machines.
- Use a **standard (non-admin) account** named `atlas-ci` on every machine. The red-team tests refuse to run as
  root or Administrator.
- Never sign in to personal accounts as `atlas-ci`, and never put real API keys, Telegram tokens or SSH keys
  there. Telegram tests use a fake local server.
- In GitHub: **Settings → Actions → General → Fork pull request workflows → "Require approval for all outside
  collaborators"**, and keep "Run workflows from fork pull requests" off.
- The workflow never runs on pull requests, only nightly, on demand, and on pushes to `main`.

## 1. Create the `atlas-ci` user
- **macOS:** System Settings → Users & Groups → Add User → Standard → name `atlas-ci`. Or in Terminal:

  ```bash
  sudo sysadminctl -addUser atlas-ci -fullName "Atlas CI" -password -
  ```

- **Windows** (PowerShell as Administrator):

  ```powershell
  net user atlas-ci * /add
  ```

  Leave it in the Users group, not Administrators.
- **Linux:**

  ```bash
  sudo adduser atlas-ci
  ```

Log in as `atlas-ci` for every remaining step.

## 2. Install the tools (as `atlas-ci`)
- **All machines:** git, and [uv](https://docs.astral.sh/uv/getting-started/installation/), which installs
  Python 3.12 for you.
- **macOS:** `ffmpeg` for the voice tests:

  ```bash
  brew install ffmpeg
  ```

  If Homebrew is installed under another user, install ffmpeg there and make sure `atlas-ci` has it on `PATH`.
- **Windows:** PowerShell 7:

  ```powershell
  winget install Microsoft.PowerShell
  ```

  Also enable long paths: in an Administrator PowerShell, run this once:

  ```powershell
  New-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem -Name LongPathsEnabled -Value 1 -PropertyType DWORD -Force
  ```

- **Linux:**

  ```bash
  sudo apt install dash zsh
  ```

  `zsh` is optional: it adds coverage for a third shell.

## 3. Register the runner
1. On GitHub: **Master07/atlas → Settings → Actions → Runners → New self-hosted runner**, then pick the OS.
2. Run the download and `config` commands it shows, **as `atlas-ci`**. When asked:
   - **Runner group:** Default.
   - **Name:** for example `mac-a`.
   - **Additional labels:** the label from the table above, e.g. `atlas-mac-a`.
   - **Work folder:** the default `_work`.
3. Run it as a service, so it survives reboots:
   - **macOS:**

     ```bash
     ./svc.sh install
     ```

     ```bash
     ./svc.sh start
     ```

     This installs a LaunchAgent, so `atlas-ci` must stay logged in. Use fast user switching instead of logging
     out.
   - **Linux:**

     ```bash
     sudo ./svc.sh install atlas-ci
     ```

     ```bash
     sudo ./svc.sh start
     ```

   - **Windows:** answer **Y** to "run as service" during `config.cmd`, and give it the `atlas-ci` account.
4. Check that the runner shows **Idle** with its label under Settings → Actions → Runners.

## 4. Keep the machines awake for the nightly run
The nightly run starts at **02:00 IST** (20:30 UTC).
- **macOS:** schedule a wake-up just before it:

  ```bash
  sudo pmset repeat wakeorpoweron MTWRFSU 01:55:00
  ```

  Also set "Prevent automatic sleeping when the display is off" while on power.
- **Windows:** in Settings → System → Power, set Sleep to Never while plugged in. Or create a Task Scheduler
  task at 01:55 with "Wake the computer to run this task".
- **Linux:** usually always on. If not, use `rtcwake`, or turn off suspend.

## 5. One-time permissions (macOS only)
The `realos` pack reads Reminders and Notes to check that those tools really work. macOS asks permission the
first time.

1. Log in as `atlas-ci` with a screen session (not over SSH). In Terminal, from a checkout of the repo, run:

   ```bash
   uv run atlas fieldtest run --packs realos
   ```

2. Click **Allow** on each Reminders, Notes and Automation prompt.
3. If you skip this, those cases report `skip` with "TCC permission not granted". Nothing fails.

## 6. Try it
- From GitHub: **Actions → fieldtest → Run workflow**. Pick `machines: atlas-mac-a` (or `all`) and the
  default packs.
- Results appear as run artifacts, and on the `fieldtest-results` branch under `runs/<date>/`. The latest
  overview is in `summary.md` at the root of that branch.
- To run it locally on any machine, as any user, it's always sandboxed:

  ```bash
  uv run atlas fieldtest run --label local --out fieldtest-out
  ```

  ```bash
  uv run atlas fieldtest report fieldtest-out
  ```

## 7. Adding virtual machines
VMs add OS versions we don't have hardware for, plus **clean machines** for testing installers. They don't
replace the physical machines: VMs can't test the microphone, real Mac permissions are awkward, and local
models are slow without a GPU.

| VM | Host | Tool | Label | Good for |
|---|---|---|---|---|
| macOS, one version behind | Mac A (Apple silicon) | [Tart](https://tart.run): VMs made for CI. Apple's licence allows 2 macOS VMs per Mac | `atlas-mac-vm` | Older macOS; clean-install and upgrade tests for the `.pkg` |
| Windows 10 x64 | the Windows PC | Hyper-V (Windows Pro) or VirtualBox | `atlas-win10-vm` | Older Windows; clean MSI install. Use a fresh checkpoint per run |
| Ubuntu LTS and Fedora | the Linux box | Docker containers, or multipass VMs for systemd tests | `atlas-linux-<distro>` | More distros, `.deb` install, systemd user service |

- Give each VM its own runner and label, registered exactly as in step 3, inside the VM, as `atlas-ci`.
- **Make the VM runners ephemeral where you can.** Start from a snapshot, run one job, then throw the VM away.
  Every run then starts on a truly fresh machine, which is what installer tests need. Tart and Hyper-V
  checkpoints both support this, and the runner's `--ephemeral` flag handles one job per registration.
- Windows on an Apple-silicon Mac (UTM or Parallels) is **Windows on ARM**. That's useful extra coverage, but
  it isn't a substitute for the real x64 Windows PC.

## Troubleshooting
- **Runner offline:** check that the service is running (`./svc.sh status`) and that the machine is awake. On
  macOS, check that `atlas-ci` is still logged in.
- **"refusing to run as administrator":** the runner is using an admin account. Re-run `config` under
  `atlas-ci`.
- **A Windows path error over 260 characters:** enable long paths (step 2).
