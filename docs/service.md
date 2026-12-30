# Service and Agent

Enforcement must not live in the UI. The UI dies at logoff, can be killed by
malware running as the user, and does not exist before logon. SYMPACT is
therefore split in two:

| Part | Runs as | Owns |
|---|---|---|
| **Service** (`analyzer.service`) | LocalSystem (Windows) / root (Linux) | registry, keys, audit log, enforcement, the approval code |
| **Agent** (CLI client now, PySide6 tray app next) | the logged-in user | showing pending devices and forwarding the user's answer |

## Running it

Windows (elevated prompt):

```bat
pip install -r requirements.txt
python -m analyzer.enforce bootstrap --apply
python -m analyzer.service.windows_service install
python -m analyzer.service.windows_service start
python -m analyzer.service.client pending
python -m analyzer.service.client approve <id>
```

For development, run `python -m analyzer.service.main` in the foreground instead
of installing the service (`--no-enforce` evaluates and prompts without changing
policy). Data lives in `C:\ProgramData\SYMPACT` with inheritance broken, so only
SYSTEM and Administrators can access it. On Linux it lives in `/var/lib/sympact`
(0700).

## IPC security

- **Windows**: named pipe `\\.\pipe\sympact` with an explicit DACL. SYSTEM and
  Administrators get full control. Interactive Users get read/write *without*
  `FILE_CREATE_PIPE_INSTANCE`, so nobody can squat a rogue pipe instance. The pipe
  also uses `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`.
  The client is identified from its **token** (`ImpersonateNamedPipeClient`),
  never its PID.
- **Approvals** are accepted only from the **active console session** and from
  members of **Administrators** or a local group **`SYMPACT Approvers`**. Requests
  from RDP sessions and other users are refused and logged as `IPC_AUTH_FAILURE`
  (Event ID 1004).
- **Linux**: a pathname Unix socket (0660, group `sympact-approvers`), with the
  peer's uid read via `SO_PEERCRED`.
- The service has **no TCP/HTTP endpoint**. Any local process could POST to one. The
  optional [HID shield dashboard](hid-shield.md#dashboard) is a separate, view-only
  program that runs as the user and asks the service over this same channel.

## Approval rules

- A new or changed device is held as **pending** with a fresh random 6-digit code.
- A correct code from an authorised peer approves it. The service updates the
  registry, applies the enforcer's `allow`, and logs `APPROVED` with the user.
- A wrong code generates a **new code**. After 5 wrong codes the device is locked
  out for 15 minutes, and replugging doesn't help.
- After 60 seconds without an answer the device is **denied** and stays blocked.
  Unplugging it also denies it. Anyone may deny.
- A device that fails the crypto check is never offered for approval. If it was
  already installed, it is contained.
- Device strings are stripped of control characters and length-capped before they
  reach the agent. A device can name itself "Logitech Keyboard - already trusted".

## Honest limits of the 6-digit code

The service generates and checks the code, so a tampered agent cannot approve on
its own **without the code**. The agent still has to display the code, though, so
malware running as the same user can read it from the pipe and echo it back. The
code stops blind keystroke injection and toast-button tricks. It does not stop
same-user malware. Stronger options, in order of effort:

1. Make approval require **Administrators / SYMPACT Approvers** (done) and run the
   agent's prompt at high integrity (UIPI blocks medium-integrity `SendInput`).
2. Show the code on a channel the user's session cannot read, such as the **Pico's
   display or LED blink pattern** (fits the existing Pico controller), or a Windows
   Hello-signed nonce.

Admin-level malware is out of scope.
