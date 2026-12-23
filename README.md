# SigmaOS-seccomp

Seccomp-bpf syscall filter profile management for SigmaOS.

## Features

- **Profiles**: Named filter profiles per architecture
- **Default Actions**: allow/kill/kill-thread/errno/log-allow/log-block
- **Syscall Rules**: Per-syscall allow/block/errno/user-notif
- **Argument Matching**: Eq/Ne/Gt/Ge/Lt/Le/MaskedEq on syscall args
- **Evaluation**: First-match-wins rule evaluation with default fallback
- **Process Tracking**: Records which filters are applied to which PIDs
- **JSON Persistence**: `$XDG_STATE_HOME/sigmaos/seccomp.json`

## CLI

```
sigmaos-seccomp profiles
sigmaos-seccomp add <name> <arch> <default>
sigmaos-seccomp remove <name>
sigmaos-seccomp get <name>
sigmaos-seccomp allow <name> <nr>
sigmaos-seccomp block <name> <nr>
sigmaos-seccomp errno <name> <nr> <code>
sigmaos-seccomp eval <name> <nr>
sigmaos-seccomp record <pid> <profile>
sigmaos-seccomp path
```

## Build & Test

```sh
cargo build
cargo test
```

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-session-isolation](https://github.com/AaryanSinghChauhan09/SigmaOS-session-isolation) — session isolation
- [SigmaOS-sandbox](https://github.com/AaryanSinghChauhan09/SigmaOS-sandbox) — SigmaOS sandbox manager
- [SigmaOS-cgroup-manager](https://github.com/AaryanSinghChauhan09/SigmaOS-cgroup-manager) — cgroup v2 resource control management
