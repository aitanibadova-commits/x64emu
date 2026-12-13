# Security policy

## Supported versions

The latest release and the `main` branch receive fixes. Older releases do not; please upgrade.

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

- **GitHub:** use [private vulnerability reporting](https://github.com/aitanibadova-commits/x64emu/security/advisories/new)
  (Security tab → "Report a vulnerability"), or
- **Email:** aitanibadova@gmail.com with "security: x64emu" in the subject.

Include the version or commit, the steps or input that trigger the problem, and what you expected
instead. For crashes on crafted input, attach the smallest input you have, or a script that
generates it.

I will acknowledge the report, keep you updated while I work on a fix, and credit you in the
release notes unless you prefer otherwise. Please give me a reasonable time to release a fix
before disclosing details publicly.

## Scope

In scope for **x64emu**: any way for emulated code to reach the host: native execution, a real system call, file or network access, or a memory error in the emulator triggered by guest code or a crafted ELF/PE file.

Out of scope: problems that need an already-compromised machine or account, and findings from
automated scanners without a demonstrated impact.
