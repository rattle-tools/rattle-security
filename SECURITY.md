# Security policy

## Reporting
Report vulnerabilities in this project privately through GitHub's "Report a vulnerability" (Security tab).
Please do not open public issues for them. Issues in Rattle itself belong to the upstream project.

## What this project does and does not claim
- Unofficial and experimental. Not affiliated with Anthropic.
- Upstream states that Rattle is not security audited and must not be used to verify untrusted or
  malicious code. The same applies here.
- "Verified" in this repository means only what the README's status table says: a named function
  whose proof obligations were discharged by the pinned compiler (`rattle-package verify`).
  A passing proof is a statement about the stated contract, under upstream's threat model.
  It is not an audit, and the compiler binary itself is not verified.
- Not production ready. Linux x86-64 with AVX2 only.
