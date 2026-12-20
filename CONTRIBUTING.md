# Contributing

## Ground rules
- Never weaken a contract or proof to make a build pass; fix the code or the invariant.
- Every claim in the README status table needs a command that reproduces it.
- A feature that is not implemented is not listed as a feature.
- Add a negative test (a false claim that must be rejected) next to each new proof.
- Do not commit build output, caches or credentials.

## Workflow
1. Branch from `main`.
2. `rattle-package test` (unproved, fast) and `rattle-package verify` (proofs; needs the full toolchain image).
3. Update `CHANGELOG.md`; open a pull request.

By contributing you agree that your work is licensed under Apache-2.0.
