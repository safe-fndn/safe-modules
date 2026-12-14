# Plan: PQ/AI readiness

Component: `modules/passkey`, `modules/allowances`, `modules/recovery`, `modules/4337`, `examples/4337-passkeys`, CI workflows.

---

## Overview

Recent findings from major AI labs suggest that P-256 should no longer be considered secure. We **assume** secp256k1 is similarly weak. Hash functions are assumed to remain secure. This epic changes the modules in this repository to match:

1. **Remove passkey support.** The passkey module (and its example) is P-256 only and cannot be made secure, so we remove it instead of continuing to maintain it.
2. **Allowances: remove ECDSA delegate signatures.** Delegates authorize only by calling the module directly.
3. **Recovery: document ECDSA guardian keys.** The fix itself (EIP-1271-only guardian signatures) belongs in `candide-contracts`, and we are asking the Candide team to make it. This epic only documents the situation. Bumping the pinned commit is out of scope here, because there is no date yet for the upstream change.
4. **4337: document, and test with leanSPHINCS signatures.** Document what the module does and doesn't cover. Check that Safes with `LeanSphincsSigner` owners (from `safe-smart-account` v1.6.0) work end to end, and measure gas.
5. **Deployments: move from the Safe Singleton Factory to the EIP-7997 factory** (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) for the maintained packages.

Documentation wording rule for every phase: be factual about what was found, and don't prescribe setups. Say which keys or signatures should no longer be considered secure, and say that secp256k1 is an assumption. Don't claim a general impact on a user's setup, because it depends on the setup.

---

## Architecture Decision

- **Passkey is removed, not deprecated.** We will not keep supporting it. The code stays in git history (last release tag `passkey/v0.2.1-1`), and contracts that are already deployed are unaffected.
- **Allowance delegates authorize only via `msg.sender`.** `recoverSignature` keeps the empty signature and `v == 1`, and reverts for every other `v`. This is a breaking change and needs a new module version.
- **Recovery fixes go upstream.** `modules/recovery` only re-exports `candide-contracts`. We don't fork or patch it here.
- **The 4337 module needs no contract change.** It relies on `Safe.checkSignatures`, so EIP-1271 owners such as `LeanSphincsSigner` already work. We only add tests, benchmarks and docs.
- **Deployments use the EIP-7997 factory**, mirroring `safe-smart-account`. We drop `deterministicDeployment` (hardhat-deploy defaults to `0x4e59…956C`), and the deploy task checks the factory's runtime code hash. New chains get the Safe Singleton Factory through a pre-signed secp256k1 transaction, so if that key is compromised, the canonical addresses on chains that don't have the factory yet can be taken. All deployment addresses change.

### Alternatives Considered

- **Deprecating passkey instead of removing it:** rejected. Keeping unsupported code in the tree, with its CI and Certora jobs, costs us maintenance for no benefit.
- **Supporting EIP-1271 delegates (`v == 0`) in the allowance module:** that would let a `LeanSphincsSigner` be a delegate directly. It isn't required here, so it's left as a possible follow-up.
- **Patching `SocialRecoveryModule` in this repo:** rejected. Upstream owns the contract.

---

## Tech Specs

### Passkey removal
- Delete `modules/passkey/` and `examples/4337-passkeys/`.
- Delete `.github/workflows/{ci_passkey,ci_passkey_example,certora_passkey}.yml`.
- Root `README.md`: remove both links, and add a note that passkey support was removed. The note states the P-256 finding, points to tag `passkey/v0.2.1-1`, and mentions the leanSPHINCS signer in `safe-smart-account` v1.6.0 as an alternative.
- Regenerate `pnpm-lock.yaml`. No other workspace package depends on `@safe-global/safe-passkey`.

### Allowances
- `AllowanceModule.sol` `recoverSignature`: remove the `v > 30` (`eth_sign`) and ECDSA branches. Accept an empty signature or a 65-byte signature with `v == 1`, and revert otherwise. Update the NatSpec to match.
- Tests: replace the delegate signing in `test/allowanceSingle.spec.ts`, `test/nonceOverflow.spec.ts` and `test/test-helpers/execAllowanceTransfer.ts` with direct calls from the delegate. Add tests that `v == 0`, `v == 27/28` and `v > 30` revert.
- CHANGELOG and README: describe the breaking change factually.

### Recovery
- README and CHANGELOG: guardian signatures are checked with `SignatureChecker` (ECDSA first, then EIP-1271), so ECDSA guardian keys should not be considered secure under these findings. Recovery is delayed, and during the delay the Safe's owners can cancel a recovery they didn't intend.

### 4337
- Docs (README and `docs/`): user operations run through the module path, so transaction guards don't apply to them. Signatures are validated with `Safe.checkSignatures`, so ECDSA and P-256 owner signatures should not be considered secure.
- Dev dependency: a `safe-smart-account` v1.6.0 (pre-)release that contains `LeanSphincsSigner` and `LeanSphincsSignerFactory`.
- E2E test: a Safe owned by `LeanSphincsSigner`s, threshold 1 and 2, with `v == 0` contract signatures carrying 5646-byte payloads. It covers:
  - `_checkSignaturesLength` (`Safe4337Module.sol:236`) accepting the signatures;
  - the local bundler (`packages/4337-local-bundler`) accepting user operations of this size.
- Gas: add benchmarks under `test/gas` for `verificationGasLimit`, calldata and pre-verification gas with 1 and 2 leanSPHINCS owners, and document the recommended limits.
- Signature encoding helpers (`modules/4337/src/utils`, `packages/4337-provider`): fix them if the E2E test shows they encode large `v == 0` dynamic parts incorrectly.

### Deployments (4337, allowances, recovery)
- `hardhat.config.ts`: remove `getSingletonFactoryInfo` and `deterministicDeployment`, and drop the `@safe-global/safe-singleton-factory` dependency.
- Deploy task: before deploying, check that the code at `0x4e59…956C` has the expected runtime code hash. Deploy only where the factory is a predeploy or is already deployed.
- Update the expected addresses in the docs.

---

## Implementation Phases

The work is split into **independent PRs** (Phases 1–5), a **4337 side stack** (Phases S1–S2), and a final cleanup (Phase 6).

- **Phases 1–5:** each PR branches directly off `main`, with no stacking, so they can be reviewed and merged in any order.
- **4337 side stack:** S1 branches off `main`, and S2 is stacked on S1. It depends on a `safe-smart-account` v1.6.0 pre-release, and minor changes to those contracts are still expected. The PRs can therefore be opened and reviewed early, then updated and merged once v1.6.0 settles, without holding up Phases 1–5.
- **Phase 6:** after everything else has merged.

### Phase 1: Remove passkey (PR)
Everything listed under *Passkey removal*. The diff is large, but almost all of it is deletions.

### Phase 2: Allowances: remove ECDSA delegate signatures (PR)
The contract change, test updates, CHANGELOG and README. Release it together with Phase 5 as one new module version.

### Phase 3: Recovery: document ECDSA guardian keys (PR)
Docs only: README and CHANGELOG.

### Phase 4: 4337: document the module path and signature validation (PR)
Docs only: README and `docs/`.

### Phase 5: Deploy via EIP-7997 (PR)
One PR covering 4337, allowances and recovery: the config change, the factory code-hash check, and the new expected addresses.

### Phase 6: Remove this epic (PR)
Delete `epics/2026_12_14_pqai_readiness.md`. *Waits for Phases 1–5 and the 4337 side stack.*

### Phase S1: 4337: leanSPHINCS E2E test (PR, side stack off `main`)
- Add the `safe-smart-account` v1.6.0 (pre-)release dev dependency.
- Add an E2E test with Safes owned by `LeanSphincsSigner`s, threshold 1 and 2. It covers the signature-length check and bundler acceptance.
- Fix the contract-signature encoding helpers (`modules/4337/src/utils`, `packages/4337-provider`) if the test shows they encode large `v == 0` dynamic parts incorrectly.

### Phase S2: 4337: leanSPHINCS gas benchmarks and recommended limits (PR, on top of S1)
Gas benchmarks under `test/gas` for 1 and 2 leanSPHINCS owners, and the recommended limits documented from the results.

---

## Deviations

Changes that came up during implementation. Where they conflict with the rest of this specification, these entries win.

### Phase 1

- No removal note in the README or a CHANGELOG: the README only loses the two links, and the removal is recorded in git history. `LeanSphincsSigner` is not referenced anywhere in docs, because it is an unaudited contract.
- No root config needed changes beyond the README, the lockfile and the three workflows. The ignore lists use workspace globs, and no other file referenced passkey.
- Regenerating `pnpm-lock.yaml` also adds `optional: true` to a few packages that are now only reached through optional peers (`@swc/counter`, `@swc/types`, `@types/estree`, `@types/prop-types`, `@types/react`, `csstype`, `rollup`). No versions changed.

## Open Questions and Assumptions

- **Assumption:** secp256k1 is as weak as P-256 is suggested to be. Hashes stay secure.
- **Assumption:** in Safe v1.6.0, `LeanSphincsSigner` signatures are 5646 bytes and are passed as Safe contract signatures (`v == 0`). Per-owner signature type masks are not shipping in v1.6.0.
- **Maintainer actions, not done in these PRs:** `npm deprecate` the published passkey package(s), and handle any passkey entries in the deployments repo.
- **Out of scope:** bumping `candide-contracts` to EIP-1271-only guardian signatures. There is no date yet for the upstream change, so it will be a separate follow-up PR.
- **Open:** whether the EIP-7997 factory is available (as a predeploy or already deployed) on every chain where these modules are currently deployed.
- **Open:** which version number to use for the breaking allowances release (Phases 2 and 5).
