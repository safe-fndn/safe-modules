# Changelog

This changelog only contains changes starting from version 0.1.1

# Unreleased

## Expected addresses

- `AllowanceModule` at `TBD`

## Changes

### Security

#### Remove ECDSA Delegate Signatures

ECDSA signatures over secp256k1 are no longer considered secure, so the module no longer accepts them from delegates: ECDSA (`v == 27` or `v == 28`) and `eth_sign` (`v > 30`) signatures to `executeAllowanceTransfer` now revert, as does any `v` other than `0` or `1`. Delegates can instead authorize transfers with a contract signature (`v == 0`, see below), or by calling the module directly (i.e. `msg.sender`) with an empty signature or a 65-byte signature with `v == 1`.

This is a **breaking change** for delegates that are externally owned accounts and authorized transfers with signatures submitted by another account: they must now call the module themselves.

### General

#### Add Contract Signature Support

Delegates can now be contracts that authorize transfers with [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) signatures. `executeAllowanceTransfer` accepts a single contract signature (`v == 0`) in the [Safe signature format](https://docs.safe.global/advanced/smart-account-signatures): `r` is the signer contract, `s` is `65`, and the 65-byte static part is directly followed by the length-prefixed signature bytes, without padding. The signer contract's `isValidSignature(bytes32,bytes)` is called with the EIP-712 transfer hash, and must return `0x1626ba7e`. Contract signatures previously reverted.

#### Deploy with the EIP-7997 Deterministic Deployment Factory

The contracts are now deployed with the [EIP-7997](https://eips.ethereum.org/EIPS/eip-7997) deterministic deployment factory (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) instead of the [Safe Singleton Factory](https://github.com/safe-global/safe-singleton-factory). The Safe Singleton Factory is deployed to each new network with a transaction signed by a secp256k1 key, so whoever controls that key, or can forge its signatures, can deploy different code to the expected addresses on networks where the factory doesn't exist yet. The deployment task refuses to deploy unless the code at the factory address is the runtime code required by EIP-7997. It doesn't deploy the factory itself on networks where it doesn't exist yet, since the factory's keyless deployment transaction is also signed with secp256k1.

This changes the address of the `AllowanceModule`, even for unchanged contract code.

# Version 1.0.0

## Compiler settings

Solidity compiler: [0.7.6](https://github.com/ethereum/solidity/releases/tag/v0.7.6)

Solidity optimizer: disabled

## Expected addresses

- `AllowanceModule` at `0x691f59471Bfd2B7d639DCF74671a2d648ED1E331`

## Changes

### Security

#### Prevent Nonce Overflow in Allowance Module

Pull request: [#520](https://github.com/safe-fndn/safe-modules/pull/520)

Fixes a nonce overflow that would potentially allow replaying past allowance module transfers.

#### Revert on Failed Token Transfer

Issue: [#237](https://github.com/safe-fndn/safe-modules/issues/237)

Fixes an issue where the allowance would not revert as expected for ERC-20 token transfers that returned `false` instead of reverting, which is allowed by the ERC-20 standard (albeit discouraged). This would cause a delegate's allowance data to be updated despite the transfer failing.

Note that this fix requires additional Safe features introduced in v1.1.1+ and **breaks compatibility with Safe v1.0.0**.

### General

#### Prevent Delegate Deletion on Key Collision

Pull request: [#523](https://github.com/safe-fndn/safe-modules/pull/523)

Fixes the `removeDelegate` to revert in case of key collision, instead of removing the wrong delegate and leaving orphaned allowances.

#### Add Missing NatSpec Documentation

Pull request: [#525](https://github.com/safe-fndn/safe-modules/pull/525)

Add missing NatSpec documentation to the allowance module contract, improving overall documentation for the contracts.

# Version 0.1.1

## Compiler settings

Solidity compiler: [0.7.6](https://github.com/ethereum/solidity/releases/tag/v0.7.6)

Solidity optimizer: disabled

## Expected addresses

- `AllowanceModule` at `0xAA46724893dedD72658219405185Fb0Fc91e091C`

## Changes

### General

#### Fix the EIP-712 transfer typehash

Issue: [#70](https://github.com/safe-global/safe-modules/issues/70)

The typehash for the transfer was incorrect, making it impossible to use the module with EIP-712 signatures.

#### Add a check for `resetTimeMin` 

For recurring allowances, the `resetTimeMin` must be greater than 0. However, the check was missing, making it possible to specify a `resetTimeMin` of 0, resulting in a divide by zero error and the transaction consuming all gas.

The change was suggested by the [Ackee blockchain](https://ackee.xyz/) during the audit of the module.
