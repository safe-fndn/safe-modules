# Changelog

# Unreleased

## Changes

### Security

- Documented that guardian ECDSA keys should not be considered secure, as ECDSA signatures over secp256k1 are no longer considered secure. Guardian signatures are checked with `SignatureChecker`, which accepts ECDSA signatures. The contracts are unchanged.

### General

- Using the [`safe-singleton-factory`](https://github.com/safe-global/safe-singleton-factory) to deploy contracts.

# Version 0.1.0

## Compiler settings

Solidity compiler: [0.8.20](https://github.com/ethereum/solidity/releases/tag/v0.8.20)

Solidity optimizer: enabled via IR with 1.000.000 runs

## Recovery Period

The recovery period is 14 days.

## Expected addresses

- `SocialRecoveryModule` at `0x4Aa5Bf7D840aC607cb5BD3249e6Af6FC86C04897`

## Changes

### General

- Initial release of the social recovery module.
