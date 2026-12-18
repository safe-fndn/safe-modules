// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity >=0.8.0 <0.9.0;

/// @dev A test ERC-1271 signer. Signatures are "signed" by registering them for a hash, and
///      `isValidSignature` returns the magic value only for the registered signature. The contract
///      can also be configured to return a wrong magic value or to revert.
contract TestSignatureValidator {
    enum Mode {
        Valid,
        WrongMagicValue,
        Revert
    }

    error Reverted();

    Mode public mode;
    mapping(bytes32 => bytes32) public signatures;

    function setMode(Mode newMode) external {
        mode = newMode;
    }

    function sign(bytes32 hash, bytes calldata signature) external {
        signatures[hash] = keccak256(signature);
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue) {
        if (mode == Mode.Revert) {
            revert Reverted();
        } else if (mode == Mode.WrongMagicValue) {
            return 0x20c13b0b;
        }

        bytes32 signatureHash = signatures[hash];
        if (signatureHash != bytes32(0) && signatureHash == keccak256(signature)) {
            return 0x1626ba7e;
        }
        return 0xffffffff;
    }
}
