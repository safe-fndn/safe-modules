import { expect } from 'chai'
import { concat, MaxUint256, randomBytes, toBeHex, zeroPadValue } from 'ethers'
import hre, { deployments } from 'hardhat'

import execSafeTransaction from './test-helpers/execSafeTransaction'
import setup from './test-helpers/setup'

const MODE_WRONG_MAGIC_VALUE = 1
const MODE_REVERT = 2

/// Encodes a single Safe contract signature (`v == 0`): the 65-byte static part `{r}{s}{v}` with
/// `r` the signer and `s` the offset of the length-prefixed dynamic part, directly followed by the
/// unpadded dynamic part. `offset` and `length` can be overridden to build invalid encodings.
function encodeContractSignature(
  signer: string,
  data: Uint8Array | string,
  { offset = 65n, length }: { offset?: bigint; length?: bigint } = {},
): string {
  const dataLength = hre.ethers.getBytes(data).length
  return concat([zeroPadValue(signer, 32), toBeHex(offset, 32), '0x00', toBeHex(length ?? BigInt(dataLength), 32), data])
}

describe('AllowanceModule contractSignature', () => {
  const setupTests = deployments.createFixture(async ({ deployments }) => {
    const { safe, allowanceModule, token, owner, alice, bob, charlie } = await setup(deployments)

    const signer = await hre.ethers.deployContract('TestSignatureValidator')
    const signerAddress = await signer.getAddress()

    // add the contract signer as delegate, with an allowance
    await execSafeTransaction(safe, await allowanceModule.addDelegate.populateTransaction(signerAddress), owner)
    await execSafeTransaction(
      safe,
      await allowanceModule.setAllowance.populateTransaction(signerAddress, await token.getAddress(), 100, 0, 0),
      owner,
    )

    return { safe, allowanceModule, token, owner, alice, bob, charlie, signer, signerAddress }
  })

  const transferHash = async (
    { allowanceModule, safe, token }: Awaited<ReturnType<typeof setupTests>>,
    { to, amount, payment = 0, nonce }: { to: string; amount: number; payment?: number; nonce: number },
  ) => {
    const tokenAddress = await token.getAddress()
    return allowanceModule.generateTransferHash(await safe.getAddress(), tokenAddress, to, amount, tokenAddress, payment, nonce)
  }

  it('Executes a relayed transfer with a valid contract signature and pays the refund to tx.origin', async () => {
    const ctx = await setupTests()
    const { safe, allowanceModule, token, bob, charlie, signer, signerAddress } = ctx

    const signatureData = randomBytes(42)
    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 60, payment: 1, nonce: 1 }), signatureData)

    // charlie relays the transfer and receives the refund
    await expect(
      allowanceModule
        .connect(charlie)
        .executeAllowanceTransfer(
          safe,
          token,
          bob.address,
          60,
          token,
          1,
          signerAddress,
          encodeContractSignature(signerAddress, signatureData),
        ),
    )
      .to.emit(allowanceModule, 'ExecuteAllowanceTransfer')
      .withArgs(await safe.getAddress(), signerAddress, await token.getAddress(), bob.address, 60, 1)
      .to.emit(allowanceModule, 'PayAllowanceTransfer')
      .withArgs(await safe.getAddress(), signerAddress, await token.getAddress(), charlie.address, 1)

    expect(await token.balanceOf(safe)).to.equal(939)
    expect(await token.balanceOf(bob)).to.equal(60)
    expect(await token.balanceOf(charlie)).to.equal(1)

    const [, spent, , , nonce] = await allowanceModule.getTokenAllowance(safe, signerAddress, token)
    expect(spent).to.equal(61)
    expect(nonce).to.equal(2)
  })

  it('Executes a transfer with a large contract signature', async () => {
    // 5646 bytes, which is not a multiple of 32
    const ctx = await setupTests()
    const { safe, allowanceModule, token, bob, charlie, signer, signerAddress } = ctx

    const signatureData = randomBytes(5646)
    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 60, nonce: 1 }), signatureData)

    await allowanceModule
      .connect(charlie)
      .executeAllowanceTransfer(
        safe,
        token,
        bob.address,
        60,
        token,
        0,
        signerAddress,
        encodeContractSignature(signerAddress, signatureData),
      )

    expect(await token.balanceOf(bob)).to.equal(60)
  })

  it('Reverts on replay of a contract signature', async () => {
    const ctx = await setupTests()
    const { safe, allowanceModule, token, bob, charlie, signer, signerAddress } = ctx

    const signatureData = randomBytes(42)
    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 10, nonce: 1 }), signatureData)
    const signature = encodeContractSignature(signerAddress, signatureData)

    await allowanceModule.connect(charlie).executeAllowanceTransfer(safe, token, bob.address, 10, token, 0, signerAddress, signature)
    await expect(
      allowanceModule.connect(charlie).executeAllowanceTransfer(safe, token, bob.address, 10, token, 0, signerAddress, signature),
    ).to.be.revertedWith('invalid contract signature')

    expect(await token.balanceOf(bob)).to.equal(10)
  })

  it('Reverts on an invalid contract signature', async () => {
    const ctx = await setupTests()
    const { safe, allowanceModule, token, bob, signer, signerAddress } = ctx

    // signed for a different transfer
    const signatureData = randomBytes(42)
    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 59, nonce: 1 }), signatureData)
    await expect(
      allowanceModule.executeAllowanceTransfer(
        safe,
        token,
        bob.address,
        60,
        token,
        0,
        signerAddress,
        encodeContractSignature(signerAddress, signatureData),
      ),
    ).to.be.revertedWith('invalid contract signature')

    // different signature data for the same transfer
    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 60, nonce: 1 }), signatureData)
    await expect(
      allowanceModule.executeAllowanceTransfer(
        safe,
        token,
        bob.address,
        60,
        token,
        0,
        signerAddress,
        encodeContractSignature(signerAddress, randomBytes(42)),
      ),
    ).to.be.revertedWith('invalid contract signature')
  })

  it('Reverts when the contract signer returns the wrong magic value', async () => {
    const ctx = await setupTests()
    const { safe, allowanceModule, token, bob, signer, signerAddress } = ctx

    const signatureData = randomBytes(42)
    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 60, nonce: 1 }), signatureData)
    await signer.setMode(MODE_WRONG_MAGIC_VALUE)

    await expect(
      allowanceModule.executeAllowanceTransfer(
        safe,
        token,
        bob.address,
        60,
        token,
        0,
        signerAddress,
        encodeContractSignature(signerAddress, signatureData),
      ),
    ).to.be.revertedWith('invalid contract signature')
  })

  it('Reverts when the contract signer reverts', async () => {
    const ctx = await setupTests()
    const { safe, allowanceModule, token, bob, signer, signerAddress } = ctx

    const signatureData = randomBytes(42)
    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 60, nonce: 1 }), signatureData)
    await signer.setMode(MODE_REVERT)

    await expect(
      allowanceModule.executeAllowanceTransfer(
        safe,
        token,
        bob.address,
        60,
        token,
        0,
        signerAddress,
        encodeContractSignature(signerAddress, signatureData),
      ),
    ).to.be.revertedWithCustomError(signer, 'Reverted')
  })

  it('Reverts when the contract signer is not the delegate', async () => {
    const ctx = await setupTests()
    const { safe, allowanceModule, token, alice, bob, signerAddress } = ctx

    // a contract signer that is not a delegate of the Safe
    const other = await hre.ethers.deployContract('TestSignatureValidator')
    const otherAddress = await other.getAddress()
    const signatureData = randomBytes(42)
    await other.sign(await transferHash(ctx, { to: bob.address, amount: 60, nonce: 1 }), signatureData)

    // signature for the delegate's allowance from a different contract signer
    await expect(
      allowanceModule.executeAllowanceTransfer(
        safe,
        token,
        bob.address,
        60,
        token,
        0,
        signerAddress,
        encodeContractSignature(otherAddress, signatureData),
      ),
    ).to.be.revertedWith('expectedDelegate == signer && delegates[address(safe)][uint48(signer)].delegate == signer')

    // alice is a delegate with an allowance, but did not sign
    await execSafeTransaction(safe, await allowanceModule.addDelegate.populateTransaction(alice.address), ctx.owner)
    await execSafeTransaction(safe, await allowanceModule.setAllowance.populateTransaction(alice.address, token, 100, 0, 0), ctx.owner)
    await expect(
      allowanceModule.executeAllowanceTransfer(
        safe,
        token,
        bob.address,
        60,
        token,
        0,
        alice.address,
        encodeContractSignature(otherAddress, signatureData),
      ),
    ).to.be.revertedWith('expectedDelegate == signer && delegates[address(safe)][uint48(signer)].delegate == signer')
  })

  it('Executes a transfer with an empty contract signature', async () => {
    const ctx = await setupTests()
    const { safe, allowanceModule, token, bob, signer, signerAddress } = ctx

    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 60, nonce: 1 }), '0x')
    await allowanceModule.executeAllowanceTransfer(
      safe,
      token,
      bob.address,
      60,
      token,
      0,
      signerAddress,
      encodeContractSignature(signerAddress, '0x'),
    )

    expect(await token.balanceOf(bob)).to.equal(60)
  })

  it('Reverts when the contract signature offset is not 65', async () => {
    const ctx = await setupTests()
    const { safe, allowanceModule, token, bob, signer, signerAddress } = ctx

    const signatureData = randomBytes(42)
    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 60, nonce: 1 }), signatureData)

    for (const offset of [0n, 1n, 32n, 64n, 66n, 97n, 107n, 2n ** 64n, MaxUint256]) {
      await expect(
        allowanceModule.executeAllowanceTransfer(
          safe,
          token,
          bob.address,
          60,
          token,
          0,
          signerAddress,
          encodeContractSignature(signerAddress, signatureData, { offset }),
        ),
      ).to.be.revertedWith('s == 65')
    }
  })

  it('Reverts on non-canonical contract signature encodings', async () => {
    const ctx = await setupTests()
    const { safe, allowanceModule, token, bob, signer, signerAddress } = ctx

    const signatureData = randomBytes(42)
    await signer.sign(await transferHash(ctx, { to: bob.address, amount: 60, nonce: 1 }), signatureData)
    const signature = encodeContractSignature(signerAddress, signatureData)

    for (const invalid of [
      // trailing bytes
      concat([signature, '0x00']),
      concat([signature, randomBytes(32)]),
      // ABI-style zero padding of the signature data to a multiple of 32 bytes
      concat([signature, new Uint8Array(22)]),
      // length too large for the dynamic part
      encodeContractSignature(signerAddress, signatureData, { length: 43n }),
      encodeContractSignature(signerAddress, signatureData, { length: 2n ** 64n }),
      encodeContractSignature(signerAddress, signatureData, { length: MaxUint256 }),
      // length too small for the dynamic part
      encodeContractSignature(signerAddress, signatureData, { length: 41n }),
      encodeContractSignature(signerAddress, signatureData, { length: 0n }),
      // dynamic part too short to hold the length
      concat([zeroPadValue(signerAddress, 32), toBeHex(65, 32), '0x00']),
      concat([zeroPadValue(signerAddress, 32), toBeHex(65, 32), '0x00', new Uint8Array(31)]),
    ]) {
      await expect(
        allowanceModule.executeAllowanceTransfer(safe, token, bob.address, 60, token, 0, signerAddress, invalid),
      ).to.be.revertedWith('signatures.length == 97 + contractSignature.length')
    }
  })

  it('Reverts on signatures longer than 65 bytes that are not contract signatures', async () => {
    const { safe, allowanceModule, token, bob, charlie, signerAddress } = await setupTests()

    for (const [v, message] of [
      ['01', 'signatures.length == 65'],
      ['1b', 'v == 0 || v == 1'],
      ['1f', 'v == 0 || v == 1'],
    ]) {
      await expect(
        allowanceModule
          .connect(charlie)
          .executeAllowanceTransfer(safe, token, bob.address, 60, token, 0, signerAddress, `0x${'00'.repeat(64)}${v}${'00'.repeat(32)}`),
      ).to.be.revertedWith(message)
    }
  })

  it('Reverts on signatures shorter than 65 bytes', async () => {
    const { safe, allowanceModule, token, bob, signerAddress } = await setupTests()

    await expect(
      allowanceModule.executeAllowanceTransfer(safe, token, bob.address, 60, token, 0, signerAddress, `0x${'00'.repeat(64)}`),
    ).to.be.revertedWith('signatures.length >= 65')
  })
})
