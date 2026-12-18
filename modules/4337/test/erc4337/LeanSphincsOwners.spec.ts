import { expect } from 'chai'
import { deployments, ethers } from 'hardhat'
import { getSafe4337Module, getEntryPoint, getFactory, getSafeModuleSetup, getSafeL2Singleton } from '../utils/setup'
import { buildSignatureBytes } from '../../src/utils/execution'
import { buildPackedUserOperationFromSafeUserOperation, buildSafeUserOpTransaction } from '../../src/utils/userOp'
import { chainId } from '../utils/encoding'
import { GlobalConfig } from '../../src/utils/safe'
import {
  LEAN_SPHINCS_SIGNATURE_LENGTH,
  deploySafeSmartAccountContracts,
  setupLeanSphincsSafe,
  signSafeOpWithLeanSphincs,
} from '../utils/leanSphincs'

describe('Safe4337Module - leanSPHINCS owners', () => {
  // Generous limits: each leanSPHINCS signature is verified on-chain, see the gas benchmarks for actual values.
  const gasLimits = {
    verificationGasLimit: 2_000_000,
    preVerificationGas: 300_000,
  }

  const setupTests = deployments.createFixture(async ({ deployments }) => {
    await deployments.fixture()

    const [user, relayer] = await ethers.getSigners()
    const entryPoint = await getEntryPoint()
    const module = await getSafe4337Module()
    const safeModuleSetup = await getSafeModuleSetup()

    const globalConfig = async (singleton: string, proxyFactory: string): Promise<GlobalConfig> => ({
      safeSingleton: singleton,
      entryPoint: await entryPoint.getAddress(),
      erc4337module: await module.getAddress(),
      proxyFactory,
      safeModuleSetup: await safeModuleSetup.getAddress(),
      proxyCreationCode: await (await ethers.getContractAt('SafeProxyFactory', proxyFactory)).proxyCreationCode(),
      chainId: Number(await chainId()),
    })

    const safeSmartAccount = await deploySafeSmartAccountContracts(user)
    const globalConfigs = {
      // Safe v1.4.1 calls the legacy EIP-1271 `isValidSignature(bytes,bytes)` of contract owners.
      'Safe v1.4.1': await globalConfig(await (await getSafeL2Singleton()).getAddress(), await (await getFactory()).getAddress()),
      // Newer Safe versions call the EIP-1271 `isValidSignature(bytes32,bytes)` of contract owners.
      'Safe from the safe-smart-account dependency': await globalConfig(
        await safeSmartAccount.singleton.getAddress(),
        await safeSmartAccount.proxyFactory.getAddress(),
      ),
    }

    return {
      user,
      relayer,
      entryPoint,
      globalConfigs,
    }
  })

  type SafeVersion = keyof Awaited<ReturnType<typeof setupTests>>['globalConfigs']

  const setupSafe = async (safeVersion: SafeVersion, count: number, threshold: number) => {
    const { user, relayer, entryPoint, globalConfigs } = await setupTests()
    const globalConfig = globalConfigs[safeVersion]
    const { owners, safe } = await setupLeanSphincsSafe({ deployer: user, count, threshold, globalConfig })

    await user.sendTransaction({ to: safe.address, value: ethers.parseEther('1.0') }).then((tx) => tx.wait())
    const safeOp = buildSafeUserOpTransaction(
      safe.address,
      user.address,
      ethers.parseEther('0.5'),
      '0x',
      await entryPoint.getNonce(safe.address, 0),
      await entryPoint.getAddress(),
      false,
      false,
      {
        initCode: safe.getInitCode(),
        ...gasLimits,
      },
    )
    const signatures = await Promise.all(
      owners.map((owner) => signSafeOpWithLeanSphincs(owner, globalConfig.erc4337module, safeOp, globalConfig.chainId)),
    )

    return { user, relayer, entryPoint, safe, safeOp, signatures }
  }

  for (const safeVersion of ['Safe v1.4.1', 'Safe from the safe-smart-account dependency'] as const) {
    describe(safeVersion, () => {
      for (const { count, threshold } of [
        { count: 1, threshold: 1 },
        { count: 2, threshold: 2 },
      ]) {
        describe(`${threshold} of ${count} owners`, () => {
          it('should deploy the Safe and execute a user operation', async () => {
            const { user, relayer, entryPoint, safe, safeOp, signatures } = await setupSafe(safeVersion, count, threshold)

            const signature = buildSignatureBytes(signatures)
            expect(ethers.dataLength(signature)).to.equal(threshold * (65 + 32 + LEAN_SPHINCS_SIGNATURE_LENGTH))

            const userOp = buildPackedUserOperationFromSafeUserOperation({ safeOp, signature })
            const balance = await ethers.provider.getBalance(user.address)
            expect(ethers.dataLength(await ethers.provider.getCode(safe.address))).to.equal(0)
            await entryPoint
              .connect(relayer)
              .handleOps([userOp], relayer.address)
              .then((tx) => tx.wait())
            expect(ethers.dataLength(await ethers.provider.getCode(safe.address))).to.not.equal(0)

            const safeContract = await ethers.getContractAt('SafeL2', safe.address)
            expect([...(await safeContract.getOwners())]).to.have.members(signatures.map(({ signer }) => signer))
            expect(await safeContract.getThreshold()).to.equal(threshold)
            expect(await ethers.provider.getBalance(user.address)).to.equal(balance + ethers.parseEther('0.5'))
          })

          it('should reject signatures with additional bytes', async () => {
            const { relayer, entryPoint, safeOp, signatures } = await setupSafe(safeVersion, count, threshold)

            // `checkSignatures` ignores the trailing byte, so only `_checkSignaturesLength` rejects the signature.
            const signature = ethers.concat([buildSignatureBytes(signatures), '0x00'])
            const userOp = buildPackedUserOperationFromSafeUserOperation({ safeOp, signature })
            await expect(entryPoint.handleOps([userOp], relayer.address))
              .to.be.revertedWithCustomError(entryPoint, 'FailedOp')
              .withArgs(0, 'AA24 signature error')
          })

          it('should reject an invalid leanSPHINCS signature', async () => {
            const { relayer, entryPoint, safeOp, signatures } = await setupSafe(safeVersion, count, threshold)

            // Flip a bit in the last byte of the last leanSPHINCS signature.
            const signature = buildSignatureBytes(signatures)
            const invalid = ethers.concat([ethers.dataSlice(signature, 0, -1), ethers.toBeHex(ethers.getBytes(signature).at(-1)! ^ 1, 1)])
            const userOp = buildPackedUserOperationFromSafeUserOperation({ safeOp, signature: invalid })
            await expect(entryPoint.handleOps([userOp], relayer.address))
              .to.be.revertedWithCustomError(entryPoint, 'FailedOp')
              .withArgs(0, 'AA24 signature error')
          })
        })
      }
    })
  }
})
