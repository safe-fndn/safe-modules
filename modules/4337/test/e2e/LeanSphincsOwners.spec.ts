import { bundlerRpc, prepareAccounts, waitForUserOp } from '@safe-global/safe-4337-local-bundler'
import { expect } from 'chai'
import { deployments, ethers, network } from 'hardhat'
import { buildSignatureBytes } from '../../src/utils/execution'
import { GlobalConfig } from '../../src/utils/safe'
import { buildRpcUserOperationFromSafeUserOperation, buildSafeUserOpTransaction } from '../../src/utils/userOp'
import { chainId } from '../utils/encoding'
import {
  LEAN_SPHINCS_SIGNATURE_LENGTH,
  deploySafeSmartAccountContracts,
  setupLeanSphincsSafe,
  signSafeOpWithLeanSphincs,
} from '../utils/leanSphincs'

describe('leanSPHINCS Owners [@4337]', () => {
  before(function () {
    if (network.name !== 'localhost') {
      this.skip()
    }
  })

  // Generous limits: each leanSPHINCS signature is verified on-chain, see the gas benchmarks for actual values.
  const gasLimits = {
    verificationGasLimit: 2_000_000,
    callGasLimit: 100_000,
    preVerificationGas: 300_000,
  }

  const setupTests = async () => {
    const { SafeModuleSetup, EntryPoint, Safe4337Module, SafeL2, SafeProxyFactory } = await deployments.run()
    const [user] = await prepareAccounts()
    const bundler = bundlerRpc()

    const entryPoint = await ethers.getContractAt('IEntryPoint', EntryPoint.address)
    const proxyFactory = await ethers.getContractAt('SafeProxyFactory', SafeProxyFactory.address)

    const globalConfig = async (singleton: string, proxyFactory: string): Promise<GlobalConfig> => ({
      safeSingleton: singleton,
      entryPoint: EntryPoint.address,
      erc4337module: Safe4337Module.address,
      proxyFactory,
      safeModuleSetup: SafeModuleSetup.address,
      proxyCreationCode: await (await ethers.getContractAt('SafeProxyFactory', proxyFactory)).proxyCreationCode(),
      chainId: Number(await chainId()),
    })

    const safeSmartAccount = await deploySafeSmartAccountContracts(user)
    const globalConfigs = {
      // Safe v1.4.1 calls the legacy EIP-1271 `isValidSignature(bytes,bytes)` of contract owners.
      'Safe v1.4.1': await globalConfig(SafeL2.address, await proxyFactory.getAddress()),
      // Newer Safe versions call the EIP-1271 `isValidSignature(bytes32,bytes)` of contract owners.
      'Safe from the safe-smart-account dependency': await globalConfig(
        await safeSmartAccount.singleton.getAddress(),
        await safeSmartAccount.proxyFactory.getAddress(),
      ),
    }

    return {
      user,
      bundler,
      entryPoint,
      globalConfigs,
    }
  }

  for (const safeVersion of ['Safe v1.4.1', 'Safe from the safe-smart-account dependency'] as const) {
    for (const { count, threshold } of [
      { count: 1, threshold: 1 },
      { count: 2, threshold: 2 },
    ]) {
      it(`should deploy a ${safeVersion} with ${threshold} of ${count} leanSPHINCS owners and execute a user operation`, async () => {
        const { user, bundler, entryPoint, globalConfigs } = await setupTests()
        const globalConfig = globalConfigs[safeVersion]
        const { owners, safe } = await setupLeanSphincsSafe({ deployer: user, count, threshold, globalConfig })

        await user.sendTransaction({ to: safe.address, value: ethers.parseEther('0.5') }).then((tx) => tx.wait())
        expect(ethers.dataLength(await ethers.provider.getCode(safe.address))).to.equal(0)

        const safeOp = buildSafeUserOpTransaction(
          safe.address,
          user.address,
          ethers.parseEther('0.1'),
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
        const signature = buildSignatureBytes(
          await Promise.all(
            owners.map((owner) => signSafeOpWithLeanSphincs(owner, globalConfig.erc4337module, safeOp, globalConfig.chainId)),
          ),
        )
        expect(ethers.dataLength(signature)).to.equal(threshold * (65 + 32 + LEAN_SPHINCS_SIGNATURE_LENGTH))
        const userOp = await buildRpcUserOperationFromSafeUserOperation({
          safeOp,
          signature,
        })

        await bundler.sendUserOperation(userOp, await entryPoint.getAddress())

        await waitForUserOp(userOp)
        expect(ethers.dataLength(await ethers.provider.getCode(safe.address))).to.not.equal(0)
        expect(await ethers.provider.getBalance(safe.address)).to.be.lessThan(ethers.parseEther('0.4'))
      })
    }
  }
})
