import { expect } from 'chai'
import { deployments, ethers } from 'hardhat'
import {
  getSafe4337Module,
  getEntryPoint,
  getFactory,
  getSafeModuleSetup,
  getSafeL2Singleton,
  getEntryPointSimulations,
} from '../utils/setup'
import { buildContractSignature, buildSignatureBytes, logUserOperationGas } from '../../src/utils/execution'
import { SafeUserOperation, buildPackedUserOperationFromSafeUserOperation, buildSafeUserOpTransaction } from '../../src/utils/userOp'
import { chainId } from '../utils/encoding'
import { GlobalConfig } from '../../src/utils/safe'
import { estimateUserOperationGas } from '../utils/simulations'
import {
  LEAN_SPHINCS_SIGNATURE_LENGTH,
  deploySafeSmartAccountContracts,
  setupLeanSphincsSafe,
  signSafeOpWithLeanSphincs,
} from '../utils/leanSphincs'

describe('Gas Metering - leanSPHINCS owners', () => {
  const setupTests = deployments.createFixture(async ({ deployments }) => {
    await deployments.fixture()

    const [user] = await ethers.getSigners()
    const entryPoint = await getEntryPoint()
    const entryPointSimulations = await getEntryPointSimulations()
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
      'Safe v1.4.1': await globalConfig(await (await getSafeL2Singleton()).getAddress(), await (await getFactory()).getAddress()),
      'Safe from the safe-smart-account dependency': await globalConfig(
        await safeSmartAccount.singleton.getAddress(),
        await safeSmartAccount.proxyFactory.getAddress(),
      ),
    }

    return {
      user,
      entryPoint,
      entryPointSimulations,
      globalConfigs,
    }
  })

  type SafeVersion = keyof Awaited<ReturnType<typeof setupTests>>['globalConfigs']

  /**
   * Returns the calldata cost of `data` (4 gas per zero byte and 16 gas per non-zero byte), and the minimum gas of a
   * transaction with it under EIP-7623 (21000 gas and 10 gas per token, a zero byte being 1 token and a non-zero byte 4).
   */
  const calldataCost = (data: string) => {
    const bytes = ethers.getBytes(data)
    const zeroBytes = bytes.filter((byte) => byte === 0).length
    const nonZeroBytes = bytes.length - zeroBytes
    return { cost: zeroBytes * 4 + nonZeroBytes * 16, floor: 21000 + (zeroBytes + nonZeroBytes * 4) * 10 }
  }

  const benchmark = async (safeVersion: SafeVersion, count: number, threshold: number, deployed: boolean) => {
    const { user, entryPoint, entryPointSimulations, globalConfigs } = await setupTests()
    const globalConfig = globalConfigs[safeVersion]
    const entryPointAddress = await entryPoint.getAddress()
    const { owners, safe } = await setupLeanSphincsSafe({ deployer: user, count, threshold, globalConfig })

    await user.sendTransaction({ to: safe.address, value: ethers.parseEther('1.0') }).then((tx) => tx.wait())
    if (deployed) {
      await safe.deploy(user)
    }
    expect(ethers.dataLength(await ethers.provider.getCode(safe.address)) !== 0).to.equal(deployed)

    const signSafeOp = async (safeOp: SafeUserOperation) =>
      buildSignatureBytes(
        await Promise.all(
          owners.map((owner) => signSafeOpWithLeanSphincs(owner, globalConfig.erc4337module, safeOp, globalConfig.chainId)),
        ),
      )
    // The same length as the leanSPHINCS signatures, with only non-zero bytes in the leanSPHINCS signature part: an
    // upper bound of their calldata cost, which goes into the pre-verification gas (and so into the signed hash).
    const placeholderSignature = buildSignatureBytes(
      owners.map(({ address }) =>
        buildContractSignature(address, ethers.hexlify(new Uint8Array(LEAN_SPHINCS_SIGNATURE_LENGTH).fill(0xff))),
      ),
    )

    const amount = ethers.parseEther('0.00001')
    const receiver = ethers.Wallet.createRandom().address
    const nativeTransfer = async (initCode: string) =>
      buildSafeUserOpTransaction(
        safe.address,
        receiver,
        amount,
        '0x',
        await entryPoint.getNonce(safe.address, 0),
        entryPointAddress,
        false,
        false,
        {
          initCode,
          // Only for the simulation: high enough not to limit the verification.
          verificationGasLimit: 10_000_000,
        },
      )
    const estimate = (safeOp: SafeUserOperation) =>
      estimateUserOperationGas(ethers.provider, entryPointSimulations, safeOp, entryPointAddress, { placeholderSignature, signSafeOp })

    const safeOp = await nativeTransfer(deployed ? '0x' : safe.getInitCode())
    const gasEstimation = await estimate(safeOp)
    safeOp.callGasLimit = gasEstimation.callGasLimit
    safeOp.preVerificationGas = gasEstimation.preVerificationGas
    safeOp.verificationGasLimit = gasEstimation.verificationGasLimit
    safeOp.maxFeePerGas = gasEstimation.maxFeePerGas
    safeOp.maxPriorityFeePerGas = gasEstimation.maxPriorityFeePerGas
    const signature = await signSafeOp(safeOp)
    expect(ethers.dataLength(signature)).to.equal(threshold * (65 + 32 + LEAN_SPHINCS_SIGNATURE_LENGTH))
    const userOp = buildPackedUserOperationFromSafeUserOperation({ safeOp, signature })

    const message = `${safeVersion} with ${threshold} of ${count} leanSPHINCS owners${deployed ? '' : ' Deployment +'} Native Transfer`
    const { transactionResponse } = await logUserOperationGas(message, entryPoint, entryPoint.handleOps([userOp], user.address))
    console.log(`           Verification gas ${gasEstimation.verificationGasLimit} for >${message}<`)
    console.log(`           Pre-verification gas ${gasEstimation.preVerificationGas} for >${message}<`)
    const { cost, floor } = calldataCost(transactionResponse.data)
    console.log(
      `           Transaction calldata ${ethers.dataLength(transactionResponse.data)} bytes, ${cost} gas (EIP-7623 floor ${floor} gas) for >${message}<`,
    )

    expect(ethers.dataLength(await ethers.provider.getCode(safe.address))).to.not.equal(0)
    expect(await ethers.provider.getBalance(receiver)).to.equal(amount)

    // The first user operation of a Safe is also the first time that the EntryPoint stores its nonce and deposit.
    const nextEstimation = await estimate(await nativeTransfer('0x'))
    console.log(`           Verification gas of the next user operation ${nextEstimation.verificationGasLimit} for >${message}<`)
  }

  for (const safeVersion of ['Safe v1.4.1', 'Safe from the safe-smart-account dependency'] as const) {
    describe(safeVersion, () => {
      for (const { count, threshold } of [
        { count: 1, threshold: 1 },
        { count: 2, threshold: 2 },
      ]) {
        describe(`${threshold} of ${count} leanSPHINCS owners`, () => {
          it('Safe with 4337 Module Deployment + Native Transfer', async () => {
            await benchmark(safeVersion, count, threshold, false)
          })

          it('Safe with 4337 Module Native Transfer', async () => {
            await benchmark(safeVersion, count, threshold, true)
          })
        })
      }
    })
  }
})
