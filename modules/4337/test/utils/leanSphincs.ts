import { SphincsSecretKey } from '@kevaundray/lean-pq'
import LeanSphincs from '@safe-global/safe-smart-account/build/artifacts/src/LeanSphincs.sol/LeanSphincs.json'
import LeanSphincsSigner from '@safe-global/safe-smart-account/build/artifacts/contracts/signers/LeanSphincsSigner.sol/LeanSphincsSigner.json'
import LeanSphincsSignerFactory from '@safe-global/safe-smart-account/build/artifacts/contracts/signers/LeanSphincsSignerFactory.sol/LeanSphincsSignerFactory.json'
import SafeL2 from '@safe-global/safe-smart-account/build/artifacts/contracts/SafeL2.sol/SafeL2.json'
import SafeProxyFactory from '@safe-global/safe-smart-account/build/artifacts/contracts/proxies/SafeProxyFactory.sol/SafeProxyFactory.json'
import { BigNumberish, BytesLike, Contract, ContractFactory, Signer, ethers } from 'ethers'
import { SafeSignature, buildContractSignature } from '../../src/utils/execution'
import { GlobalConfig, Safe4337 } from '../../src/utils/safe'
import { SafeUserOperation, calculateSafeOperationHash } from '../../src/utils/userOp'

/**
 * The length of a leanSPHINCS signature, the dynamic part of a `LeanSphincsSigner` contract signature.
 */
export const LEAN_SPHINCS_SIGNATURE_LENGTH = 5646

/**
 * A Safe owner: a `LeanSphincsSigner` and the leanSPHINCS key it verifies signatures for.
 */
export interface LeanSphincsOwner {
  /** The address of the `LeanSphincsSigner`, the owner of the Safe. */
  address: string
  /** Signs a 32-byte hash, returning the 5646-byte leanSPHINCS signature that the signer accepts for it. */
  signHash: (hash: BytesLike) => Promise<string>
}

const deploy = async (deployer: Signer, { abi, bytecode }: { abi: unknown[]; bytecode: string }, ...args: unknown[]) => {
  const contract = await new ContractFactory(abi as ethers.InterfaceAbi, bytecode, deployer).deploy(...args)
  await contract.waitForDeployment()
  return contract as Contract
}

/**
 * Deploys the leanSPHINCS verifier and a `LeanSphincsSignerFactory` for it.
 */
export const deployLeanSphincsSignerFactory = async (deployer: Signer): Promise<Contract> => {
  const verifier = await deploy(deployer, LeanSphincs)
  return await deploy(deployer, LeanSphincsSignerFactory, await verifier.getAddress())
}

/**
 * Deploys the `SafeL2` singleton and the `SafeProxyFactory` from the `safe-smart-account` dependency, which contains
 * `LeanSphincsSigner` (as opposed to the Safe v1.4.1 contracts that the module tests use by default).
 */
export const deploySafeSmartAccountContracts = async (deployer: Signer) => {
  const singleton = await deploy(deployer, SafeL2)
  const proxyFactory = await deploy(deployer, SafeProxyFactory)
  return { singleton, proxyFactory }
}

/**
 * Creates (with the factory) the `LeanSphincsSigner`s of the leanSPHINCS keys derived from `seeds`.
 */
export const createLeanSphincsOwners = async (factory: Contract, seeds: BytesLike[]): Promise<LeanSphincsOwner[]> => {
  const owners = []
  for (const seed of seeds) {
    const key = await SphincsSecretKey.fromSeed(Buffer.from(ethers.getBytes(seed)))
    const pubkeySeed = ethers.dataSlice(key.publicKey, 0, 18)
    const pubkeyRoot = ethers.dataSlice(key.publicKey, 18, 36)
    await factory.createSigner(pubkeySeed, pubkeyRoot).then((tx: ethers.ContractTransactionResponse) => tx.wait())
    const address = await factory.getSigner(pubkeySeed, pubkeyRoot)
    const signer = new Contract(address, LeanSphincsSigner.abi, factory.runner)
    // leanSPHINCS signs 36-byte messages: the signer verifies the signature of the hash followed by this suffix.
    const suffix = await signer.MESSAGE_SUFFIX()
    owners.push({
      address,
      signHash: async (hash: BytesLike) => ethers.hexlify(await key.sign(Buffer.from(ethers.getBytes(ethers.concat([hash, suffix]))))),
    })
  }
  return owners
}

/**
 * Deploys a leanSPHINCS signer factory, and returns a (not yet deployed) Safe owned by `count` `LeanSphincsSigner`s
 * with the given threshold.
 */
export const setupLeanSphincsSafe = async ({
  deployer,
  count,
  threshold,
  globalConfig,
}: {
  deployer: Signer
  count: number
  threshold: number
  globalConfig: GlobalConfig
}) => {
  const factory = await deployLeanSphincsSignerFactory(deployer)
  const owners = await createLeanSphincsOwners(
    factory,
    [...Array(count)].map((_, i) => ethers.id(`leanSPHINCS owner ${i}`)),
  )
  const safe = Safe4337.withSigners(
    owners.map(({ address }) => address),
    threshold,
    globalConfig,
  )
  return { factory, owners, safe }
}

/**
 * Signs a Safe operation with a leanSPHINCS owner, as a contract signature (`v == 0`).
 */
export const signSafeOpWithLeanSphincs = async (
  owner: LeanSphincsOwner,
  moduleAddress: string,
  safeOp: SafeUserOperation,
  chainId: BigNumberish,
): Promise<SafeSignature> => {
  const signature = await owner.signHash(calculateSafeOperationHash(moduleAddress, safeOp, chainId))
  return buildContractSignature(owner.address, signature)
}
