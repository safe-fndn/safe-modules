import EntryPoint from '@account-abstraction/contracts/artifacts/EntryPoint.json'
import type { DeployFunction } from 'hardhat-deploy/types'

const deploy: DeployFunction = async (hre) => {
  const { deployments, getNamedAccounts, network } = hre
  if (!network.tags.entrypoint) {
    return
  }

  const { deployer } = await getNamedAccounts()
  const { deploy } = deployments

  // The official ERC-4337 entry point contract is deployed using the Arachnid CREATE2 deployer.
  await deploy('EntryPoint', {
    from: deployer,
    contract: EntryPoint,
    args: [],
    log: true,
    deterministicDeployment: '0x90d8084deab30c2a37c45e8d47f49f2f7965183cb6990a98943ef94940681de3',
  })
}

deploy.tags = ['entrypoint']

export default deploy
