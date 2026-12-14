import { SignerWithAddress } from '@nomicfoundation/hardhat-ethers/signers'
import { ZeroAddress } from 'ethers'

import { AllowanceModule } from '../../typechain-types'

export default async function execAllowanceTransfer(
  module: AllowanceModule,
  {
    safe,
    token,
    to,
    amount,
    spender,
    paymentToken = ZeroAddress,
    payment = 0,
  }: {
    safe: string
    token: string
    to: string
    amount: number | bigint
    spender: SignerWithAddress
    paymentToken?: string
    payment?: number | bigint
  },
) {
  // Delegates authorize transfers by calling the module directly, with an empty signature.
  return module.connect(spender).executeAllowanceTransfer(safe, token, to, amount, paymentToken, payment, spender.address, '0x')
}
