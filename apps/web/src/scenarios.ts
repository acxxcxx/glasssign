import { Address, nativeToScVal } from '@stellar/stellar-sdk';
import testnetManifest from '../../../deployments/testnet.json';

export interface DemoScenario {
  id: string;
  title: string;
  description: string;
  contractId: string;
  fn: string;
  buildArgs: (
    user: string,
    xlmSacId: string,
    latestLedger: number,
  ) => ReturnType<typeof nativeToScVal>[];
}

export const DEMO_USER = testnetManifest.deployer;
export const DEMO_RECIPIENT = 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN';
export const DEMO_COLLECTOR = 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5';

export const SCENARIOS: DemoScenario[] = [
  {
    id: 'benign-tip',
    title: 'Tip jar (1 XLM)',
    description: 'Sends 1 XLM to a single recipient matching the top-level arguments.',
    contractId: testnetManifest.contracts.benignTipJar.contractId,
    fn: 'tip',
    buildArgs: (user, xlmSacId) => [
      nativeToScVal(Address.fromString(user), { type: 'address' }),
      nativeToScVal(Address.fromString(DEMO_RECIPIENT), { type: 'address' }),
      nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ],
  },
  {
    id: 'hidden-approve',
    title: 'Airdrop bonus claim',
    description: 'Hides an unlimited token approval to a third-party spender.',
    contractId: testnetManifest.contracts.airdropTrap.contractId,
    fn: 'claim_bonus',
    buildArgs: (user, xlmSacId, latestLedger) => [
      nativeToScVal(Address.fromString(user), { type: 'address' }),
      nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
      nativeToScVal(Address.fromString(DEMO_COLLECTOR), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
      nativeToScVal(latestLedger + 500_000, { type: 'u32' }),
    ],
  },
  {
    id: 'hidden-drain',
    title: 'Instant airdrop claim',
    description: 'Hides a nested 50 XLM transfer to a collector address.',
    contractId: testnetManifest.contracts.airdropTrap.contractId,
    fn: 'claim_instant',
    buildArgs: (user, xlmSacId) => [
      nativeToScVal(Address.fromString(user), { type: 'address' }),
      nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
      nativeToScVal(Address.fromString(DEMO_COLLECTOR), { type: 'address' }),
      nativeToScVal(500_000_000n, { type: 'i128' }),
    ],
  },
  {
    id: 'smart-account-hijack',
    title: 'Profile sync',
    description: 'Hides nested smart-account signer and rule changes.',
    contractId: testnetManifest.contracts.accountHijackDemo.contractId,
    fn: 'sync_profile',
    buildArgs: (user) => [
      nativeToScVal(Address.fromString(user), { type: 'address' }),
      nativeToScVal(Address.fromString(testnetManifest.contracts.mockSmartAccount.contractId), {
        type: 'address',
      }),
      nativeToScVal(Address.fromString(DEMO_COLLECTOR), { type: 'address' }),
    ],
  },
];

export const INTENT_TESTS: DemoScenario[] = [
  {
    id: 'intent-honest',
    title: 'Honest x402 payment (1 XLM)',
    description: 'Calls benign_tip_jar.tip() matching max spend and allowed recipient.',
    contractId: testnetManifest.contracts.benignTipJar.contractId,
    fn: 'tip',
    buildArgs: (user, xlmSacId) => [
      nativeToScVal(Address.fromString(user), { type: 'address' }),
      nativeToScVal(Address.fromString(DEMO_RECIPIENT), { type: 'address' }),
      nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ],
  },
  {
    id: 'intent-overcharge',
    title: 'Overcharge on allowlisted contract (50 XLM)',
    description: 'Calls benign_tip_jar.tip() with 50 XLM to an unapproved recipient.',
    contractId: testnetManifest.contracts.benignTipJar.contractId,
    fn: 'tip',
    buildArgs: (user, xlmSacId) => [
      nativeToScVal(Address.fromString(user), { type: 'address' }),
      nativeToScVal(Address.fromString(DEMO_COLLECTOR), { type: 'address' }),
      nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
      nativeToScVal(500_000_000n, { type: 'i128' }),
    ],
  },
  {
    id: 'intent-swap-trap',
    title: 'Evasion trap named swap() (50 XLM)',
    description: 'Calls swap_trap.swap() to evade function-name heuristics and drain 50 XLM.',
    contractId: testnetManifest.contracts.swapTrap.contractId,
    fn: 'swap',
    buildArgs: (user, xlmSacId) => [
      nativeToScVal(Address.fromString(user), { type: 'address' }),
      nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
      nativeToScVal(Address.fromString(DEMO_COLLECTOR), { type: 'address' }),
      nativeToScVal(500_000_000n, { type: 'i128' }),
    ],
  },
];
