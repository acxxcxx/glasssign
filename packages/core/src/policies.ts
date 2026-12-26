import type { PolicyConfig, PolicyProfileName } from './types.js';

/** ~100,000 XLM / USDC in 7-decimal stroops */
const USER_MAX_APPROVAL = 1_000_000_000_000n;
/** 500 XLM / USDC in 7-decimal stroops for autonomous agent wallets */
const AGENT_MAX_PER_TX = 5_000_000_000n;

export const POLICIES: Record<PolicyProfileName, PolicyConfig> = {
  'strict-user': {
    name: 'strict-user',
    description:
      'Default clear-signing guard for human wallets: blocks hidden nested transfers, unlimited approvals, smart-account takeovers, and contract upgrades.',
    maxApprovalAmount: USER_MAX_APPROVAL,
    forbidApprovals: false,
    maxPerTxOutflow: null,
    warnExpirationLedgers: 17_280, // ~1 day at 5s/ledger
    dangerExpirationLedgers: 120_960, // ~7 days
    allowRootPrivilegeOps: false,
    allowedNestedContracts: null,
    maxFeeStroops: 100_000_000n, // 10 XLM
    maxAuthDepth: 4,
  },
  'agent-x402': {
    name: 'agent-x402',
    description:
      'Strict firewall for autonomous AI agents (x402 / session keys): forbids all SEP-41 approvals, enforces tight per-tx outflow cap and short expiration window.',
    maxApprovalAmount: 0n,
    forbidApprovals: true,
    maxPerTxOutflow: AGENT_MAX_PER_TX,
    warnExpirationLedgers: 60, // ~5 min
    dangerExpirationLedgers: 180, // ~15 min
    allowRootPrivilegeOps: false,
    allowedNestedContracts: null,
    maxFeeStroops: 20_000_000n, // 2 XLM
    maxAuthDepth: 2,
  },
  'treasury-multisig': {
    name: 'treasury-multisig',
    description:
      'Governance & treasury signer policy: permits explicit root-level admin/upgrade calls while still blocking hidden nested escalations or unlimited approvals.',
    maxApprovalAmount: USER_MAX_APPROVAL,
    forbidApprovals: false,
    maxPerTxOutflow: null,
    warnExpirationLedgers: 120_960, // ~7 days
    dangerExpirationLedgers: 518_400, // ~30 days
    allowRootPrivilegeOps: true,
    allowedNestedContracts: null,
    maxFeeStroops: 500_000_000n, // 50 XLM
    maxAuthDepth: 5,
  },
};

export function resolvePolicy(
  policy: PolicyProfileName | Partial<PolicyConfig> | undefined,
): PolicyConfig {
  if (!policy) return POLICIES['strict-user'];
  if (typeof policy === 'string') {
    return POLICIES[policy] ?? POLICIES['strict-user'];
  }
  const base = policy.name ? POLICIES[policy.name] : POLICIES['strict-user'];
  return { ...base, ...policy };
}
