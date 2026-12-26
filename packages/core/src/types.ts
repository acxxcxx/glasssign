export type NetworkName = 'testnet' | 'mainnet';

export type PolicyProfileName = 'strict-user' | 'agent-x402' | 'treasury-multisig';

export type FindingSeverity = 'INFO' | 'WARN' | 'DANGER';

export type Verdict = 'ALLOW' | 'REVIEW' | 'BLOCK';

export type RuleId =
  | 'R01_HIDDEN_NESTED_TRANSFER'
  | 'R02_UNLIMITED_APPROVAL'
  | 'R03_EXCESSIVE_EXPIRATION'
  | 'R04_SMART_ACCOUNT_TAKEOVER'
  | 'R05_CONTRACT_UPGRADE_OR_DEPLOY'
  | 'R06_SIMULATED_OUTFLOW_MISMATCH'
  | 'R07_UNALLOWLISTED_NESTED_CONTRACT'
  | 'R08_CLASSIC_ACCOUNT_HIJACK'
  | 'R09_EXCESSIVE_FEE_OR_DEPTH'
  | 'R10_UNSIMULATED_BLIND_CALL'
  | 'R11_INTENT_VIOLATION';

export interface PolicyConfig {
  name: PolicyProfileName;
  description: string;
  /** Maximum SEP-41 approve amount (in raw stroops / base units) before R02 triggers DANGER. */
  maxApprovalAmount: bigint;
  /** If true, any SEP-41 approve triggers DANGER (e.g. autonomous AI agent profile). */
  forbidApprovals: boolean;
  /** Maximum per-transaction token outflow allowed for agent profiles (null = unlimited). */
  maxPerTxOutflow: bigint | null;
  /** Ledgers ahead of currentLedger before R03 triggers WARN. */
  warnExpirationLedgers: number;
  /** Ledgers ahead of currentLedger before R03 triggers DANGER. */
  dangerExpirationLedgers: number;
  /** Allow privileged smart-account/upgrade calls at root depth 0 (treasury multisig). */
  allowRootPrivilegeOps: boolean;
  /** Optional allowlist of contract IDs allowed in nested sub-invocations. */
  allowedNestedContracts: string[] | null;
  /** Fee ceiling in stroops before R09 warns. */
  maxFeeStroops: bigint;
  /** Auth-tree nesting depth ceiling before R09 warns. */
  maxAuthDepth: number;
}

export interface DecodedArg {
  type: string;
  value: string;
  rawBigInt?: string;
}

export interface DecodedInvocationNode {
  path: string;
  depth: number;
  kind: 'contract' | 'create_contract' | 'create_contract_v2';
  contractId?: string;
  functionName?: string;
  args: DecodedArg[];
  subInvocations: DecodedInvocationNode[];
}

export interface DecodedAuthEntry {
  index: number;
  credentialType: 'source_account' | 'address' | 'address_v2' | 'address_with_delegates';
  signerAddress?: string;
  nonce?: string;
  signatureExpirationLedger?: number;
  delegateCount?: number;
  rootInvocation: DecodedInvocationNode;
}

export interface DecodedHostCall {
  operationIndex: number;
  kind: 'invoke_contract' | 'create_contract' | 'create_contract_v2' | 'upload_wasm';
  contractId?: string;
  functionName?: string;
  args: DecodedArg[];
  authCount: number;
}

export interface ClassicOpSummary {
  operationIndex: number;
  type: string;
  details: Record<string, string | number | boolean | undefined>;
}

export interface AssetFlow {
  kind: 'transfer' | 'approve' | 'burn' | 'mint';
  contractId: string;
  from?: string;
  to?: string;
  spender?: string;
  amount: string;
  expirationLedger?: number;
  source: 'auth' | 'simulation_event';
}

export interface RuleFinding {
  ruleId: RuleId;
  severity: FindingSeverity;
  title: string;
  explanation: string;
  nodePath?: string;
  contractId?: string;
  functionName?: string;
}

export interface SimulationSummary {
  rpcUrl: string;
  latestLedger: number;
  succeeded: boolean;
  error?: string;
  minResourceFeeStroops?: string;
  stateChangeCount?: number;
  eventCount: number;
}

export interface InspectionReport {
  network: NetworkName;
  policy: PolicyProfileName;
  verdict: Verdict;
  riskScore: number;
  txHash?: string;
  sourceAccount?: string;
  feeStroops?: string;
  isFeeBump: boolean;
  hostCalls: DecodedHostCall[];
  classicOps: ClassicOpSummary[];
  authEntries: DecodedAuthEntry[];
  assetFlows: AssetFlow[];
  findings: RuleFinding[];
  humanSummary: string[];
  simulation?: SimulationSummary;
}

export interface SigningIntent {
  /** Token contract ID (C...) or 'XLM' (resolved to native SAC for the network). */
  asset: string;
  /** Maximum total spend in base units (stroops / raw token units). */
  maxSpend: bigint;
  /** Exact allowlist of destination addresses allowed to receive funds. */
  recipients: string[];
  /** Exact allowlist of contract IDs allowed to be invoked. */
  contracts: string[];
}

export type GuardedSignBlockCode =
  | 'PARSE_ERROR'
  | 'SIMULATION_ERROR'
  | 'INTENT_VIOLATION'
  | 'POLICY_BLOCKED'
  | 'AUTH_SWAP_DETECTED';
