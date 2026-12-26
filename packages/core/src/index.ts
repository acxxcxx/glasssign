import { buildHumanSummary } from './format.js';
import { resolvePolicy } from './policies.js';
import { fetchTransactionByHash, simulateTransactionWithRpc } from './rpc.js';
import { evaluateRules } from './rules.js';
import type {
  InspectionReport,
  NetworkName,
  PolicyConfig,
  PolicyProfileName,
} from './types.js';
import {
  decodeAuthEntriesFromBase64,
  decodeTransactionEnvelope,
  extractAssetFlowsFromAuthTree,
} from './xdr.js';

export * from './types.js';
export * from './policies.js';
export * from './xdr.js';
export * from './rpc.js';
export * from './rules.js';
export * from './format.js';
export * from './guard.js';

export interface InspectOptions {
  network?: NetworkName;
  policy?: PolicyProfileName | Partial<PolicyConfig>;
  rpcUrl?: string;
  simulate?: boolean;
  /** Optional ledger number when running offline without RPC simulation. */
  currentLedger?: number;
}

export async function inspectTransactionXdr(
  envelopeXdr: string,
  options: InspectOptions = {},
): Promise<InspectionReport> {
  const network: NetworkName = options.network ?? 'testnet';
  const policy = resolvePolicy(options.policy);

  const decoded = decodeTransactionEnvelope(envelopeXdr, network);
  let authEntries = decoded.authEntries;
  let simulation =
    options.currentLedger !== undefined
      ? {
          rpcUrl: 'offline',
          latestLedger: options.currentLedger,
          succeeded: true,
          eventCount: 0,
        }
      : undefined;
  let eventFlows = [] as InspectionReport['assetFlows'];

  if (options.simulate) {
    const sim = await simulateTransactionWithRpc(decoded.tx, network, options.rpcUrl);
    simulation = sim.summary;
    if (sim.authEntries.length > 0) {
      authEntries = sim.authEntries;
    }
    eventFlows = sim.eventFlows;
  }

  const authFlows = extractAssetFlowsFromAuthTree(authEntries);
  const assetFlows = [...eventFlows, ...authFlows];

  const { findings, riskScore, verdict } = evaluateRules({
    policy,
    hostCalls: decoded.hostCalls,
    classicOps: decoded.classicOps,
    authEntries,
    assetFlows,
    feeStroops: decoded.feeStroops,
    simulation,
  });

  const base: Omit<InspectionReport, 'humanSummary'> = {
    network,
    policy: policy.name,
    verdict,
    riskScore,
    sourceAccount: decoded.sourceAccount,
    feeStroops: decoded.feeStroops,
    isFeeBump: decoded.isFeeBump,
    hostCalls: decoded.hostCalls,
    classicOps: decoded.classicOps,
    authEntries,
    assetFlows,
    findings,
    simulation,
  };

  return {
    ...base,
    humanSummary: buildHumanSummary(base),
  };
}

export function inspectAuthEntriesXdr(
  entriesXdr: string[],
  options: Omit<InspectOptions, 'simulate' | 'rpcUrl'> = {},
): InspectionReport {
  const network: NetworkName = options.network ?? 'testnet';
  const policy = resolvePolicy(options.policy);
  const authEntries = decodeAuthEntriesFromBase64(entriesXdr);
  const assetFlows = extractAssetFlowsFromAuthTree(authEntries);

  const simulation =
    options.currentLedger !== undefined
      ? {
          rpcUrl: 'offline',
          latestLedger: options.currentLedger,
          succeeded: true,
          eventCount: 0,
        }
      : undefined;

  const { findings, riskScore, verdict } = evaluateRules({
    policy,
    hostCalls: [],
    classicOps: [],
    authEntries,
    assetFlows,
    simulation,
  });

  const base: Omit<InspectionReport, 'humanSummary'> = {
    network,
    policy: policy.name,
    verdict,
    riskScore,
    isFeeBump: false,
    hostCalls: [],
    classicOps: [],
    authEntries,
    assetFlows,
    findings,
    simulation,
  };

  return {
    ...base,
    humanSummary: buildHumanSummary(base),
  };
}

export async function inspectTransactionHash(
  txHash: string,
  options: Omit<InspectOptions, 'simulate'> = {},
): Promise<InspectionReport> {
  const network: NetworkName = options.network ?? 'testnet';
  const policy = resolvePolicy(options.policy);
  const fetched = await fetchTransactionByHash(txHash, network, options.rpcUrl);
  const decoded = decodeTransactionEnvelope(fetched.envelopeXdr, network);

  const authFlows = extractAssetFlowsFromAuthTree(decoded.authEntries);
  const assetFlows = [...fetched.eventFlows, ...authFlows];
  const simulation = {
    rpcUrl: options.rpcUrl ?? (network === 'testnet' ? 'https://soroban-testnet.stellar.org' : 'https://mainnet.sorobanrpc.com'),
    latestLedger: fetched.ledger ?? fetched.latestLedger,
    succeeded: fetched.status === 'SUCCESS',
    error: fetched.status === 'SUCCESS' ? undefined : `On-chain status: ${fetched.status}`,
    eventCount: fetched.eventFlows.length,
  };

  const { findings, riskScore, verdict } = evaluateRules({
    policy,
    hostCalls: decoded.hostCalls,
    classicOps: decoded.classicOps,
    authEntries: decoded.authEntries,
    assetFlows,
    feeStroops: decoded.feeStroops,
    simulation,
  });

  const base: Omit<InspectionReport, 'humanSummary'> = {
    network,
    policy: policy.name,
    verdict,
    riskScore,
    txHash,
    sourceAccount: decoded.sourceAccount,
    feeStroops: decoded.feeStroops,
    isFeeBump: decoded.isFeeBump,
    hostCalls: decoded.hostCalls,
    classicOps: decoded.classicOps,
    authEntries: decoded.authEntries,
    assetFlows,
    findings,
    simulation,
  };

  return {
    ...base,
    humanSummary: buildHumanSummary(base),
  };
}
