import { rpc } from '@stellar/stellar-sdk';
import type { Transaction } from '@stellar/stellar-sdk';
import type {
  AssetFlow,
  DecodedAuthEntry,
  NetworkName,
  SimulationSummary,
} from './types.js';
import { decodeAuthEntry } from './xdr.js';

export const DEFAULT_RPC_URLS: Record<NetworkName, string> = {
  testnet: 'https://soroban-testnet.stellar.org',
  mainnet: 'https://mainnet.sorobanrpc.com',
};

function toAmountString(val: unknown): string {
  if (typeof val === 'bigint' || typeof val === 'number' || typeof val === 'string') {
    return String(val);
  }
  if (val && typeof val === 'object' && 'amount' in val) {
    return toAmountString((val as { amount: unknown }).amount);
  }
  return '0';
}

export function diagnosticEventToAssetFlow(ev: rpc.DiagnosticEventInfo): AssetFlow | null {
  if (!ev.inSuccessfulContractCall || ev.type !== 'contract' || !ev.contractId) return null;
  const topics = ev.topics;
  const eventName = typeof topics[0] === 'string' ? topics[0] : undefined;
  if (!eventName) return null;

  if (eventName === 'transfer' && topics.length >= 3) {
    return {
      kind: 'transfer',
      contractId: ev.contractId,
      from: String(topics[1]),
      to: String(topics[2]),
      amount: toAmountString(ev.data),
      source: 'simulation_event',
    };
  }
  if (eventName === 'approve' && topics.length >= 3) {
    let amount = '0';
    let expirationLedger: number | undefined;
    if (Array.isArray(ev.data)) {
      amount = toAmountString(ev.data[0]);
      if (ev.data[1] !== undefined) expirationLedger = Number(ev.data[1]);
    } else {
      amount = toAmountString(ev.data);
    }
    return {
      kind: 'approve',
      contractId: ev.contractId,
      from: String(topics[1]),
      spender: String(topics[2]),
      amount,
      expirationLedger,
      source: 'simulation_event',
    };
  }
  if (eventName === 'burn' && topics.length >= 2) {
    return {
      kind: 'burn',
      contractId: ev.contractId,
      from: String(topics[1]),
      amount: toAmountString(ev.data),
      source: 'simulation_event',
    };
  }
  if (eventName === 'mint' && topics.length >= 2) {
    const to = topics.length >= 3 ? String(topics[2]) : String(topics[1]);
    return {
      kind: 'mint',
      contractId: ev.contractId,
      to,
      amount: toAmountString(ev.data),
      source: 'simulation_event',
    };
  }
  return null;
}

export interface RpcSimulationResult {
  summary: SimulationSummary;
  authEntries: DecodedAuthEntry[];
  eventFlows: AssetFlow[];
}

export async function simulateTransactionWithRpc(
  tx: Transaction,
  network: NetworkName,
  rpcUrl?: string,
): Promise<RpcSimulationResult> {
  const url = rpcUrl ?? DEFAULT_RPC_URLS[network];
  const server = new rpc.Server(url);
  const sim = await server.simulateTransaction(tx);

  if (rpc.Api.isSimulationError(sim)) {
    return {
      summary: {
        rpcUrl: url,
        latestLedger: sim.latestLedger,
        succeeded: false,
        error: sim.error,
        eventCount: sim.events?.length ?? 0,
      },
      authEntries: [],
      eventFlows: [],
    };
  }

  const rawAuths = sim.result?.auth ?? [];
  const authEntries = rawAuths.map((a, idx) => decodeAuthEntry(a, idx));

  const diagEvents = rpc.inspectDiagnosticEvents(sim);
  const eventFlows: AssetFlow[] = [];
  for (const ev of diagEvents) {
    const flow = diagnosticEventToAssetFlow(ev);
    if (flow) eventFlows.push(flow);
  }

  return {
    summary: {
      rpcUrl: url,
      latestLedger: sim.latestLedger,
      succeeded: true,
      minResourceFeeStroops: sim.minResourceFee,
      stateChangeCount: sim.stateChanges?.length,
      eventCount: diagEvents.length,
    },
    authEntries,
    eventFlows,
  };
}

export interface FetchedTransactionResult {
  envelopeXdr: string;
  latestLedger: number;
  ledger?: number;
  status: string;
  eventFlows: AssetFlow[];
}

export async function fetchTransactionByHash(
  txHash: string,
  network: NetworkName,
  rpcUrl?: string,
): Promise<FetchedTransactionResult> {
  const url = rpcUrl ?? DEFAULT_RPC_URLS[network];
  const server = new rpc.Server(url);
  const resp = await server.getTransaction(txHash);

  if (resp.status === rpc.Api.GetTransactionStatus.NOT_FOUND) {
    throw new Error(`Transaction ${txHash} not found on ${network} (${url})`);
  }

  const envelopeXdr = resp.envelopeXdr.toXDR('base64');
  const diagEvents = rpc.inspectDiagnosticEvents(resp);
  const eventFlows: AssetFlow[] = [];
  for (const ev of diagEvents) {
    const flow = diagnosticEventToAssetFlow(ev);
    if (flow) eventFlows.push(flow);
  }

  return {
    envelopeXdr,
    latestLedger: resp.latestLedger,
    ledger: resp.ledger,
    status: resp.status,
    eventFlows,
  };
}
