import {
  Account,
  Asset,
  Contract,
  Networks,
  TransactionBuilder,
  contract,
  rpc,
  scValToNative,
} from '@stellar/stellar-sdk';
import {
  DEFAULT_RPC_URLS,
  type DecodedAuthEntry,
  type DecodedInvocationNode,
  type InspectionReport,
  type NetworkName,
} from '@glasssign/core';

export interface TokenMetadata {
  contractId: string;
  symbol: string;
  decimals: number;
  isNative: boolean;
}

export type ContractSpecArgMap = Record<string, string[]>;

export interface ReportMetadata {
  tokens: Record<string, TokenMetadata>;
  specs: Record<string, ContractSpecArgMap>;
}

const tokenCache = new Map<string, TokenMetadata>();
const specCache = new Map<string, ContractSpecArgMap>();

const READONLY_ACCOUNT = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

function networkPassphrase(network: NetworkName): string {
  return network === 'mainnet' ? Networks.PUBLIC : Networks.TESTNET;
}

async function simulateReadOnly(
  server: rpc.Server,
  passphrase: string,
  contractId: string,
  fnName: string,
): Promise<unknown | undefined> {
  try {
    const account = new Account(READONLY_ACCOUNT, '0');
    const tx = new TransactionBuilder(account, {
      fee: '100',
      networkPassphrase: passphrase,
    })
      .addOperation(new Contract(contractId).call(fnName))
      .setTimeout(30)
      .build();
    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationSuccess(sim) && sim.result?.retval) {
      return scValToNative(sim.result.retval);
    }
  } catch {
    // Contract may not implement SEP-41 metadata methods.
  }
  return undefined;
}

export async function fetchTokenMetadata(
  contractId: string,
  network: NetworkName,
  rpcUrl?: string,
): Promise<TokenMetadata | null> {
  const key = `${network}:${contractId}`;
  const cached = tokenCache.get(key);
  if (cached) return cached;

  const url = rpcUrl ?? DEFAULT_RPC_URLS[network];
  const passphrase = networkPassphrase(network);
  const server = new rpc.Server(url);
  const nativeId = Asset.native().contractId(passphrase);
  const isNative = contractId === nativeId;

  const [rawSymbol, rawDecimals] = await Promise.all([
    simulateReadOnly(server, passphrase, contractId, 'symbol'),
    simulateReadOnly(server, passphrase, contractId, 'decimals'),
  ]);

  let symbol: string | undefined;
  if (typeof rawSymbol === 'string' && rawSymbol.length > 0) {
    symbol = rawSymbol === 'native' || isNative ? 'XLM' : rawSymbol;
  } else if (isNative) {
    symbol = 'XLM';
  }

  let decimals: number | undefined;
  if (typeof rawDecimals === 'number' && Number.isFinite(rawDecimals)) {
    decimals = rawDecimals;
  } else if (typeof rawDecimals === 'bigint') {
    decimals = Number(rawDecimals);
  } else if (isNative) {
    decimals = 7;
  }

  if (!symbol || decimals === undefined) return null;

  const meta: TokenMetadata = { contractId, symbol, decimals, isNative };
  tokenCache.set(key, meta);
  return meta;
}

export async function fetchContractSpecArgNames(
  contractId: string,
  network: NetworkName,
  rpcUrl?: string,
): Promise<ContractSpecArgMap> {
  const key = `${network}:${contractId}`;
  const cached = specCache.get(key);
  if (cached) return cached;

  const url = rpcUrl ?? DEFAULT_RPC_URLS[network];
  const passphrase = networkPassphrase(network);
  const server = new rpc.Server(url);

  try {
    const client = await contract.Client.from({
      contractId,
      networkPassphrase: passphrase,
      rpcUrl: url,
      server,
    });
    const map: ContractSpecArgMap = {};
    for (const fn of client.spec.funcs()) {
      const fnName = fn.name.toString();
      map[fnName] = fn.inputs.map((input) => input.name.toString());
    }
    specCache.set(key, map);
    return map;
  } catch {
    specCache.set(key, {});
    return {};
  }
}

function collectContractIds(entries: DecodedAuthEntry[]): Set<string> {
  const ids = new Set<string>();
  function walk(node: DecodedInvocationNode) {
    if (node.contractId) ids.add(node.contractId);
    for (const sub of node.subInvocations) walk(sub);
  }
  for (const entry of entries) walk(entry.rootInvocation);
  return ids;
}

export async function fetchReportMetadata(
  report: InspectionReport,
  rpcUrl?: string,
): Promise<ReportMetadata> {
  const tokenIds = new Set<string>();
  for (const flow of report.assetFlows) {
    if (flow.contractId) tokenIds.add(flow.contractId);
  }

  const contractIds = collectContractIds(report.authEntries);
  for (const call of report.hostCalls) {
    if (call.contractId) contractIds.add(call.contractId);
  }

  const [tokenEntries, specEntries] = await Promise.all([
    Promise.all(
      [...tokenIds].map(async (id) => {
        const meta = await fetchTokenMetadata(id, report.network, rpcUrl);
        return [id, meta] as const;
      }),
    ),
    Promise.all(
      [...contractIds].map(async (id) => {
        const spec = await fetchContractSpecArgNames(id, report.network, rpcUrl);
        return [id, spec] as const;
      }),
    ),
  ]);

  const tokens: Record<string, TokenMetadata> = {};
  for (const [id, meta] of tokenEntries) {
    if (meta) tokens[id] = meta;
  }

  const specs: Record<string, ContractSpecArgMap> = {};
  for (const [id, spec] of specEntries) {
    if (Object.keys(spec).length > 0) specs[id] = spec;
  }

  return { tokens, specs };
}
