import {
  Address,
  FeeBumpTransaction,
  Networks,
  Transaction,
  TransactionBuilder,
  scValToBigInt,
  xdr,
} from '@stellar/stellar-sdk';
import type {
  AssetFlow,
  ClassicOpSummary,
  DecodedArg,
  DecodedAuthEntry,
  DecodedHostCall,
  DecodedInvocationNode,
  NetworkName,
} from './types.js';

export const NETWORK_PASSPHRASES: Record<NetworkName, string> = {
  testnet: Networks.TESTNET,
  mainnet: Networks.PUBLIC,
};

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

export function decodeScVal(val: xdr.ScVal): DecodedArg {
  switch (val.type) {
    case 'scvBool':
      return { type: 'bool', value: String(val.b) };
    case 'scvVoid':
      return { type: 'void', value: 'void' };
    case 'scvU32':
      return { type: 'u32', value: String(val.u32), rawBigInt: String(val.u32) };
    case 'scvI32':
      return { type: 'i32', value: String(val.i32), rawBigInt: String(val.i32) };
    case 'scvU64':
      return { type: 'u64', value: val.u64.toString(), rawBigInt: val.u64.toString() };
    case 'scvI64':
      return { type: 'i64', value: val.i64.toString(), rawBigInt: val.i64.toString() };
    case 'scvU128':
    case 'scvI128':
    case 'scvU256':
    case 'scvI256': {
      const bi = scValToBigInt(val);
      return {
        type: val.type.replace(/^scv/, '').toLowerCase(),
        value: bi.toString(),
        rawBigInt: bi.toString(),
      };
    }
    case 'scvSymbol':
      return { type: 'symbol', value: val.value };
    case 'scvString':
      return { type: 'string', value: val.value };
    case 'scvBytes': {
      const bytes = val.bytes.toBytes();
      const hex = bytesToHex(bytes);
      const display =
        hex.length > 32 ? `0x${hex.slice(0, 16)}…${hex.slice(-8)} (${bytes.length}B)` : `0x${hex}`;
      return { type: 'bytes', value: display };
    }
    case 'scvAddress': {
      const addr = Address.fromScAddress(val.address).toString();
      return { type: 'address', value: addr };
    }
    case 'scvVec': {
      const items = (val.vec ?? []).map((v) => decodeScVal(v).value);
      return { type: 'vec', value: `[${items.join(', ')}]` };
    }
    case 'scvMap': {
      const entries = (val.map ?? []).map(
        (e) => `${decodeScVal(e.key).value}: ${decodeScVal(e.val).value}`,
      );
      return { type: 'map', value: `{${entries.join(', ')}}` };
    }
    case 'scvTimepoint':
      return { type: 'timepoint', value: val.timepoint.toString() };
    case 'scvDuration':
      return { type: 'duration', value: val.duration.toString() };
    default:
      return { type: val.type, value: `<${val.type}>` };
  }
}

export function decodeAuthorizedInvocation(
  inv: xdr.SorobanAuthorizedInvocation,
  depth = 0,
  path = 'root',
): DecodedInvocationNode {
  const fn = inv.function;
  let kind: DecodedInvocationNode['kind'] = 'contract';
  let contractId: string | undefined;
  let functionName: string | undefined;
  let args: DecodedArg[] = [];

  if (fn.type === 'sorobanAuthorizedFunctionTypeContractFn') {
    const cf = fn.contractFn;
    contractId = Address.fromScAddress(cf.contractAddress).toString();
    functionName = cf.functionName.toString();
    args = cf.args.map(decodeScVal);
  } else if (fn.type === 'sorobanAuthorizedFunctionTypeCreateContractHostFn') {
    kind = 'create_contract';
    functionName = 'create_contract';
  } else if (fn.type === 'sorobanAuthorizedFunctionTypeCreateContractV2HostFn') {
    kind = 'create_contract_v2';
    functionName = 'create_contract_v2';
  }

  const subInvocations = inv.subInvocations.map((sub, idx) =>
    decodeAuthorizedInvocation(sub, depth + 1, `${path}.sub[${idx}]`),
  );

  return {
    path,
    depth,
    kind,
    contractId,
    functionName,
    args,
    subInvocations,
  };
}

export function decodeAuthEntry(
  entry: xdr.SorobanAuthorizationEntry,
  index: number,
): DecodedAuthEntry {
  const creds = entry.credentials;
  let credentialType: DecodedAuthEntry['credentialType'] = 'source_account';
  let signerAddress: string | undefined;
  let nonce: string | undefined;
  let signatureExpirationLedger: number | undefined;
  let delegateCount: number | undefined;

  if (creds.type === 'sorobanCredentialsAddress') {
    credentialType = 'address';
    signerAddress = Address.fromScAddress(creds.address.address).toString();
    nonce = creds.address.nonce.toString();
    signatureExpirationLedger = creds.address.signatureExpirationLedger;
  } else if (creds.type === 'sorobanCredentialsAddressV2') {
    credentialType = 'address_v2';
    signerAddress = Address.fromScAddress(creds.addressV2.address).toString();
    nonce = creds.addressV2.nonce.toString();
    signatureExpirationLedger = creds.addressV2.signatureExpirationLedger;
  } else if (creds.type === 'sorobanCredentialsAddressWithDelegates') {
    credentialType = 'address_with_delegates';
    const base = creds.addressWithDelegates.addressCredentials;
    signerAddress = Address.fromScAddress(base.address).toString();
    nonce = base.nonce.toString();
    signatureExpirationLedger = base.signatureExpirationLedger;
    delegateCount = creds.addressWithDelegates.delegates.length;
  }

  return {
    index,
    credentialType,
    signerAddress,
    nonce,
    signatureExpirationLedger,
    delegateCount,
    rootInvocation: decodeAuthorizedInvocation(entry.rootInvocation, 0, `auth[${index}]`),
  };
}

export function decodeAuthEntriesFromBase64(entriesXdr: string[]): DecodedAuthEntry[] {
  return entriesXdr.map((b64, index) => {
    const entry = xdr.SorobanAuthorizationEntry.fromXDR(b64, 'base64');
    return decodeAuthEntry(entry, index);
  });
}

export interface DecodedEnvelopeData {
  tx: Transaction;
  isFeeBump: boolean;
  sourceAccount: string;
  feeStroops: string;
  hostCalls: DecodedHostCall[];
  classicOps: ClassicOpSummary[];
  authEntries: DecodedAuthEntry[];
}

export function decodeTransactionEnvelope(
  envelopeXdr: string,
  network: NetworkName,
): DecodedEnvelopeData {
  const parsed = TransactionBuilder.fromXDR(envelopeXdr, NETWORK_PASSPHRASES[network]);
  const isFeeBump = parsed instanceof FeeBumpTransaction;
  const innerTx: Transaction = isFeeBump ? parsed.innerTransaction : parsed;

  const hostCalls: DecodedHostCall[] = [];
  const classicOps: ClassicOpSummary[] = [];
  const authEntries: DecodedAuthEntry[] = [];

  innerTx.operations.forEach((op, opIdx) => {
    if (op.type === 'invokeHostFunction') {
      const hf = op.func;
      const opAuths = op.auth ?? [];
      opAuths.forEach((a) => {
        authEntries.push(decodeAuthEntry(a, authEntries.length));
      });

      if (hf.type === 'hostFunctionTypeInvokeContract') {
        const invoke = hf.invokeContract;
        hostCalls.push({
          operationIndex: opIdx,
          kind: 'invoke_contract',
          contractId: Address.fromScAddress(invoke.contractAddress).toString(),
          functionName: invoke.functionName.toString(),
          args: invoke.args.map(decodeScVal),
          authCount: opAuths.length,
        });
      } else if (hf.type === 'hostFunctionTypeCreateContract') {
        hostCalls.push({
          operationIndex: opIdx,
          kind: 'create_contract',
          args: [],
          authCount: opAuths.length,
        });
      } else if (hf.type === 'hostFunctionTypeCreateContractV2') {
        hostCalls.push({
          operationIndex: opIdx,
          kind: 'create_contract_v2',
          args: [],
          authCount: opAuths.length,
        });
      } else if (hf.type === 'hostFunctionTypeUploadContractWasm') {
        hostCalls.push({
          operationIndex: opIdx,
          kind: 'upload_wasm',
          args: [],
          authCount: opAuths.length,
        });
      }
      return;
    }

    const details: Record<string, string | number | boolean | undefined> = {};
    if (op.type === 'payment') {
      details.destination = op.destination;
      details.asset = op.asset.isNative() ? 'XLM' : `${op.asset.code}:${op.asset.issuer}`;
      details.amount = op.amount;
    } else if (op.type === 'accountMerge') {
      details.destination = op.destination;
    } else if (op.type === 'setOptions') {
      if (op.masterWeight !== undefined) details.masterWeight = op.masterWeight;
      if (op.lowThreshold !== undefined) details.lowThreshold = op.lowThreshold;
      if (op.medThreshold !== undefined) details.medThreshold = op.medThreshold;
      if (op.highThreshold !== undefined) details.highThreshold = op.highThreshold;
      if (op.signer) {
        const signerObj = op.signer as unknown as Record<string, unknown>;
        details.signerWeight = Number(signerObj.weight ?? 0);
        if (typeof signerObj.ed25519PublicKey === 'string') {
          details.signerKey = signerObj.ed25519PublicKey;
        }
      }
    } else if (op.type === 'clawback') {
      details.from = op.from;
      details.amount = op.amount;
      details.asset = op.asset.isNative() ? 'XLM' : `${op.asset.code}:${op.asset.issuer}`;
    } else if (op.type === 'changeTrust') {
      details.limit = op.limit;
    }

    classicOps.push({
      operationIndex: opIdx,
      type: op.type,
      details,
    });
  });

  return {
    tx: innerTx,
    isFeeBump,
    sourceAccount: innerTx.source,
    feeStroops: isFeeBump ? parsed.fee : innerTx.fee,
    hostCalls,
    classicOps,
    authEntries,
  };
}

export function extractAssetFlowsFromAuthTree(entries: DecodedAuthEntry[]): AssetFlow[] {
  const flows: AssetFlow[] = [];

  function walk(node: DecodedInvocationNode) {
    if (node.kind === 'contract' && node.contractId && node.functionName) {
      const fn = node.functionName;
      if (fn === 'transfer' && node.args.length >= 3) {
        flows.push({
          kind: 'transfer',
          contractId: node.contractId,
          from: node.args[0]?.value,
          to: node.args[1]?.value,
          amount: node.args[2]?.rawBigInt ?? node.args[2]?.value ?? '0',
          source: 'auth',
        });
      } else if (fn === 'transfer_from' && node.args.length >= 4) {
        flows.push({
          kind: 'transfer',
          contractId: node.contractId,
          spender: node.args[0]?.value,
          from: node.args[1]?.value,
          to: node.args[2]?.value,
          amount: node.args[3]?.rawBigInt ?? node.args[3]?.value ?? '0',
          source: 'auth',
        });
      } else if (fn === 'approve' && node.args.length >= 4) {
        const expRaw = node.args[3]?.rawBigInt;
        flows.push({
          kind: 'approve',
          contractId: node.contractId,
          from: node.args[0]?.value,
          spender: node.args[1]?.value,
          amount: node.args[2]?.rawBigInt ?? node.args[2]?.value ?? '0',
          expirationLedger: expRaw !== undefined ? Number(expRaw) : undefined,
          source: 'auth',
        });
      } else if (fn === 'burn' && node.args.length >= 2) {
        flows.push({
          kind: 'burn',
          contractId: node.contractId,
          from: node.args[0]?.value,
          amount: node.args[1]?.rawBigInt ?? node.args[1]?.value ?? '0',
          source: 'auth',
        });
      } else if (fn === 'burn_from' && node.args.length >= 3) {
        flows.push({
          kind: 'burn',
          contractId: node.contractId,
          spender: node.args[0]?.value,
          from: node.args[1]?.value,
          amount: node.args[2]?.rawBigInt ?? node.args[2]?.value ?? '0',
          source: 'auth',
        });
      }
    }
    for (const sub of node.subInvocations) walk(sub);
  }

  for (const entry of entries) walk(entry.rootInvocation);
  return flows;
}
