import { useState } from 'react';
import type {
  DecodedArg,
  DecodedInvocationNode,
  NetworkName,
  RuleFinding,
} from '@glasssign/core';
import type { ReportMetadata } from '../metadata';
import { formatTokenAmount, shortAddr, type MergedAssetFlow } from '../presentation';

export function explorerContractUrl(network: NetworkName, contractId: string): string {
  const net = network === 'mainnet' ? 'public' : 'testnet';
  return `https://stellar.expert/explorer/${net}/contract/${contractId}`;
}

export function explorerTxUrl(network: NetworkName, txHash: string): string {
  const net = network === 'mainnet' ? 'public' : 'testnet';
  return `https://stellar.expert/explorer/${net}/tx/${txHash}`;
}

export function nodeAnchorId(entryIndex: number, path: string): string {
  return `auth-e${entryIndex}-${path.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
}

export function AddressValue({
  address,
  href,
  suffix,
}: {
  address: string;
  href?: string;
  suffix?: string;
}) {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(address);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable in non-secure contexts.
    }
  }

  const display = expanded ? address : shortAddr(address);

  return (
    <span className="addr-inline">
      <span className="mono addr-text" title={address}>
        {href ? (
          <a href={href} target="_blank" rel="noreferrer">
            {display}
          </a>
        ) : (
          display
        )}
        {suffix && <span className="tree-fn">{suffix}</span>}
      </span>
      <button
        type="button"
        className="addr-action"
        onClick={handleCopy}
        aria-label={`Copy address ${shortAddr(address)}`}
      >
        {copied ? 'Copied' : 'Copy'}
      </button>
      <button
        type="button"
        className="addr-action"
        onClick={() => setExpanded((prev) => !prev)}
        aria-expanded={expanded}
        aria-label={
          expanded ? `Shorten address ${shortAddr(address)}` : `Show full address ${shortAddr(address)}`
        }
      >
        {expanded ? 'Shorten' : 'Full'}
      </button>
    </span>
  );
}

function formatTreeArgValue(
  arg: DecodedArg,
  argName: string | undefined,
  node: DecodedInvocationNode,
  network: NetworkName,
  metadata: ReportMetadata,
) {
  if (arg.type === 'address') {
    const href = arg.value.startsWith('C') ? explorerContractUrl(network, arg.value) : undefined;
    return <AddressValue address={arg.value} href={href} />;
  }
  if (
    arg.rawBigInt !== undefined &&
    (argName === 'amount' ||
      argName?.endsWith('_amount') ||
      (node.functionName === 'transfer' && arg.type === 'i128') ||
      (node.functionName === 'approve' && arg.type === 'i128'))
  ) {
    const tokenMeta = node.contractId ? metadata.tokens[node.contractId] : undefined;
    if (tokenMeta) {
      return <span className="arg-formatted">{formatTokenAmount(arg.rawBigInt, tokenMeta)}</span>;
    }
    const siblingTokenArg = node.args.find((a) => a.type === 'address' && metadata.tokens[a.value]);
    if (siblingTokenArg) {
      return (
        <span className="arg-formatted">
          {formatTokenAmount(arg.rawBigInt, metadata.tokens[siblingTokenArg.value])}
        </span>
      );
    }
  }
  if (argName === 'expiration_ledger' || argName === 'live_until_ledger') {
    return <span className="mono">#{arg.value}</span>;
  }
  return <span className="mono">{arg.value}</span>;
}

export function AuthTreeNode({
  entryIndex,
  node,
  findingsByPath,
  network,
  metadata,
  highlightedId,
}: {
  entryIndex: number;
  node: DecodedInvocationNode;
  findingsByPath: Map<string, RuleFinding[]>;
  network: NetworkName;
  metadata: ReportMetadata;
  highlightedId: string | null;
}) {
  const nodeFindings = findingsByPath.get(node.path) ?? [];
  const hasDanger = nodeFindings.some((f) => f.severity === 'DANGER');
  const hasWarn = !hasDanger && nodeFindings.some((f) => f.severity === 'WARN');
  const anchorId = nodeAnchorId(entryIndex, node.path);
  const isHighlighted = highlightedId === anchorId;

  const specNames =
    node.contractId && node.functionName
      ? metadata.specs[node.contractId]?.[node.functionName]
      : undefined;

  return (
    <div
      id={anchorId}
      tabIndex={-1}
      className={[
        'tree-branch',
        node.depth > 0 ? 'tree-child' : '',
        hasDanger ? 'tree-danger' : '',
        hasWarn ? 'tree-warn' : '',
        isHighlighted ? 'tree-highlight' : '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      <div className="tree-row">
        <div className="tree-call">
          {node.contractId ? (
            <AddressValue
              address={node.contractId}
              href={explorerContractUrl(network, node.contractId)}
              suffix={`.${node.functionName ?? node.kind}()`}
            />
          ) : (
            <span className="mono tree-fn">{node.kind}()</span>
          )}
          <span className="tree-depth">depth {node.depth}</span>
        </div>

        {nodeFindings.length > 0 && (
          <div className="tree-flags">
            {nodeFindings.map((f, idx) => (
              <span
                key={idx}
                className={f.severity === 'DANGER' ? 'flag-tag flag-danger' : 'flag-tag flag-warn'}
              >
                {f.severity === 'DANGER' ? 'Flagged' : 'Warning'}: {f.title}
              </span>
            ))}
          </div>
        )}

        {node.args.length > 0 && (
          <dl className="tree-args">
            {node.args.map((arg, i) => {
              const label = specNames?.[i] ?? `arg[${i}]`;
              return (
                <div key={i} className="tree-arg-row">
                  <dt className="mono tree-arg-name">{label}</dt>
                  <dd className="tree-arg-val">
                    {formatTreeArgValue(arg, specNames?.[i], node, network, metadata)}
                  </dd>
                </div>
              );
            })}
          </dl>
        )}
      </div>

      {node.subInvocations.length > 0 && (
        <div className="tree-children">
          {node.subInvocations.map((sub) => (
            <AuthTreeNode
              key={sub.path}
              entryIndex={entryIndex}
              node={sub}
              findingsByPath={findingsByPath}
              network={network}
              metadata={metadata}
              highlightedId={highlightedId}
            />
          ))}
        </div>
      )}
    </div>
  );
}

export function FlowRow({
  flow,
  network,
  metadata,
}: {
  flow: MergedAssetFlow;
  network: NetworkName;
  metadata: ReportMetadata;
}) {
  const tokenMeta = metadata.tokens[flow.contractId];
  const amountLabel = formatTokenAmount(flow.amount, tokenMeta);
  const kindLabel =
    flow.kind === 'transfer'
      ? 'Transfer'
      : flow.kind === 'approve'
        ? 'Approval'
        : flow.kind === 'burn'
          ? 'Burn'
          : 'Mint';

  const statusText =
    flow.matchStatus === 'matched'
      ? 'Auth and simulation match'
      : flow.matchStatus === 'mismatch'
        ? 'Mismatch'
        : flow.matchStatus === 'auth_only'
          ? 'From authorization only'
          : 'From simulation event';

  return (
    <div className={`flow-row ${flow.matchStatus === 'mismatch' ? 'flow-row-mismatch' : ''}`}>
      <div className="flow-main">
        <span className="flow-kind">{kindLabel}</span>
        <span className="flow-amount">{amountLabel}</span>
        <span
          className={
            flow.matchStatus === 'mismatch' ? 'flow-status flow-status-danger' : 'flow-status'
          }
        >
          {statusText}
        </span>
      </div>
      <div className="flow-parties">
        {flow.from && (
          <div className="flow-party">
            <span className="flow-party-label">From</span>
            <AddressValue address={flow.from} />
          </div>
        )}
        {flow.to && (
          <div className="flow-party">
            <span className="flow-party-label">To</span>
            <AddressValue address={flow.to} />
          </div>
        )}
        {flow.spender && (
          <div className="flow-party">
            <span className="flow-party-label">Spender</span>
            <AddressValue address={flow.spender} />
          </div>
        )}
        <div className="flow-party">
          <span className="flow-party-label">Token</span>
          <AddressValue
            address={flow.contractId}
            href={explorerContractUrl(network, flow.contractId)}
          />
        </div>
        {flow.expirationLedger !== undefined && (
          <div className="flow-party">
            <span className="flow-party-label">Expires</span>
            <span className="mono">ledger #{flow.expirationLedger}</span>
          </div>
        )}
      </div>
      {flow.mismatchReason && <p className="flow-mismatch-note">{flow.mismatchReason}</p>}
    </div>
  );
}
