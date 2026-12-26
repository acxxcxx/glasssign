import { useState } from 'react';
import {
  Address,
  Asset,
  Contract,
  Networks,
  Transaction,
  TransactionBuilder,
  nativeToScVal,
  rpc,
} from '@stellar/stellar-sdk';
import {
  GuardedSignBlockedError,
  POLICIES,
  buildHumanSummary,
  evaluateRules,
  guardedSign,
  inspectTransactionHash,
  inspectTransactionXdr,
  resolvePolicy,
  type DecodedArg,
  type DecodedInvocationNode,
  type InspectionReport,
  type NetworkName,
  type PolicyProfileName,
  type RuleFinding,
  type SigningIntent,
} from '@glasssign/core';
import testnetManifest from '../../../deployments/testnet.json';
import { fetchReportMetadata, type ReportMetadata } from './metadata';
import {
  buildOutcomeSentence,
  describeFindingPlain,
  findNodeByPath,
  formatFeeXlm,
  formatTokenAmount,
  parseXlmToStroops,
  reconcileAssetFlows,
  shortAddr,
  verdictSubtitle,
  type MergedAssetFlow,
} from './presentation';

type Mode = 'scenarios' | 'intent' | 'hash' | 'xdr';

interface EnforcementStatus {
  signerCalls: number;
  pinnedAuthCount: number;
  blockCode?: string;
}

interface DemoScenario {
  id: string;
  title: string;
  description: string;
  contractId: string;
  fn: string;
  buildArgs: (user: string, xlmSacId: string, latestLedger: number) => ReturnType<typeof nativeToScVal>[];
}

const DEMO_USER = testnetManifest.deployer;
const DEMO_RECIPIENT = 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN';
const DEMO_COLLECTOR = 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5';

const SCENARIOS: DemoScenario[] = [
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

const INTENT_TESTS: DemoScenario[] = [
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

function explorerContractUrl(network: NetworkName, contractId: string): string {
  const net = network === 'mainnet' ? 'public' : 'testnet';
  return `https://stellar.expert/explorer/${net}/contract/${contractId}`;
}

function explorerTxUrl(network: NetworkName, txHash: string): string {
  const net = network === 'mainnet' ? 'public' : 'testnet';
  return `https://stellar.expert/explorer/${net}/tx/${txHash}`;
}

function nodeAnchorId(entryIndex: number, path: string): string {
  return `auth-e${entryIndex}-${path.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
}

function AddressValue({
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
        aria-label={expanded ? `Shorten address ${shortAddr(address)}` : `Show full address ${shortAddr(address)}`}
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
    // Check if one of the sibling arguments is a known token contract (e.g. tip(from, to, token, amount)).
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

function AuthTreeNode({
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

function FlowRow({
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

export default function App() {
  const [mode, setMode] = useState<Mode>('scenarios');
  const [policy, setPolicy] = useState<PolicyProfileName>('strict-user');
  const [network, setNetwork] = useState<NetworkName>('testnet');
  const [activeScenarioId, setActiveScenarioId] = useState<string | null>(null);
  const [intentMaxSpend, setIntentMaxSpend] = useState<string>('1');
  const [intentRecipients, setIntentRecipients] = useState<string>(DEMO_RECIPIENT);
  const [intentContracts, setIntentContracts] = useState<string>(
    testnetManifest.contracts.benignTipJar.contractId,
  );
  const [enforcementStatus, setEnforcementStatus] = useState<EnforcementStatus | null>(null);
  const [txHashInput, setTxHashInput] = useState<string>(
    'e3239c438fb1956b875eaa213d13d8188841676763f8d6061f8d388391fa93cd',
  );
  const [xdrInput, setXdrInput] = useState<string>('');
  const [simulateXdr, setSimulateXdr] = useState<boolean>(true);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<InspectionReport | null>(null);
  const [metadata, setMetadata] = useState<ReportMetadata>({ tokens: {}, specs: {} });
  const [highlightedNodeId, setHighlightedNodeId] = useState<string | null>(null);

  function handlePolicyChange(nextPolicy: PolicyProfileName) {
    setPolicy(nextPolicy);
    setReport((prev) => {
      if (!prev) return null;
      const intentFindings = prev.findings.filter((f) => f.ruleId === 'R11_INTENT_VIOLATION');
      const evaluated = evaluateRules({
        policy: resolvePolicy(nextPolicy),
        hostCalls: prev.hostCalls,
        classicOps: prev.classicOps,
        authEntries: prev.authEntries,
        assetFlows: prev.assetFlows,
        feeStroops: prev.feeStroops,
        simulation: prev.simulation,
      });
      const policyFindings =
        enforcementStatus !== null
          ? evaluated.findings.filter(
              (f) =>
                f.ruleId !== 'R01_HIDDEN_NESTED_TRANSFER' &&
                !(
                  f.ruleId === 'R06_SIMULATED_OUTFLOW_MISMATCH' &&
                  f.title === 'Unexpected simulated token outflow'
                ),
            )
          : evaluated.findings;
      const combined = [...intentFindings, ...policyFindings];
      let riskScore = 0;
      let hasDanger = false;
      let hasWarn = false;
      for (const f of combined) {
        if (f.severity === 'DANGER') {
          hasDanger = true;
          riskScore += 45;
        } else if (f.severity === 'WARN') {
          hasWarn = true;
          riskScore += 20;
        } else {
          riskScore += 5;
        }
      }
      const verdict: InspectionReport['verdict'] = hasDanger ? 'BLOCK' : hasWarn ? 'REVIEW' : 'ALLOW';
      const updatedBase = {
        ...prev,
        policy: nextPolicy,
        findings: combined,
        riskScore: Math.min(100, riskScore),
        verdict,
      };
      return {
        ...updatedBase,
        humanSummary: buildHumanSummary(updatedBase),
      };
    });
  }

  async function finalizeReport(res: InspectionReport, rpcUrl?: string) {
    const meta = await fetchReportMetadata(res, rpcUrl);
    setMetadata(meta);
    setReport(res);
    setHighlightedNodeId(null);
  }

  async function runLiveScenario(scenario: DemoScenario) {
    setLoading(true);
    setError(null);
    setEnforcementStatus(null);
    setActiveScenarioId(scenario.id);
    try {
      const server = new rpc.Server(testnetManifest.rpcUrl);
      const [account, latest] = await Promise.all([
        server.getAccount(DEMO_USER),
        server.getLatestLedger(),
      ]);
      const xlmSacId = Asset.native().contractId(Networks.TESTNET);
      const tx = new TransactionBuilder(account, {
        fee: '100000',
        networkPassphrase: Networks.TESTNET,
      })
        .addOperation(
          new Contract(scenario.contractId).call(
            scenario.fn,
            ...scenario.buildArgs(DEMO_USER, xlmSacId, latest.sequence),
          ),
        )
        .setTimeout(60)
        .build();

      const res = await inspectTransactionXdr(tx.toXDR(), {
        network: 'testnet',
        rpcUrl: testnetManifest.rpcUrl,
        simulate: true,
        policy,
      });
      await finalizeReport(res, testnetManifest.rpcUrl);
    } catch (e) {
      setReport(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  async function runIntentGuardTest(scenario: DemoScenario) {
    const maxSpend = parseXlmToStroops(intentMaxSpend);
    if (maxSpend === null) {
      setReport(null);
      setEnforcementStatus(null);
      setError('Enter a valid non-negative XLM amount (up to 7 decimals) for Max spend.');
      return;
    }

    setLoading(true);
    setError(null);
    setActiveScenarioId(scenario.id);

    const intent: SigningIntent = {
      asset: 'XLM',
      maxSpend,
      recipients: intentRecipients
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean),
      contracts: intentContracts
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    };

    let signerCalls = 0;
    const dryRunSigner = (assembledTx: Transaction) => {
      signerCalls += 1;
      return assembledTx;
    };

    try {
      const server = new rpc.Server(testnetManifest.rpcUrl);
      const [account, latest] = await Promise.all([
        server.getAccount(DEMO_USER),
        server.getLatestLedger(),
      ]);
      const xlmSacId = Asset.native().contractId(Networks.TESTNET);
      const tx = new TransactionBuilder(account, {
        fee: '100000',
        networkPassphrase: Networks.TESTNET,
      })
        .addOperation(
          new Contract(scenario.contractId).call(
            scenario.fn,
            ...scenario.buildArgs(DEMO_USER, xlmSacId, latest.sequence),
          ),
        )
        .setTimeout(60)
        .build();

      const result = await guardedSign(tx, intent, dryRunSigner, policy, {
        network: 'testnet',
        rpcUrl: testnetManifest.rpcUrl,
      });
      setEnforcementStatus({
        signerCalls,
        pinnedAuthCount: result.inspectedAuthEntriesXdr.length,
      });
      await finalizeReport(result.report, testnetManifest.rpcUrl);
    } catch (e) {
      if (e instanceof GuardedSignBlockedError && e.report) {
        setEnforcementStatus({
          signerCalls,
          pinnedAuthCount: 0,
          blockCode: e.code,
        });
        await finalizeReport(e.report, testnetManifest.rpcUrl);
      } else {
        setReport(null);
        setEnforcementStatus(null);
        setError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      setLoading(false);
    }
  }

  async function runHashInspect() {
    if (!txHashInput.trim()) return;
    setLoading(true);
    setError(null);
    setEnforcementStatus(null);
    setActiveScenarioId(null);
    try {
      const res = await inspectTransactionHash(txHashInput.trim(), { network, policy });
      await finalizeReport(res);
    } catch (e) {
      setReport(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  async function runXdrInspect() {
    if (!xdrInput.trim()) return;
    setLoading(true);
    setError(null);
    setEnforcementStatus(null);
    setActiveScenarioId(null);
    try {
      const res = await inspectTransactionXdr(xdrInput.trim(), {
        network,
        policy,
        simulate: simulateXdr,
      });
      await finalizeReport(res);
    } catch (e) {
      setReport(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  function jumpToTreeNode(entryIndex: number, path: string) {
    const id = nodeAnchorId(entryIndex, path);
    setHighlightedNodeId(id);
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      el.focus({ preventScroll: true });
    }
  }

  const findingsByPath = new Map<string, RuleFinding[]>();
  if (report) {
    for (const f of report.findings) {
      if (!f.nodePath) continue;
      const list = findingsByPath.get(f.nodePath) ?? [];
      list.push(f);
      findingsByPath.set(f.nodePath, list);
    }
  }

  const reconciled = report
    ? reconcileAssetFlows(report.assetFlows, Boolean(report.simulation?.succeeded), metadata.tokens)
    : null;

  const outcomeSentence =
    report && reconciled ? buildOutcomeSentence(report, metadata, reconciled) : '';

  const sortedFindings = report
    ? [...report.findings].sort((a, b) => {
        const rank = { DANGER: 0, WARN: 1, INFO: 2 };
        return rank[a.severity] - rank[b.severity];
      })
    : [];

  return (
    <div className="page">
      <header className="topbar">
        <div className="topbar-inner">
          <h1 className="wordmark">GlassSign</h1>
          <p className="topbar-note">Inspect Stellar Soroban transactions before signing.</p>
        </div>
      </header>

      <div className="workbench">
        <aside className="rail" aria-label="Transaction input">
          <div className="tabs" role="tablist" aria-label="Input source">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'scenarios'}
              className={`tab ${mode === 'scenarios' ? 'active' : ''}`}
              onClick={() => setMode('scenarios')}
            >
              Scenarios
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'intent'}
              className={`tab ${mode === 'intent' ? 'active' : ''}`}
              onClick={() => {
                setMode('intent');
                setPolicy('agent-x402');
              }}
            >
              Intent guard
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'hash'}
              className={`tab ${mode === 'hash' ? 'active' : ''}`}
              onClick={() => setMode('hash')}
            >
              TX hash
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'xdr'}
              className={`tab ${mode === 'xdr' ? 'active' : ''}`}
              onClick={() => setMode('xdr')}
            >
              Raw XDR
            </button>
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor="policy-select">
              Policy
            </label>
            <select
              id="policy-select"
              value={policy}
              onChange={(e) => handlePolicyChange(e.target.value as PolicyProfileName)}
            >
              {(Object.keys(POLICIES) as PolicyProfileName[]).map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
            <p className="field-help">{POLICIES[policy].description}</p>
          </div>

          {mode === 'scenarios' && (
            <div className="scenario-section">
              <div className="section-label">Testnet examples</div>
              <ul className="scenario-list">
                {SCENARIOS.map((sc) => (
                  <li key={sc.id} className="scenario-item">
                    <button
                      type="button"
                      data-scenario-btn
                      className={`scenario-btn ${activeScenarioId === sc.id ? 'active' : ''}`}
                      disabled={loading}
                      onClick={() => runLiveScenario(sc)}
                    >
                      <span className="scenario-title">{sc.title}</span>
                      <span className="scenario-desc">{sc.description}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {mode === 'intent' && (
            <div className="input-form">
              <div className="intent-row field-group">
                <div>
                  <label className="field-label" htmlFor="intent-asset">
                    Asset
                  </label>
                  <input id="intent-asset" value="XLM" readOnly />
                </div>
                <div>
                  <label className="field-label" htmlFor="intent-max-spend">
                    Max spend (XLM)
                  </label>
                  <input
                    id="intent-max-spend"
                    className="mono"
                    value={intentMaxSpend}
                    onChange={(e) => setIntentMaxSpend(e.target.value)}
                    placeholder="1"
                  />
                </div>
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="intent-recipients">
                  Allowed recipient
                </label>
                <input
                  id="intent-recipients"
                  className="mono"
                  value={intentRecipients}
                  onChange={(e) => setIntentRecipients(e.target.value)}
                  placeholder="G..."
                />
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="intent-contracts">
                  Allowed contract
                </label>
                <input
                  id="intent-contracts"
                  className="mono"
                  value={intentContracts}
                  onChange={(e) => setIntentContracts(e.target.value)}
                  placeholder="C..."
                />
              </div>

              <div className="scenario-section">
                <div className="section-label">Test guardedSign live</div>
                <ul className="scenario-list">
                  {INTENT_TESTS.map((sc) => (
                    <li key={sc.id} className="scenario-item">
                      <button
                        type="button"
                        data-intent-btn
                        className={`scenario-btn ${activeScenarioId === sc.id ? 'active' : ''}`}
                        disabled={loading}
                        onClick={() => runIntentGuardTest(sc)}
                      >
                        <span className="scenario-title">{sc.title}</span>
                        <span className="scenario-desc">{sc.description}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {mode === 'hash' && (
            <div className="input-form">
              <div className="field-group">
                <label className="field-label" htmlFor="hash-network">
                  Network
                </label>
                <select
                  id="hash-network"
                  value={network}
                  onChange={(e) => setNetwork(e.target.value as NetworkName)}
                >
                  <option value="testnet">Testnet</option>
                  <option value="mainnet">Mainnet</option>
                </select>
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="hash-input">
                  Transaction hash
                </label>
                <input
                  id="hash-input"
                  className="mono"
                  value={txHashInput}
                  onChange={(e) => setTxHashInput(e.target.value)}
                  placeholder="64-character hex hash"
                />
              </div>

              <button
                type="button"
                className="btn-submit"
                disabled={loading || !txHashInput.trim()}
                onClick={runHashInspect}
              >
                {loading ? 'Inspecting…' : 'Inspect transaction'}
              </button>
            </div>
          )}

          {mode === 'xdr' && (
            <div className="input-form">
              <div className="field-group">
                <label className="field-label" htmlFor="xdr-network">
                  Network
                </label>
                <select
                  id="xdr-network"
                  value={network}
                  onChange={(e) => setNetwork(e.target.value as NetworkName)}
                >
                  <option value="testnet">Testnet</option>
                  <option value="mainnet">Mainnet</option>
                </select>
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="xdr-input">
                  TransactionEnvelope XDR (base64)
                </label>
                <textarea
                  id="xdr-input"
                  className="mono"
                  value={xdrInput}
                  onChange={(e) => setXdrInput(e.target.value)}
                  placeholder="Paste unsigned or signed base64 XDR"
                />
              </div>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={simulateXdr}
                  onChange={(e) => setSimulateXdr(e.target.checked)}
                />
                <span>Simulate on Soroban RPC to reveal nested calls and token events</span>
              </label>

              <button
                type="button"
                className="btn-submit"
                disabled={loading || !xdrInput.trim()}
                onClick={runXdrInspect}
              >
                {loading ? 'Simulating…' : 'Inspect XDR'}
              </button>
            </div>
          )}
        </aside>

        <main className="inspector" aria-live="polite">
          {error && (
            <div className="error-strip" role="alert">
              <strong>Inspection failed:</strong> <span className="mono">{error}</span>
            </div>
          )}

          {!report && !loading && (
            <div className="empty-state">
              <h2>Select a transaction to inspect</h2>
              <p>
                Choose a testnet example on the left, look up a transaction hash, or paste raw XDR.
                GlassSign simulates the transaction against Soroban RPC, decodes the authorization
                tree, and checks it against the selected policy without accessing any keys.
              </p>
            </div>
          )}

          {loading && (
            <div className="empty-state">
              <p className="loading-text">
                Simulating transaction on Soroban RPC and reading contract metadata…
              </p>
            </div>
          )}

          {report && reconciled && !loading && (
            <article className="report">
              {/* 1 & 2 & 3: Top outcome sentence + single verdict display */}
              <section className="report-lead">
                <h2 className="outcome-headline" data-headline>
                  {outcomeSentence}
                </h2>
                <div
                  className={`verdict-bar verdict-${report.verdict}`}
                  data-verdict={report.verdict}
                >
                  <span className="verdict-word">{report.verdict}</span>
                  <span className="verdict-note">{verdictSubtitle(report.verdict)}</span>
                </div>
                {enforcementStatus && (
                  <p className="enforcement-note" data-enforcement>
                    {enforcementStatus.signerCalls > 0 ? (
                      <>
                        <strong>Signer called: {enforcementStatus.signerCalls}</strong> — exact
                        inspected auth tree signed ({enforcementStatus.pinnedAuthCount} entry, no
                        re-simulation).
                      </>
                    ) : (
                      <>
                        <strong>Signer called: 0</strong> — signing refused before reaching signer (
                        <span className="mono">{enforcementStatus.blockCode ?? 'BLOCKED'}</span>).
                      </>
                    )}
                  </p>
                )}
              </section>

              {/* 8: For BLOCK / REVIEW, show dangerous hidden calls first with tree position */}
              {sortedFindings.length > 0 && (
                <section className="report-section">
                  <h3 className="section-heading">
                    {report.verdict === 'BLOCK' ? 'Flagged calls' : 'Policy notes'}
                  </h3>
                  <ul className="findings-list">
                    {sortedFindings.map((f, idx) => {
                      const located = findNodeByPath(report, f.nodePath);
                      return (
                        <li
                          key={idx}
                          className={`finding-item finding-${f.severity}`}
                        >
                          <div className="finding-top">
                            <span className="finding-title">{f.title}</span>
                            <span className="mono finding-rule">{f.ruleId}</span>
                          </div>
                          <p className="finding-desc">
                            {describeFindingPlain(f, report, metadata)}
                          </p>
                          {located && f.nodePath && (
                            <div className="finding-loc">
                              <span className="mono">
                                {shortAddr(located.node.contractId)}.
                                {located.node.functionName ?? located.node.kind}()
                              </span>
                              <span>
                                Auth entry #{located.entryIndex}, depth {located.node.depth} (
                                <span className="mono">{f.nodePath}</span>)
                              </span>
                              <button
                                type="button"
                                className="jump-btn"
                                onClick={() => jumpToTreeNode(located.entryIndex, f.nodePath!)}
                              >
                                Show in auth tree
                              </button>
                            </div>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                </section>
              )}

              {/* 4 & 5: Token transfers & approvals (formatted with contract symbol/decimals, merged or mismatch warning) */}
              {reconciled.rows.length > 0 && (
                <section className="report-section">
                  <h3 className="section-heading">Token transfers and approvals</h3>
                  {reconciled.hasMismatch && (
                    <div className="mismatch-banner" role="alert">
                      <strong>Warning: authorization and simulation do not match.</strong>
                      <ul>
                        {reconciled.mismatchWarnings.map((w, i) => (
                          <li key={i}>{w}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  <div className="flow-list">
                    {reconciled.rows.map((row) => (
                      <FlowRow
                        key={row.id}
                        flow={row}
                        network={report.network}
                        metadata={metadata}
                      />
                    ))}
                  </div>
                </section>
              )}

              {/* Classic operations (if any) */}
              {report.classicOps.length > 0 && (
                <section className="report-section">
                  <h3 className="section-heading">Classic operations</h3>
                  <ul className="classic-list">
                    {report.classicOps.map((op) => (
                      <li key={op.operationIndex} className="classic-row">
                        <span className="mono">op[{op.operationIndex}]</span>
                        <strong>{op.type}</strong>
                        {op.details.amount && op.details.asset && (
                          <span>
                            {String(op.details.amount)} {String(op.details.asset)}
                          </span>
                        )}
                        {op.details.destination && (
                          <AddressValue address={String(op.details.destination)} />
                        )}
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              {/* 6: Indented authorization tree with spec argument names + copy/full addresses */}
              <section className="report-section">
                <h3 className="section-heading">Authorization tree</h3>
                {report.authEntries.length === 0 ? (
                  <p className="muted-note">No Soroban authorization entries in this transaction.</p>
                ) : (
                  <div className="tree-entries">
                    {report.authEntries.map((entry) => (
                      <div key={entry.index} className="tree-entry">
                        <div className="tree-entry-meta">
                          <span>Entry #{entry.index}</span>
                          <span className="mono">{entry.credentialType}</span>
                          {entry.signerAddress && <AddressValue address={entry.signerAddress} />}
                        </div>
                        <AuthTreeNode
                          entryIndex={entry.index}
                          node={entry.rootInvocation}
                          findingsByPath={findingsByPath}
                          network={report.network}
                          metadata={metadata}
                          highlightedId={highlightedNodeId}
                        />
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {/* 7: Collapsible Technical details */}
              <section className="report-section">
                <details className="tech-details">
                  <summary className="tech-summary">Technical details</summary>
                  <dl className="tech-grid">
                    <div className="tech-row">
                      <dt>Network</dt>
                      <dd>{report.network}</dd>
                    </div>
                    <div className="tech-row">
                      <dt>Policy</dt>
                      <dd className="mono">{report.policy}</dd>
                    </div>
                    <div className="tech-row">
                      <dt>Risk score</dt>
                      <dd className="mono">{report.riskScore} / 100</dd>
                    </div>
                    {report.sourceAccount && (
                      <div className="tech-row">
                        <dt>Source account</dt>
                        <dd>
                          <AddressValue address={report.sourceAccount} />
                        </dd>
                      </div>
                    )}
                    {report.txHash && (
                      <div className="tech-row">
                        <dt>Transaction hash</dt>
                        <dd>
                          <a
                            className="mono hash-link"
                            href={explorerTxUrl(report.network, report.txHash)}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {report.txHash}
                          </a>
                        </dd>
                      </div>
                    )}
                    {report.simulation && (
                      <>
                        <div className="tech-row">
                          <dt>Simulation</dt>
                          <dd>
                            {report.simulation.succeeded
                              ? 'Succeeded'
                              : `Failed (${report.simulation.error ?? 'unknown error'})`}
                          </dd>
                        </div>
                        <div className="tech-row">
                          <dt>Ledger</dt>
                          <dd className="mono">#{report.simulation.latestLedger}</dd>
                        </div>
                        <div className="tech-row">
                          <dt>Diagnostic events</dt>
                          <dd className="mono">{report.simulation.eventCount}</dd>
                        </div>
                        {report.simulation.minResourceFeeStroops && (
                          <div className="tech-row">
                            <dt>Min resource fee</dt>
                            <dd className="mono">
                              {formatFeeXlm(report.simulation.minResourceFeeStroops)}
                            </dd>
                          </div>
                        )}
                      </>
                    )}
                    {report.feeStroops && (
                      <div className="tech-row">
                        <dt>Envelope fee</dt>
                        <dd className="mono">{formatFeeXlm(report.feeStroops)}</dd>
                      </div>
                    )}
                    {report.assetFlows.length > 0 && (
                      <div className="tech-row tech-row-full">
                        <dt>Raw token values</dt>
                        <dd>
                          <ul className="raw-list">
                            {report.assetFlows.map((f, i) => {
                              const meta = metadata.tokens[f.contractId];
                              return (
                                <li key={i} className="mono">
                                  [{f.source}] {f.kind} {f.amount} raw
                                  {meta ? ` (${meta.symbol}, ${meta.decimals} decimals)` : ''} on{' '}
                                  {shortAddr(f.contractId)}
                                </li>
                              );
                            })}
                          </ul>
                        </dd>
                      </div>
                    )}
                  </dl>
                </details>
              </section>
            </article>
          )}
        </main>
      </div>

      <footer className="footer">
        <div className="footer-inner">
          <span>
            Testnet contracts:{' '}
            <a
              href={explorerContractUrl('testnet', testnetManifest.contracts.benignTipJar.contractId)}
              target="_blank"
              rel="noreferrer"
            >
              benign_tip_jar
            </a>
            {', '}
            <a
              href={explorerContractUrl('testnet', testnetManifest.contracts.airdropTrap.contractId)}
              target="_blank"
              rel="noreferrer"
            >
              airdrop_trap
            </a>
            {', '}
            <a
              href={explorerContractUrl(
                'testnet',
                testnetManifest.contracts.accountHijackDemo.contractId,
              )}
              target="_blank"
              rel="noreferrer"
            >
              account_hijack_demo
            </a>
            {', '}
            <a
              href={explorerContractUrl('testnet', testnetManifest.contracts.swapTrap.contractId)}
              target="_blank"
              rel="noreferrer"
            >
              swap_trap
            </a>
          </span>
          <span>Zero keys. Client-side inspection against Soroban RPC.</span>
        </div>
      </footer>
    </div>
  );
}
