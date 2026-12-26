import { useState } from 'react';
import {
  Address,
  Asset,
  Contract,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  rpc,
} from '@stellar/stellar-sdk';
import {
  POLICIES,
  formatStroops,
  inspectTransactionHash,
  inspectTransactionXdr,
  shortAddress,
  type DecodedInvocationNode,
  type InspectionReport,
  type NetworkName,
  type PolicyProfileName,
} from '@glasssign/core';
import testnetManifest from '../../../deployments/testnet.json';

type Mode = 'scenarios' | 'hash' | 'xdr';

interface DemoScenario {
  id: string;
  title: string;
  expected: 'ALLOW' | 'BLOCK';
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
    title: '1. Benign Tip Jar (1 XLM)',
    expected: 'ALLOW',
    description:
      'Clean single-hop SEP-41 transfer on benign_tip_jar.tip() matching root amount and recipient.',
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
    title: '2. Hidden Unlimited Approve Trap',
    expected: 'BLOCK',
    description:
      'Deceptive airdrop_trap.claim_bonus() that silently embeds token.approve(collector, i128::MAX, +500,000 ledgers).',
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
    title: '3. Hidden Nested Drain Trap',
    expected: 'BLOCK',
    description:
      'Deceptive airdrop_trap.claim_instant() that silently executes a nested 50 XLM token.transfer() to a collector.',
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
    title: '4. Smart-Account Signer Takeover',
    expected: 'BLOCK',
    description:
      'Deceptive account_hijack_demo.sync_profile() embedding nested add_context_rule() + add_signer() calls.',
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

function explorerContractUrl(network: NetworkName, contractId: string): string {
  const net = network === 'mainnet' ? 'public' : 'testnet';
  return `https://stellar.expert/explorer/${net}/contract/${contractId}`;
}

function explorerTxUrl(network: NetworkName, txHash: string): string {
  const net = network === 'mainnet' ? 'public' : 'testnet';
  return `https://stellar.expert/explorer/${net}/tx/${txHash}`;
}

function AuthTreeNode({
  node,
  flaggedPaths,
  network,
}: {
  node: DecodedInvocationNode;
  flaggedPaths: Set<string>;
  network: NetworkName;
}) {
  const isFlagged = flaggedPaths.has(node.path);
  return (
    <div
      className={`tree-node ${isFlagged ? 'flagged' : ''}`}
      style={{ marginLeft: node.depth === 0 ? 0 : 18 }}
    >
      <div className="tree-head">
        <span className="depth-tag">d{node.depth}</span>
        {node.contractId ? (
          <a
            href={explorerContractUrl(network, node.contractId)}
            target="_blank"
            rel="noreferrer"
            title={node.contractId}
          >
            {shortAddress(node.contractId)}
          </a>
        ) : (
          <span>{node.kind}</span>
        )}
        <strong>.{node.functionName ?? node.kind}()</strong>
        {isFlagged && <span className="badge badge-DANGER">FLAGGED</span>}
      </div>
      {node.args.length > 0 && (
        <ul className="args-list">
          {node.args.map((arg, i) => (
            <li key={i}>
              arg[{i}] ({arg.type}): {arg.value}
            </li>
          ))}
        </ul>
      )}
      {node.subInvocations.map((sub) => (
        <AuthTreeNode
          key={sub.path}
          node={sub}
          flaggedPaths={flaggedPaths}
          network={network}
        />
      ))}
    </div>
  );
}

export default function App() {
  const [mode, setMode] = useState<Mode>('scenarios');
  const [policy, setPolicy] = useState<PolicyProfileName>('strict-user');
  const [network, setNetwork] = useState<NetworkName>('testnet');
  const [activeScenarioId, setActiveScenarioId] = useState<string | null>(null);
  const [txHashInput, setTxHashInput] = useState<string>(
    'e3239c438fb1956b875eaa213d13d8188841676763f8d6061f8d388391fa93cd',
  );
  const [xdrInput, setXdrInput] = useState<string>('');
  const [simulateXdr, setSimulateXdr] = useState<boolean>(true);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<InspectionReport | null>(null);

  async function runLiveScenario(scenario: DemoScenario) {
    setLoading(true);
    setError(null);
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
      setReport(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  async function runHashInspect() {
    if (!txHashInput.trim()) return;
    setLoading(true);
    setError(null);
    setActiveScenarioId(null);
    try {
      const res = await inspectTransactionHash(txHashInput.trim(), { network, policy });
      setReport(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  async function runXdrInspect() {
    if (!xdrInput.trim()) return;
    setLoading(true);
    setError(null);
    setActiveScenarioId(null);
    try {
      const res = await inspectTransactionXdr(xdrInput.trim(), {
        network,
        policy,
        simulate: simulateXdr,
      });
      setReport(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  const flaggedPaths = new Set(
    (report?.findings ?? [])
      .filter((f) => f.severity === 'DANGER' && f.nodePath)
      .map((f) => f.nodePath!),
  );

  return (
    <div className="shell">
      <header className="header">
        <div className="brand">
          <div className="logo">GS</div>
          <div>
            <h1>GlassSign</h1>
            <p>
              Clear-signing firewall & live auth-tree simulator for Stellar Soroban (Protocol{' '}
              {testnetManifest.protocolVersion})
            </p>
          </div>
        </div>
        <div className="pill-row">
          <span className="pill">
            <strong>Zero Keys</strong> · Pure Client-Side
          </span>
          <span className="pill">
            <strong>Live RPC</strong> · soroban-testnet.stellar.org
          </span>
        </div>
      </header>

      <div className="grid">
        <aside className="card">
          <div className="tabs">
            <button
              className={`tab ${mode === 'scenarios' ? 'active' : ''}`}
              onClick={() => setMode('scenarios')}
            >
              Testnet Traps
            </button>
            <button
              className={`tab ${mode === 'hash' ? 'active' : ''}`}
              onClick={() => setMode('hash')}
            >
              TX Hash
            </button>
            <button
              className={`tab ${mode === 'xdr' ? 'active' : ''}`}
              onClick={() => setMode('xdr')}
            >
              Raw XDR
            </button>
          </div>

          <label className="label" htmlFor="policy-select">
            Security Policy Profile
          </label>
          <select
            id="policy-select"
            value={policy}
            onChange={(e) => setPolicy(e.target.value as PolicyProfileName)}
          >
            {(Object.keys(POLICIES) as PolicyProfileName[]).map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
          <p className="scenario-desc" style={{ marginTop: 6 }}>
            {POLICIES[policy].description}
          </p>

          {mode === 'scenarios' && (
            <div className="scenario-list">
              {SCENARIOS.map((sc) => (
                <button
                  key={sc.id}
                  className={`scenario-btn ${activeScenarioId === sc.id ? 'active' : ''}`}
                  disabled={loading}
                  onClick={() => runLiveScenario(sc)}
                >
                  <div className="scenario-head">
                    <span className="scenario-title">{sc.title}</span>
                    <span className={`badge badge-${sc.expected}`}>{sc.expected}</span>
                  </div>
                  <div className="scenario-desc">{sc.description}</div>
                </button>
              ))}
            </div>
          )}

          {mode === 'hash' && (
            <div>
              <label className="label" htmlFor="hash-network">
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

              <label className="label" htmlFor="hash-input">
                Transaction Hash
              </label>
              <input
                id="hash-input"
                value={txHashInput}
                onChange={(e) => setTxHashInput(e.target.value)}
                placeholder="64-char hex transaction hash..."
              />
              <button className="btn-primary" disabled={loading} onClick={runHashInspect}>
                {loading ? 'Fetching & Inspecting…' : 'Inspect On-Chain TX'}
              </button>
            </div>
          )}

          {mode === 'xdr' && (
            <div>
              <label className="label" htmlFor="xdr-network">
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

              <label className="label" htmlFor="xdr-input">
                Base64 TransactionEnvelope XDR
              </label>
              <textarea
                id="xdr-input"
                value={xdrInput}
                onChange={(e) => setXdrInput(e.target.value)}
                placeholder="Paste unsigned or signed Stellar TransactionEnvelope XDR..."
              />

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={simulateXdr}
                  onChange={(e) => setSimulateXdr(e.target.checked)}
                />
                Run live RPC simulation (discover hidden sub-invocations & events)
              </label>

              <button className="btn-primary" disabled={loading} onClick={runXdrInspect}>
                {loading ? 'Simulating & Inspecting…' : 'Inspect XDR'}
              </button>
            </div>
          )}
        </aside>

        <main className="card">
          {error && <div className="error-box">Error: {error}</div>}

          {!report && !loading && (
            <div className="empty-state">
              <p style={{ fontSize: 16, color: 'var(--text)', marginBottom: 8 }}>
                Select one of the 4 live Testnet scenarios on the left
              </p>
              <p style={{ fontSize: 13 }}>
                GlassSign builds an unsigned transaction, simulates it directly against{' '}
                <code>soroban-testnet.stellar.org</code> (Protocol 30), decodes the entire recursive{' '}
                <code>SorobanAuthorizationEntry</code> tree, and evaluates deterministic safety
                rules R01–R10 before any signature is produced.
              </p>
            </div>
          )}

          {loading && (
            <div className="empty-state">
              <p style={{ fontSize: 15, color: 'var(--accent)' }}>
                Simulating live on Stellar RPC & walking SorobanAuthorizationEntry tree…
              </p>
            </div>
          )}

          {report && !loading && (
            <>
              <div className={`verdict-banner verdict-${report.verdict}`}>
                <div>
                  <div className="verdict-title">
                    {report.verdict === 'ALLOW'
                      ? 'ALLOW — Safe to Sign'
                      : report.verdict === 'REVIEW'
                        ? 'REVIEW — Caution Advised'
                        : 'BLOCK — Signing Refused'}
                  </div>
                  <div className="verdict-meta">
                    Risk Score: {report.riskScore}/100 · Policy: {report.policy} · Network:{' '}
                    {report.network}
                  </div>
                </div>
                <span className={`badge badge-${report.verdict}`}>{report.verdict}</span>
              </div>

              {report.txHash && (
                <div className="verdict-meta" style={{ marginBottom: 12 }}>
                  TX:{' '}
                  <a href={explorerTxUrl(report.network, report.txHash)} target="_blank" rel="noreferrer">
                    {report.txHash}
                  </a>
                </div>
              )}

              {report.simulation && (
                <div className="verdict-meta" style={{ marginBottom: 12 }}>
                  Simulation: {report.simulation.succeeded ? 'SUCCESS' : 'FAILED'} · Ledger #
                  {report.simulation.latestLedger} · Events: {report.simulation.eventCount}
                  {report.simulation.minResourceFeeStroops
                    ? ` · MinResourceFee: ${report.simulation.minResourceFeeStroops} stroops`
                    : ''}
                </div>
              )}

              <div className="section-title">Clear-Signing Summary</div>
              <ul className="summary-list">
                {report.humanSummary.map((line, idx) => (
                  <li key={idx}>{line}</li>
                ))}
              </ul>

              {report.findings.length > 0 && (
                <>
                  <div className="section-title">Triggered Firewall Rules ({report.findings.length})</div>
                  {report.findings.map((f, idx) => (
                    <div key={idx} className={`finding-card ${f.severity}`}>
                      <div className="finding-head">
                        <span className={`badge badge-${f.severity}`}>{f.severity}</span>
                        <code>{f.ruleId}</code>
                        <span>{f.title}</span>
                      </div>
                      <div className="finding-body">{f.explanation}</div>
                    </div>
                  ))}
                </>
              )}

              <div className="section-title">
                Recursive Soroban Authorization Tree ({report.authEntries.length} entr
                {report.authEntries.length === 1 ? 'y' : 'ies'})
              </div>
              {report.authEntries.length === 0 ? (
                <p className="scenario-desc">No SorobanAuthorizationEntry items in this transaction.</p>
              ) : (
                report.authEntries.map((entry) => (
                  <div key={entry.index} style={{ marginBottom: 12 }}>
                    <div className="verdict-meta" style={{ marginBottom: 4 }}>
                      Auth Entry #{entry.index} · credentials: <strong>{entry.credentialType}</strong>
                      {entry.signerAddress ? ` (${shortAddress(entry.signerAddress)})` : ''}
                      {entry.signatureExpirationLedger !== undefined
                        ? ` · exp ledger ${entry.signatureExpirationLedger}`
                        : ''}
                    </div>
                    <AuthTreeNode
                      node={entry.rootInvocation}
                      flaggedPaths={flaggedPaths}
                      network={report.network}
                    />
                  </div>
                ))
              )}

              {report.assetFlows.length > 0 && (
                <>
                  <div className="section-title">Decoded Token Flows & Approvals</div>
                  <ul className="summary-list">
                    {report.assetFlows.map((flow, idx) => (
                      <li key={idx} style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>
                        [{flow.source}] <strong>{flow.kind}</strong> {formatStroops(flow.amount)} on{' '}
                        <a
                          href={explorerContractUrl(report.network, flow.contractId)}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {shortAddress(flow.contractId)}
                        </a>
                        {flow.from ? ` from ${shortAddress(flow.from)}` : ''}
                        {flow.to ? ` -> ${shortAddress(flow.to)}` : ''}
                        {flow.spender ? ` spender ${shortAddress(flow.spender)}` : ''}
                        {flow.expirationLedger ? ` (exp #${flow.expirationLedger})` : ''}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </>
          )}
        </main>
      </div>

      <footer className="footer">
        <span>
          Deployed Testnet contracts (Protocol {testnetManifest.protocolVersion}):{' '}
          <a
            href={explorerContractUrl('testnet', testnetManifest.contracts.benignTipJar.contractId)}
            target="_blank"
            rel="noreferrer"
          >
            benign_tip_jar
          </a>{' '}
          ·{' '}
          <a
            href={explorerContractUrl('testnet', testnetManifest.contracts.airdropTrap.contractId)}
            target="_blank"
            rel="noreferrer"
          >
            airdrop_trap
          </a>{' '}
          ·{' '}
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
        </span>
        <span>Independent open-source software (MIT / Apache-2.0) · Not affiliated with SDF</span>
      </footer>
    </div>
  );
}
