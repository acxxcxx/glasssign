import { useState } from 'react';
import {
  Asset,
  Contract,
  Networks,
  Transaction,
  TransactionBuilder,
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
  type InspectionReport,
  type NetworkName,
  type PolicyProfileName,
  type SigningIntent,
} from '@glasssign/core';
import testnetManifest from '../../../deployments/testnet.json';
import { explorerContractUrl, nodeAnchorId } from './components/InspectorViews';
import { ReportView, type EnforcementStatus } from './components/ReportView';
import { fetchReportMetadata, type ReportMetadata } from './metadata';
import { parseXlmToStroops } from './presentation';
import {
  DEMO_RECIPIENT,
  DEMO_USER,
  INTENT_TESTS,
  SCENARIOS,
  type DemoScenario,
} from './scenarios';

type Mode = 'scenarios' | 'intent' | 'hash' | 'xdr';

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

  async function buildScenarioTx(scenario: DemoScenario): Promise<Transaction> {
    const server = new rpc.Server(testnetManifest.rpcUrl);
    const [account, latest] = await Promise.all([
      server.getAccount(DEMO_USER),
      server.getLatestLedger(),
    ]);
    const xlmSacId = Asset.native().contractId(Networks.TESTNET);
    return new TransactionBuilder(account, {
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
  }

  async function runLiveScenario(scenario: DemoScenario) {
    setLoading(true);
    setError(null);
    setEnforcementStatus(null);
    setActiveScenarioId(scenario.id);
    try {
      const tx = await buildScenarioTx(scenario);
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
      const tx = await buildScenarioTx(scenario);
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

          {report && !loading && (
            <ReportView
              report={report}
              metadata={metadata}
              enforcementStatus={enforcementStatus}
              highlightedNodeId={highlightedNodeId}
              onJumpToTreeNode={jumpToTreeNode}
            />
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
