import type { InspectionReport, RuleFinding } from '@glasssign/core';
import type { ReportMetadata } from '../metadata';
import {
  buildOutcomeSentence,
  describeFindingPlain,
  findNodeByPath,
  formatFeeXlm,
  reconcileAssetFlows,
  shortAddr,
  verdictSubtitle,
} from '../presentation';
import { AddressValue, AuthTreeNode, FlowRow, explorerTxUrl } from './InspectorViews';

export interface EnforcementStatus {
  signerCalls: number;
  pinnedAuthCount: number;
  blockCode?: string;
}

export function ReportView({
  report,
  metadata,
  enforcementStatus,
  highlightedNodeId,
  onJumpToTreeNode,
}: {
  report: InspectionReport;
  metadata: ReportMetadata;
  enforcementStatus: EnforcementStatus | null;
  highlightedNodeId: string | null;
  onJumpToTreeNode: (entryIndex: number, path: string) => void;
}) {
  const findingsByPath = new Map<string, RuleFinding[]>();
  for (const f of report.findings) {
    if (!f.nodePath) continue;
    const list = findingsByPath.get(f.nodePath) ?? [];
    list.push(f);
    findingsByPath.set(f.nodePath, list);
  }

  const reconciled = reconcileAssetFlows(
    report.assetFlows,
    Boolean(report.simulation?.succeeded),
    metadata.tokens,
  );
  const outcomeSentence = buildOutcomeSentence(report, metadata, reconciled);
  const sortedFindings = [...report.findings].sort((a, b) => {
    const rank = { DANGER: 0, WARN: 1, INFO: 2 };
    return rank[a.severity] - rank[b.severity];
  });

  return (
    <article className="report">
      <section className="report-lead">
        <h2 className="outcome-headline" data-headline>
          {outcomeSentence}
        </h2>
        <div className={`verdict-bar verdict-${report.verdict}`} data-verdict={report.verdict}>
          <span className="verdict-word">{report.verdict}</span>
          <span className="verdict-note">{verdictSubtitle(report.verdict)}</span>
        </div>
        {enforcementStatus && (
          <p className="enforcement-note" data-enforcement>
            {enforcementStatus.signerCalls > 0 ? (
              <>
                <strong>Signer called: {enforcementStatus.signerCalls}</strong> — exact inspected
                auth tree signed ({enforcementStatus.pinnedAuthCount} entry, no re-simulation).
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

      {sortedFindings.length > 0 && (
        <section className="report-section">
          <h3 className="section-heading">
            {report.verdict === 'BLOCK' ? 'Flagged calls' : 'Policy notes'}
          </h3>
          <ul className="findings-list">
            {sortedFindings.map((f, idx) => {
              const located = findNodeByPath(report, f.nodePath);
              return (
                <li key={idx} className={`finding-item finding-${f.severity}`}>
                  <div className="finding-top">
                    <span className="finding-title">{f.title}</span>
                    <span className="mono finding-rule">{f.ruleId}</span>
                  </div>
                  <p className="finding-desc">{describeFindingPlain(f, report, metadata)}</p>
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
                        onClick={() => onJumpToTreeNode(located.entryIndex, f.nodePath!)}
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
              <FlowRow key={row.id} flow={row} network={report.network} metadata={metadata} />
            ))}
          </div>
        </section>
      )}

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
                    <dd className="mono">{formatFeeXlm(report.simulation.minResourceFeeStroops)}</dd>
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
  );
}
