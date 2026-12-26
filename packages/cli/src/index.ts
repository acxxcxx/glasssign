#!/usr/bin/env node
import {
  formatReportText,
  inspectAuthEntriesXdr,
  inspectTransactionHash,
  inspectTransactionXdr,
  type NetworkName,
  type PolicyProfileName,
} from '@glasssign/core';

function printUsage(): void {
  console.log(`GlassSign CLI — Clear-signing firewall for Stellar Soroban

Usage:
  glasssign inspect --xdr <base64> [--network testnet|mainnet] [--simulate] [--policy strict-user|agent-x402|treasury-multisig] [--json]
  glasssign inspect --auth <base64> [--network testnet|mainnet] [--policy ...] [--json]
  glasssign inspect --tx-hash <hex> [--network testnet|mainnet] [--policy ...] [--json]
`);
}

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

export async function runCli(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h') {
    printUsage();
    return 0;
  }
  if (cmd !== 'inspect') {
    console.error(`Unknown command: ${cmd}`);
    printUsage();
    return 1;
  }

  const network = (getFlag(rest, '--network') ?? 'testnet') as NetworkName;
  const policy = (getFlag(rest, '--policy') ?? 'strict-user') as PolicyProfileName;
  const rpcUrl = getFlag(rest, '--rpc');
  const asJson = rest.includes('--json');
  const simulate = rest.includes('--simulate');

  const xdrArg = getFlag(rest, '--xdr');
  const authArg = getFlag(rest, '--auth');
  const txHashArg = getFlag(rest, '--tx-hash');

  let report;
  if (txHashArg) {
    report = await inspectTransactionHash(txHashArg, { network, policy, rpcUrl });
  } else if (xdrArg) {
    report = await inspectTransactionXdr(xdrArg, { network, policy, rpcUrl, simulate });
  } else if (authArg) {
    report = inspectAuthEntriesXdr([authArg], { network, policy });
  } else {
    console.error('Provide one of --xdr, --auth, or --tx-hash.');
    printUsage();
    return 1;
  }

  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatReportText(report));
  }

  return report.verdict === 'BLOCK' ? 2 : 0;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('index.js')) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    });
}
