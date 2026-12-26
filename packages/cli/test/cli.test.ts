import { describe, expect, it } from 'vitest';
import { Account, Asset, Keypair, Networks, Operation, TransactionBuilder } from '@stellar/stellar-sdk';
import { runCli } from '../src/index.js';

describe('@glasssign/cli', () => {
  it('returns exit code 0 on a safe payment XDR', async () => {
    const src = Keypair.random().publicKey();
    const dst = Keypair.random().publicKey();
    const tx = new TransactionBuilder(new Account(src, '1'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(Operation.payment({ destination: dst, asset: Asset.native(), amount: '2' }))
      .setTimeout(30)
      .build();

    const code = await runCli(['inspect', '--xdr', tx.toXDR(), '--json']);
    expect(code).toBe(0);
  });

  it('returns exit code 2 when BLOCKing an accountMerge trap', async () => {
    const src = Keypair.random().publicKey();
    const dst = Keypair.random().publicKey();
    const tx = new TransactionBuilder(new Account(src, '1'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(Operation.accountMerge({ destination: dst }))
      .setTimeout(30)
      .build();

    const code = await runCli(['inspect', '--xdr', tx.toXDR(), '--json']);
    expect(code).toBe(2);
  });
});
