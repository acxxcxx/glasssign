import { describe, expect, it } from 'vitest';
import type { AssetFlow } from '@glasssign/core';
import { formatTokenAmount, reconcileAssetFlows } from '../src/presentation';
import type { TokenMetadata } from '../src/metadata';

const XLM_META: TokenMetadata = {
  contractId: 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC',
  symbol: 'XLM',
  decimals: 7,
  isNative: true,
};

const USDC_META: TokenMetadata = {
  contractId: 'CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA',
  symbol: 'USDC',
  decimals: 6,
  isNative: false,
};

describe('amount formatting and transfer matching', () => {
  it('formats token amounts using contract symbol and decimals', () => {
    expect(formatTokenAmount('10000000', XLM_META)).toBe('1 XLM');
    expect(formatTokenAmount('12500000', XLM_META)).toBe('1.25 XLM');
    expect(formatTokenAmount('2500000', USDC_META)).toBe('2.5 USDC');
    expect(formatTokenAmount('170141183460469231731687303715884105727', XLM_META)).toBe(
      'Unlimited XLM',
    );
  });

  it('merges matching auth and simulation_event transfers into one row', () => {
    const flows: AssetFlow[] = [
      {
        kind: 'transfer',
        contractId: XLM_META.contractId,
        from: 'GAMCR5QMATEVLWSDMRLT2W44XPREGGY2XKHBC6G2T2Y5DWCUYBT2SU6D',
        to: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
        amount: '10000000',
        source: 'simulation_event',
      },
      {
        kind: 'transfer',
        contractId: XLM_META.contractId,
        from: 'GAMCR5QMATEVLWSDMRLT2W44XPREGGY2XKHBC6G2T2Y5DWCUYBT2SU6D',
        to: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
        amount: '10000000',
        source: 'auth',
      },
    ];

    const res = reconcileAssetFlows(flows, true, { [XLM_META.contractId]: XLM_META });
    expect(res.hasMismatch).toBe(false);
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0]?.matchStatus).toBe('matched');
  });

  it('warns when auth and simulation_event amounts do not match', () => {
    const flows: AssetFlow[] = [
      {
        kind: 'transfer',
        contractId: XLM_META.contractId,
        from: 'GAMCR5QMATEVLWSDMRLT2W44XPREGGY2XKHBC6G2T2Y5DWCUYBT2SU6D',
        to: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
        amount: '500000000',
        source: 'simulation_event',
      },
      {
        kind: 'transfer',
        contractId: XLM_META.contractId,
        from: 'GAMCR5QMATEVLWSDMRLT2W44XPREGGY2XKHBC6G2T2Y5DWCUYBT2SU6D',
        to: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
        amount: '10000000',
        source: 'auth',
      },
    ];

    const res = reconcileAssetFlows(flows, true, { [XLM_META.contractId]: XLM_META });
    expect(res.hasMismatch).toBe(true);
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0]?.matchStatus).toBe('mismatch');
    expect(res.mismatchWarnings[0]).toContain('1 XLM');
    expect(res.mismatchWarnings[0]).toContain('50 XLM');
  });
});
