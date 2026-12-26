import { describe, expect, it } from 'vitest';
import { parseScanned } from './qr';

describe('qr', () => {
  it('reads every link form', () => {
    expect(parseScanned('fileshare://code/482913-violet-otter-tango')).toEqual({ kind: 'code', code: '482913-violet-otter-tango' });
    expect(parseScanned('https://fs.myc.li/#code=482913-violet-otter-tango')).toEqual({ kind: 'code', code: '482913-violet-otter-tango' });
    expect(parseScanned('  482913-Violet-Otter-Tango ')).toEqual({ kind: 'code', code: '482913-violet-otter-tango' });
    expect(parseScanned('fileshare://peer/abc?a=x')).toEqual({ kind: 'card', uri: 'fileshare://peer/abc?a=x' });
  });
  it('reads a code link with address hints and keeps them', () => {
    // As `fsh code create` and the desktop app make them.
    const uri =
      'fileshare://code/033184-crown-molar-magnet?a=relay%2Bwss%3A%2F%2Ffs.myc.li%2Fz5q2&a=tcp%3A%2F%2F10.42.0.1%3A36327';
    expect(parseScanned(uri)).toEqual({ kind: 'code', code: '033184-crown-molar-magnet', uri });
    expect(parseScanned(uri.replace('fileshare://code/', 'https://fs.myc.li/#code=').replace('?', '&'))).toEqual({
      kind: 'code',
      code: '033184-crown-molar-magnet',
      uri,
    });
    expect(parseScanned('fileshare://code/033184-crown-molar-magnet#x')?.kind).toBe('code');
    expect(parseScanned('fileshare://code/not-a-code?a=x')).toBeNull();
    expect(parseScanned('fileshare://code/%')).toBeNull();
    expect(parseScanned(' 7 Guitar  Castle ')).toEqual({ kind: 'code', code: '7-guitar-castle' });
  });
  it('ignores anything else', () => {
    expect(parseScanned('https://example.com/')).toBeNull();
    expect(parseScanned('https://fs.myc.li/?code=1-a-b')).toBeNull(); // codes never go in the query
    expect(parseScanned('hello')).toBeNull();
  });
});
