import { describe, expect, it } from 'vitest';
import { parseScanned, qrSvg } from './qr';

describe('qr', () => {
  it('reads every link form', () => {
    expect(parseScanned('fileshare://code/482913-violet-otter-tango')).toEqual({ kind: 'code', code: '482913-violet-otter-tango' });
    expect(parseScanned('https://fs.myc.li/#code=482913-violet-otter-tango')).toEqual({ kind: 'code', code: '482913-violet-otter-tango' });
    expect(parseScanned('  482913-Violet-Otter-Tango ')).toEqual({ kind: 'code', code: '482913-violet-otter-tango' });
    expect(parseScanned('fileshare://peer/abc?a=x')).toEqual({ kind: 'card', uri: 'fileshare://peer/abc?a=x' });
  });
  it('ignores anything else', () => {
    expect(parseScanned('https://example.com/')).toBeNull();
    expect(parseScanned('https://fs.myc.li/?code=1-a-b')).toBeNull(); // codes never go in the query
    expect(parseScanned('hello')).toBeNull();
  });
  it('draws an svg', () => {
    expect(qrSvg('fileshare://code/1-a-b')).toMatch(/^<svg[^>]*viewBox="0 0 \d+ \d+"/);
  });
});
