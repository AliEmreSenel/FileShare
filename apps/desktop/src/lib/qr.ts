// QR codes: drawing them (codes and contact cards in the web app, where
// the native side can't render them) and making sense of scanned ones.
import qrcode from 'qrcode-generator';

/** An SVG QR code for `text`, black on white, scaling to its container. */
export function qrSvg(text: string): string {
  const qr = qrcode(0, 'M');
  qr.addData(text, 'Byte');
  qr.make();
  const n = qr.getModuleCount();
  const quiet = 2;
  let path = '';
  for (let y = 0; y < n; y++) {
    for (let x = 0; x < n; x++) {
      if (qr.isDark(y, x)) path += `M${x + quiet} ${y + quiet}h1v1h-1z`;
    }
  }
  const size = n + quiet * 2;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges"><rect width="${size}" height="${size}" fill="#fff"/><path d="${path}" fill="#000"/></svg>`;
}

/**
 * What a scanned QR code asks for. A code from a FileShare link keeps the
 * whole link (`uri`): its `?a=` hints say where the other device listens,
 * so pairing works even without the rendezvous server.
 */
export type Scanned = { kind: 'code'; code: string; uri?: string } | { kind: 'card'; uri: string };

const CODE = /^\d{1,7}-[a-z]+(?:-[a-z]+){1,6}$/;

/**
 * Accepts our own links (`fileshare://code/…`, `fileshare://peer/…`), web
 * app links (`https://<server>/#code=…`) and a bare code.
 */
export function parseScanned(raw: string): Scanned | null {
  const text = raw.trim();
  if (text.startsWith('fileshare://code/')) {
    // The code is the path; address hints follow in the query.
    const path = text.slice('fileshare://code/'.length).split(/[?#]/)[0];
    const code = decodeURIComponent(path).toLowerCase();
    if (!CODE.test(code)) return null;
    return text.length > 'fileshare://code/'.length + path.length ? { kind: 'code', code, uri: text } : { kind: 'code', code };
  }
  if (text.startsWith('fileshare://peer/')) return { kind: 'card', uri: text };
  try {
    const url = new URL(text);
    if (url.protocol === 'https:' || url.protocol === 'http:') {
      const code = new URLSearchParams(url.hash.slice(1)).get('code')?.toLowerCase();
      if (code && CODE.test(code)) return { kind: 'code', code };
    }
  } catch {
    /* not a URL */
  }
  const bare = text.toLowerCase();
  return CODE.test(bare) ? { kind: 'code', code: bare } : null;
}
