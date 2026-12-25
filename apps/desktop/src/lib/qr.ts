// Making sense of scanned QR codes.

/**
 * What a scanned QR code asks for. A code from a FileShare link keeps the
 * whole link (`uri`): its `?a=` hints say where the other device listens,
 * so pairing works even without the rendezvous server.
 */
export type Scanned = { kind: 'code'; code: string; uri?: string } | { kind: 'card'; uri: string };

const CODE = /^\d{1,7}-[a-z]+(?:-[a-z]+){1,6}$/;

/** A web app's link, `https://<server>/#code=12-alpha-beta&a=…`, as our own:
 * `fileshare://code/12-alpha-beta?a=…`. */
export function codeLink(url: URL): string | null {
  if (!/^https?:$/.test(url.protocol) || !url.hash.startsWith('#code=')) return null;
  return `fileshare://code/${url.hash.slice('#code='.length).replace('&', '?')}`;
}

/**
 * Accepts our own links (`fileshare://code/…`, `fileshare://peer/…`), web
 * app links (`https://<server>/#code=…`) and a bare code, typed with spaces too.
 */
export function parseScanned(raw: string): Scanned | null {
  let text = raw.trim();
  try {
    text = codeLink(new URL(text)) ?? text;
  } catch {
    // Not a link.
  }
  if (text.startsWith('fileshare://code/')) {
    // The code is the path; address hints follow in the query.
    const path = text.slice('fileshare://code/'.length).split(/[?#]/)[0];
    const code = path.toLowerCase();
    if (!CODE.test(code)) return null;
    return text.length > 'fileshare://code/'.length + path.length ? { kind: 'code', code, uri: text } : { kind: 'code', code };
  }
  if (text.startsWith('fileshare://peer/')) return { kind: 'card', uri: text };
  // As people read it out, or type it.
  const bare = text.toLowerCase().replace(/\s+/g, '-');
  return CODE.test(bare) ? { kind: 'code', code: bare } : null;
}
