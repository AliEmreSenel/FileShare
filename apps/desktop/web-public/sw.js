// Keeps the app shell available offline and quick to open. The network
// always wins when it answers, so a new server version shows up at once.
const CACHE = 'fileshare-app-VERSION'; // vite.config.ts fills it in
const BUILT = []; // and here as well
const SHELL = ['/', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png', ...BUILT];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Files shared from another app (Web Share Target). They wait in IndexedDB
// until the page takes them (`takePendingShare` in src/web/page.ts).
const SHARE_DB = 'fileshare-share';
const SHARE_STORE = 'batches';

function openShareDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(SHARE_DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(SHARE_STORE, { autoIncrement: true });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function keepShare(request) {
  try {
    const form = await request.formData();
    const files = form
      .getAll('files')
      .filter((f) => f && typeof f === 'object' && 'name' in f)
      .map((f) => ({ name: f.name || 'shared', type: f.type || '', blob: f }));
    const text = [form.get('title'), form.get('text'), form.get('url')].filter(Boolean).join('\n');
    if (files.length === 0 && text) {
      files.push({ name: 'shared.txt', type: 'text/plain', blob: new Blob([text], { type: 'text/plain' }) });
    }
    if (files.length > 0) {
      const db = await openShareDb();
      await new Promise((resolve, reject) => {
        const tx = db.transaction(SHARE_STORE, 'readwrite');
        tx.objectStore(SHARE_STORE).add({ files, at: Date.now() });
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
      });
      db.close();
    }
    return Response.redirect('/?share=1', 303);
  } catch {
    return Response.redirect('/?share=failed', 303);
  }
}

// A tap on an offer's notification: show the page and tell it which.
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({ type: 'window' }).then(async ([page]) => {
      if (!page) return self.clients.openWindow(`/#offer=${e.notification.tag}`);
      page.postMessage(e.notification.tag);
      return page.focus();
    })
  );
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method === 'POST' && url.origin === location.origin && url.pathname === '/share-target') {
    e.respondWith(keepShare(e.request));
    return;
  }
  if (e.request.method !== 'GET' || url.origin !== location.origin || url.pathname.startsWith('/v2/')) return;
  e.respondWith(
    fetch(e.request)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(e.request, copy));
        }
        return res;
      })
      .catch(() => caches.match(e.request).then((hit) => hit || caches.match('/')))
  );
});
