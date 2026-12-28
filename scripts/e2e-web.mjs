// The web app against the real binaries: a server, one native device, and a
// headless Chromium. They pair by code and send files both ways, over WebRTC,
// over the server's relay, and with both on, as in a new installation. Halfway
// through a file the page is reloaded, and it goes on from there.
//
//   apps/desktop/scripts/build-web.sh
//   cargo build -p fileshare-server -p fileshare-daemon -p fileshare-cli
//   E2E_DIR=/some/disk/dir BIN=target/debug node scripts/e2e-web.mjs
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { chromium, sleep, until } from './chromium.mjs';

const BIN = resolve(process.env.BIN ?? 'target/debug');
const PORT = Number(process.env.PORT ?? 18081);
const SIZE = Number(process.env.SIZE_MB ?? 60) * 1_000_000;
const base = resolve(process.env.E2E_DIR ?? 'target/e2e-web');

const server = `127.0.0.1:${PORT}`;
const serverSays = (dir) => `http_bind = "${server}"\ndata_dir = "${join(dir, 'data')}"
[stun]\nenabled = false\n[rendezvous.limits]\nrelay_bytes_per_sec = 200000000\n`;

const unpack = (zip, to) => promisify(execFile)('python3', ['-m', 'zipfile', '-e', zip, to]);

async function over(way) {
  const dir = join(base, way);
  rmSync(dir, { recursive: true, force: true });
  for (const d of ['src/folder/sub', 'native/dl', 'browser']) mkdirSync(join(dir, d), { recursive: true });
  process.env.E2E_DIR = dir;
  const at = (...p) => join(dir, ...p);
  writeFileSync(at('server.toml'), serverSays(dir));
  writeFileSync(at('native/config.toml'), `[transports]\ntcp = false\nquic = false\n${{ webrtc: 'relay = false', 'relay-ws': 'webrtc = false', both: '' }[way]}
[discovery]\nlan = false\nmainline = false\nkad = false\nnostr = false\nbluetooth = false\nrendezvous_servers = ["ws://${server}/v2/ws"]\n`);
  const big = randomBytes(SIZE);
  writeFileSync(at('src/big.bin'), big);
  writeFileSync(at('src/folder/sub/hi.txt'), 'hello');
  writeFileSync(at('src/folder/ağaç.txt'), 'there');
  writeFileSync(at('src/from the web.bin'), big.subarray(0, SIZE / 2));

  const running = [];
  const run = (name, program, ...args) => {
    const log = openSync(at(`${name}.log`), 'a');
    running.push(spawn(join(BIN, program), args, { stdio: ['ignore', log, log] }));
    closeSync(log);
  };
  const fsh = async (...args) =>
    (await promisify(execFile)(join(BIN, 'fsh'), ['--socket', at('native/sock'), ...args])).stdout;
  const native = async (id) => JSON.parse(await fsh('--json', 'show', id));

  run('server', 'fileshare-server', '--config', at('server.toml'));
  await sleep(500);
  run('native', 'fileshared', '--config', at('native/config.toml'), '--state-dir', at('native/state'),
    '--download-dir', at('native/dl'), '--socket', at('native/sock'), '--name', 'Native');
  const log = [];
  const browser = await chromium();
  let page;
  try {
    page = await browser.tab(`http://${server}/`, { downloads: at('browser'), log: (l) => log.push(l) });
    await page.sees('Welcome to FileShare', 30);
    await page.click('Skip');

    await page.click('Add someone');
    await page.click('Show my code');
    const code = await until('a code', async () => (await page.text()).match(/\d+-[a-z]+-[a-z]+(-[a-z]+)?/)?.[0]);
    await until('the native device', () => fsh('status').catch(() => null));
    const send = (...files) =>
      fsh('--json', 'send', '--no-wait', '--yes', '--to', ...files).then((said) => said.match(/[0-9a-f]{32}/)[0]);
    // Either may still be connecting to the server.
    await until('the code to work', () => send(code, at('src/folder')).catch((e) => void log.push(e.stderr)), 15);
    await page.sees('Native');
    await page.click('Accept');
    const file = (name) => at('browser', name);
    const arrives = (name, seconds) =>
      until(`${name} to arrive`, () => existsSync(file(name)) && !existsSync(`${file(name)}.crdownload`), seconds);
    // Several files are one download.
    await arrives('folder.zip');
    await unpack(file('folder.zip'), at('unpacked'));
    assert.equal(readFileSync(at('unpacked/folder/sub/hi.txt'), 'utf8'), 'hello');
    assert.equal(readFileSync(at('unpacked/folder/ağaç.txt'), 'utf8'), 'there');
    console.log(`${way}: paired, and a folder came in`);

    const me = JSON.parse(await fsh('--json', 'peers', 'list')).find((p) => p.name === 'Web browser');
    // They're listed by the second they began in: it's to be the first of them.
    await sleep(1000);
    let since = Date.now();
    const id = await send(me.peer, at('src/big.bin'));
    await page.sees('Accept');
    // As its notification opens it.
    await page.run((id) => void (location.hash = `#offer=${id}`), id);
    await page.sees('From Native');
    await until('the focus in it', () => page.run(() => !!document.activeElement?.closest('[role=dialog]')));
    await page.click('Accept');
    const { paths } = await until('half of it', async () => {
      const t = await native(id);
      return t.bytes_done > SIZE / 3 && t;
    }, 60);
    const used = new Set(paths.map((p) => p.transport));
    // With both, the relay connects first, and the direct one joins it.
    if (way === 'both') assert.ok(used.has('webrtc'), JSON.stringify(paths));
    else assert.deepEqual([...used], [way], JSON.stringify(paths));
    const before = (await native(id)).status.state;
    await page.reload();
    await arrives('big.bin', 30);
    assert.ok(readFileSync(file('big.bin')).equals(big), 'big.bin is the same');
    console.log(`${way}: a large file came in, with a reload at "${before}": ${((Date.now() - since) / 1000).toFixed(1)} s`);

    // The browser may have asked, and the user said no: it's still here.
    rmSync(file('big.bin'));
    await page.click('Save');
    await arrives('big.bin');
    assert.ok(readFileSync(file('big.bin')).equals(big), 'big.bin is the same when saved again');
    assert.deepEqual(readdirSync(at('browser')).filter((f) => /\.(bin|zip|txt)$/.test(f)).sort(), ['big.bin', 'folder.zip']);

    void fsh('receive', '--yes').catch(() => {});
    page.picks([at('src/from the web.bin')]);
    since = Date.now();
    await page.click('Native');
    await page.click('Send to Native');
    const got = at('native/dl/from the web.bin');
    await until('what the browser sends', () => existsSync(got), 60);
    assert.ok(readFileSync(got).equals(big.subarray(0, SIZE / 2)), 'what the browser sent is the same');
    console.log(`${way}: a file went out: ${((Date.now() - since) / 1000).toFixed(1)} s`);
  } catch (e) {
    console.log(log.slice(-40).join('\n'));
    console.log(await page?.text());
    console.log(await fsh('ls').catch(String));
    throw e;
  } finally {
    await browser.close();
    for (const child of running) child.kill();
    await sleep(300);
  }
}

/** One tab has FileShare, and it's the one where it was wanted last. Without the
 * server, the page still opens. */
async function tabs() {
  const dir = join(base, 'tabs');
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  process.env.E2E_DIR = dir;
  writeFileSync(join(dir, 'server.toml'), serverSays(dir));
  const child = spawn(join(BIN, 'fileshare-server'), ['--config', join(dir, 'server.toml')], { stdio: 'ignore' });
  await sleep(500);
  const browser = await chromium();
  try {
    const open = [];
    for (let i = 0; i < 3; i++) {
      open.push(await browser.tab(`http://${server}/`));
      await open[i].sees(i ? 'open in another tab' : 'Welcome to FileShare', 30);
    }
    const here = async (tab) => (await tab.text()).length > 0 && !(await tab.text()).includes('open in another tab');
    const only = (i) =>
      until(`only tab ${i} to have it`, async () => (await Promise.all(open.map(here))).every((has, n) => has === (n === i)));
    await only(0);
    for (const i of [2, 0, 1]) {
      await open[i].click('Use it here');
      await only(i);
    }
    await open[1].close();
    open.splice(1, 1);
    await until('another to have it', async () => (await Promise.all(open.map(here))).filter(Boolean).length === 1);
    await until('all of it to be kept', () =>
      open[0].run(async () => {
        const kept = await Promise.all((await caches.keys()).map(async (name) => (await (await caches.open(name)).keys()).map((r) => r.url)));
        return ['.wasm', 'jsQR', 'thread.worker'].every((part) => kept.flat().some((url) => url.includes(part)));
      }),
    );
    child.kill();
    await sleep(300);
    const page = await browser.tab(`http://${server}/`);
    await page.sees('open in another tab', 30);
    await page.click('Use it here');
    await until('it to run without the server', () => here(page));
    console.log('tabs: one at a time, also without the server');
  } finally {
    await browser.close();
    child.kill();
    await sleep(300);
  }
}

if (process.argv.length === 2) await tabs();
for (const way of process.argv.length > 2 ? process.argv.slice(2) : ['webrtc', 'relay-ws', 'both']) await over(way);
