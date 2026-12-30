// A headless Chromium to try the web app in, over its DevTools protocol.
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Wait until `what` says something. */
export async function until(name, what, seconds = 20) {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(100)) {
    const said = await what();
    if (said) return said;
  }
  throw new Error(`waited ${seconds} s for: ${name}`);
}

export async function chromium() {
  const profile = await mkdtemp(join(process.env.E2E_DIR ?? tmpdir(), 'chromium-'));
  const program = process.env.CHROMIUM ?? 'chromium';
  const options = ['--headless=new', '--no-first-run', '--remote-debugging-port=0', `--user-data-dir=${profile}`];
  // Its sandbox doesn't start in some containers, CI among them.
  if (process.env.CI) options.push('--no-sandbox');
  const child = spawn(program, [...options, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const url = await new Promise((resolve, reject) => {
    child.once('exit', () => reject(new Error(`${program} did not start`)));
    createInterface(child.stderr).on('line', (line) => {
      const found = line.match(/DevTools listening on (\S+)/)?.[1];
      if (found) resolve(found);
    });
  });
  const socket = new WebSocket(url);
  await new Promise((resolve, reject) => ([socket.onopen, socket.onerror] = [resolve, reject]));
  const asked = new Map();
  const tabs = new Map();
  let next = 1;
  const ask = (method, params = {}, sessionId) =>
    new Promise((resolve, reject) => {
      asked.set(next, { resolve, reject, method });
      socket.send(JSON.stringify({ id: next++, method, params, sessionId }));
    });
  socket.onmessage = ({ data }) => {
    const { id, result, error, method, params, sessionId } = JSON.parse(data);
    if (id) {
      const question = asked.get(id);
      asked.delete(id);
      if (error) question.reject(new Error(`${question.method}: ${error.message}`));
      else question.resolve(result);
    } else tabs.get(sessionId)?.(method, params);
  };

  /** Open `url` in a new tab. */
  async function tab(url, { downloads, log = () => {} } = {}) {
    const { targetId } = await ask('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await ask('Target.attachToTarget', { targetId, flatten: true });
    const it = (method, params) => ask(method, params, sessionId);
    tabs.set(sessionId, (method, params) => {
      if (method === 'Runtime.consoleAPICalled') log(params.args.map((a) => a.value ?? a.description).join(' '));
      if (method === 'Runtime.exceptionThrown') log(`exception: ${params.exceptionDetails.exception?.description}`);
      if (method === 'Log.entryAdded' && params.entry.level !== 'info') log(`${params.entry.level}: ${params.entry.text} ${params.entry.url ?? ''}`);
      if (method === 'Target.attachedToTarget') workers(params.sessionId);
      // "Leave the page?"
      if (method === 'Page.javascriptDialogOpening') it('Page.handleJavaScriptDialog', { accept: true });
      if (method === 'Page.fileChooserOpened') {
        ask('DOM.setFileInputFiles', { files: picks, backendNodeId: params.backendNodeId }, sessionId);
      }
    });
    let picks = [];
    // Workers have a console as well, and workers of their own.
    const nested = { autoAttach: true, waitForDebuggerOnStart: false, flatten: true };
    const workers = async (session) => {
      tabs.set(session, tabs.get(sessionId));
      await ask('Runtime.enable', {}, session).catch(() => {});
      await ask('Target.setAutoAttach', nested, session).catch(() => {});
    };
    await Promise.all([
      it('Runtime.enable'),
      it('Log.enable'),
      it('Page.enable'),
      it('Page.setInterceptFileChooserDialog', { enabled: true }),
      it('Target.setAutoAttach', nested),
    ]);
    if (downloads) {
      await ask('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads });
    }
    await it('Page.navigate', { url });
    /** Run `code` (a function, given `args`) in the page. */
    const run = async (code, ...args) => {
      const expression = `(${code})(...${JSON.stringify(args)})`;
      const { result, exceptionDetails: wrong } = await it('Runtime.evaluate', {
        expression,
        awaitPromise: true,
        returnByValue: true,
        userGesture: true,
      });
      if (wrong) throw new Error(wrong.exception?.description ?? wrong.text);
      return result.value;
    };
    const text = () => run(() => document.body?.innerText ?? '');
    return {
      ask: it,
      run,
      text,
      /** Click what has `label` as one of its lines, once it's there. */
      click: (label) =>
        until(`a button "${label}"`, () =>
          run((label) => {
            const all = [...document.querySelectorAll('button, summary, label')];
            const says = (b) => [b.getAttribute('aria-label'), ...b.innerText.split('\n').map((line) => line.trim())];
            const found = all.find((b) => !b.disabled && !b.closest('[inert]') && b.checkVisibility() && says(b).includes(label));
            found?.focus();
            found?.click();
            return !!found;
          }, label),
        ),
      sees: (what, seconds) => until(`the page to say "${what}"`, async () => (await text()).includes(what), seconds),
      /** What the user picks when the page asks for files. */
      picks: (files) => (picks = files),
      reload: () => it('Page.reload'),
      close: () => ask('Target.closeTarget', { targetId }),
    };
  }

  return {
    tab,
    async close() {
      const gone = new Promise((resolve) => child.once('exit', resolve));
      child.kill();
      await gone;
      await rm(profile, { recursive: true, force: true, maxRetries: 5 });
    },
  };
}
