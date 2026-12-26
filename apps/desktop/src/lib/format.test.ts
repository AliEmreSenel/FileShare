import { describe, expect, it } from 'vitest';
import {
  apart, OFFLINE,
  hashingPct, hashingText,
  classifyFileType,
  computeEtaSeconds,
  formatBytes,
  formatEta,
  formatSpeed,
  getStatusInfo,
  hashPrefix,
  initialsFor,
  splitSasWords,
  baseName, summarizeTransferPaths, transferStatus, formatLimit, plain, describeFiles, missingCount } from './format';
import type { TransferSummary } from './types';

describe('format helpers', () => {
  it('says what went wrong without words for programmers', () => {
    expect(plain('Error: invalid params: not a relay pass')).toBe('not a relay pass');
    expect(plain('Nothing was sent: malformed message: no files. File error: gone')).toBe('Nothing was sent: no files. File error: gone');
  });

  it('formats byte sizes across units', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.50 KB');
    expect(formatBytes(12 * 1024 * 1024)).toBe('12.0 MB');
    expect(formatBytes(2.5 * 1024 * 1024 * 1024)).toBe('2.50 GB');
  });

  it('formats speed and ETA cleanly', () => {
    expect(formatSpeed(0)).toBe('—');
    expect(formatSpeed(2048)).toBe('2.00 KB/s');
    expect(formatEta(null)).toBe('—');
    expect(formatEta(45)).toBe('45s');
    expect(formatEta(125)).toBe('2m 5s');
    expect(formatEta(3675)).toBe('1h 1m');
    expect(computeEtaSeconds(500, 1500, 250)).toBe(4);
    expect(computeEtaSeconds(1500, 1500, 0)).toBe(0);
    expect(computeEtaSeconds(500, 1500, 0)).toBeNull();
  });

  it('extracts hash prefix and SAS words', () => {
    const root = 'a3f8c01b92e4deadbeef00112233445566778899aabbccddeeff001122334455';
    expect(hashPrefix(root, 12)).toBe('a3f8c01b92e4…');
    expect(hashPrefix('short', 12)).toBe('short');
    expect(splitSasWords('amber delta otter prism walnut')).toEqual([
      'amber',
      'delta',
      'otter',
      'prism',
      'walnut',
    ]);
  });

  it('computes avatar initials and classifies file types', () => {
    expect(initialsFor('Alice Laptop', 'peer123')).toBe('AL');
    expect(initialsFor('Studio', 'peer123')).toBe('ST');
    expect(initialsFor(null, 'k3qf7xza')).toBe('K3');

    expect(classifyFileType('photos/vacation.heic')).toBe('image');
    expect(classifyFileType('clips/demo.mp4')).toBe('video');
    expect(classifyFileType('track.flac')).toBe('audio');
    expect(classifyFileType('bundle.tar.gz')).toBe('archive');
    expect(classifyFileType('report.pdf')).toBe('pdf');
    expect(classifyFileType('src/main.rs')).toBe('code');
    expect(classifyFileType('notes.md')).toBe('document');
    expect(classifyFileType('blob.bin')).toBe('file');
  });

  it('summarizes direct vs relayed vs multipath badges from TransferSummary.paths', () => {
    expect(summarizeTransferPaths([]).kind).toBe('pending');
    expect(
      summarizeTransferPaths([{ transport: 'tcp', remote: 'tcp://10.0.0.2:7000', relayed: false }])
    ).toMatchObject({ kind: 'direct', label: 'Direct · TCP' });
    expect(
      summarizeTransferPaths([
        { transport: 'relay-ws', remote: 'relay+wss://r.example/x', relayed: true },
      ])
    ).toMatchObject({ kind: 'relayed', label: 'Relayed · RELAY-WS' });
    expect(
      summarizeTransferPaths([
        { transport: 'quic', remote: 'quic://1.2.3.4:4433', relayed: false },
        { transport: 'relay-ws', remote: 'relay+wss://r.example/x', relayed: true },
      ])
    ).toMatchObject({ kind: 'multipath', label: 'Multipath · QUIC + RELAY-WS' });
    const ble = { transport: 'ble', remote: 'ble://AA:BB:CC:DD:EE:FF', relayed: false };
    expect(summarizeTransferPaths([ble])).toMatchObject({ label: 'Direct · Bluetooth' });
    expect(
      summarizeTransferPaths([
        { transport: 'quic', remote: 'quic://1.2.3.4:4433', relayed: false },
        ble,
      ])
    ).toMatchObject({ kind: 'multipath', label: 'Multipath · QUIC + Bluetooth' });
    const over = (via: string) => ({ transport: 'quic', remote: '1.2.3.4:4433', relayed: false, via });
    expect(summarizeTransferPaths([over('eth0'), over('wlan0'), ble])).toMatchObject({
      label: 'Multipath · 2 × QUIC + Bluetooth',
    });
  });

  it('maps transfer statuses including pause flags', () => {
    expect(getStatusInfo('AwaitingDecision', false, false)).toMatchObject({
      label: 'Needs approval',
      isTerminal: false,
    });
    expect(getStatusInfo('Active', true, false)).toMatchObject({
      label: 'Paused',
      isPaused: true,
    });
    expect(getStatusInfo('Active', false, true)).toMatchObject({
      label: 'Paused by peer',
      isPaused: true,
    });
    expect(getStatusInfo({ Failed: { reason: 'disk full' } }, false, false)).toMatchObject({
      label: 'Failed',
      isTerminal: true,
      reason: 'disk full',
    });
  });
});

describe('transferStatus', () => {
  const base = {
    id: 'x', role: 'Receiver', peer: 'p', peer_name: null, peer_fingerprint: 'f', peer_verified: true, sas: '',
    status: 'Active', paused_local: false, paused_remote: false, message: null, files: [], bytes_total: 10,
    bytes_done: 1, dest_dir: null, paths: [], created_at: 0,
  } as unknown as TransferSummary;

  it('says why a transfer paused itself', () => {
    const s = transferStatus({ ...base, paused_local: true, paused_reason: 'Not enough free space in /data' });
    expect(s).toMatchObject({ label: 'Paused', tone: 'danger', isPaused: true, reason: 'Not enough free space in /data' });
  });

  it('shows a metered hold as waiting for Wi-Fi, but a user pause wins', () => {
    expect(transferStatus({ ...base, waiting_for_unmetered: true })).toMatchObject({ label: 'Waiting for Wi-Fi', isPaused: true });
    expect(transferStatus({ ...base, waiting_for_unmetered: true, paused_local: true })).toMatchObject({ label: 'Paused' });
  });

  it('says why the other device paused', () => {
    const named = { ...base, peer_name: 'Ada', paused_remote: true };
    expect(transferStatus({ ...named, remote_pause: 'metered' })).toMatchObject({ label: `${apart('Ada')} is waiting for Wi-Fi`, isPaused: true });
    expect(transferStatus({ ...named, remote_pause: 'cant_save' })).toMatchObject({ tone: 'danger', isPaused: true });
    expect(transferStatus({ ...base, paused_remote: true, remote_pause: 'user' }).label).toBe('Paused by the other device');
    expect(transferStatus({ ...named, remote_pause: 'failed' })).toMatchObject({ label: `Failed on ${apart('Ada')}`, tone: 'danger', isPaused: true });
    // Older peers don't say why.
    expect(transferStatus({ ...named }).label).toBe('Paused by peer');
  });

  it('shows hashing before an offer, with progress', () => {
    const t = { ...base, status: 'Offered', role: 'Sender',
      preparing: { bytes_done: 512, bytes_total: 2048, files_done: 1, files_total: 3, current: 'b.mov' } } as TransferSummary;
    const s = transferStatus(t);
    expect(s.label).toBe('Preparing');
    expect(s.reason).toContain('25% of 2.00 KB · file 2 of 3: b.mov');
    // Unless it waits for one that isn't there.
    const waits = transferStatus({ ...t, paused_local: true, paused_reason: 'In /x, b.mov was moved.' });
    expect(waits).toMatchObject({ label: 'Paused', isPaused: true, reason: 'In /x, b.mov was moved.' });
    // It isn't known yet what there is, or all of it is empty.
    const none = { bytes_done: 0, bytes_total: 0, files_done: 0, files_total: 1, current: null };
    expect(hashingPct(none)).toBe(0);
    expect(hashingText(none)).toBe('looking for the files');
    expect(hashingPct({ ...none, files_done: 1 })).toBe(100);
  });

  it('shows how far the check after a restart has got', () => {
    const s = transferStatus({ ...base, checking: true,
      checking_progress: { bytes_done: 1, bytes_total: 4, files_done: 0, files_total: 1, current: 'a.bin' } });
    expect(s.label).toBe('Checking saved data');
    expect(s.reason).toContain('25%');
  });

  it('says that they are away, and that a pause is one', () => {
    const path = { transport: 'quic' } as unknown as TransferSummary['paths'][0];
    expect(transferStatus({ ...base, paths: [] }).label).toBe(OFFLINE);
    expect(transferStatus({ ...base, paths: [path] }).label).not.toBe(OFFLINE);
    expect(transferStatus({ ...base, paths: [], peer_fingerprint: 'mail://a' }).label).not.toBe(OFFLINE);
    expect(transferStatus({ ...base, paths: [], paused_local: true }).isPaused).toBe(true);
    expect(transferStatus({ ...base, status: 'Offered', paused_local: true }).isPaused).toBe(true);
  });

  it('keeps finished states as they are', () => {
    expect(transferStatus({ ...base, status: 'Completed', waiting_for_unmetered: true }).label).toBe('Completed');
  });

  it('counts all files of a transfer, not only those it is at', () => {
    const trip = apart('trip');
    const files = ['trip/a.jpg', 'trip/b.jpg'].map((path, index) => ({ path, index }));
    const t = { ...base, files } as TransferSummary;
    expect(describeFiles(t)).toBe(`${trip} (2 files)`);
    expect(describeFiles({ ...t, files: t.files.slice(1) })).toBe(trip);
    const parts = { files: 10_000_000, done: 5, failed: 2, gone: 1, which: [] };
    expect(describeFiles({ ...t, files: t.files.slice(1), parts })).toBe(`${trip} (${(10_000_000).toLocaleString()} files)`);
    expect([missingCount(t), missingCount({ ...t, parts })]).toEqual([0, 3]);
  });

  it('formats limits', () => {
    expect(formatLimit(null)).toBe('No limit');
    expect(formatLimit(2_000_000)).toMatch(/\/s$/);
  });
});

describe('baseName', () => {
  it('shows a name from someone else as it is', () => {
    expect(baseName('trip/holiday%E2%80%AEgpj.exe')).toBe('holiday%E2%80%AEgpj.exe');
    expect(baseName('100%25.txt')).toBe('100%25.txt');
    expect(baseName('file:///private/x/a%20b.txt')).toBe('a b.txt');
    expect(baseName('C:\\Users\\ann\\a%20b.txt')).toBe('a%20b.txt');
    expect(baseName('/home/ann/Downloads/')).toBe('Downloads');
  });
});
