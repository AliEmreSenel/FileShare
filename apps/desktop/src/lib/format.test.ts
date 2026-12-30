import { describe, expect, it } from 'vitest';
import {
  apart, OFFLINE,
  formatBytes,
  formatEta,
  formatSpeed,
  splitSasWords,
  baseName, transferStatus, formatLimit, plain, describeFiles } from './format';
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
  });

  it('splits the safety words', () => {
    expect(splitSasWords('amber delta otter prism walnut')).toEqual([
      'amber',
      'delta',
      'otter',
      'prism',
      'walnut',
    ]);
  });

});

describe('transferStatus', () => {
  const path = { transport: 'quic' } as TransferSummary['paths'][0];
  const base = {
    id: 'x', role: 'Receiver', peer: 'p', peer_name: 'Ada', peer_fingerprint: 'f', status: { state: 'active' }, files: [],
    counts: { files: 1, done: 0, without: 0 }, bytes_total: 10, bytes_done: 1, paths: [path],
  } as unknown as TransferSummary;
  const ada = apart('Ada');

  it('says how it ended', () => {
    const ends = (status: TransferSummary['status'], o: Partial<TransferSummary> = {}) => {
      const { label, tone, reason, isTerminal } = transferStatus({ ...base, ...o, status });
      expect(isTerminal).toBe(true);
      return [label, tone, reason];
    };
    expect(ends({ state: 'completed' })).toEqual(['Completed', 'success', undefined]);
    expect(ends({ state: 'rejected', reason: '' })).toEqual(['Declined', 'neutral', undefined]);
    expect(ends({ state: 'rejected', reason: '' }, { role: 'Sender' })).toEqual([`Declined by ${ada}`, 'danger', undefined]);
    expect(ends({ state: 'cancelled', by_local: true, reason: '' })).toEqual(['Cancelled', 'neutral', undefined]);
    expect(ends({ state: 'cancelled', by_local: false, reason: '' }, { peer_name: null })).toEqual(['Cancelled by the other side', 'neutral', undefined]);
    // Nobody wanted that.
    expect(ends({ state: 'cancelled', by_local: true, reason: 'Error: gone' })).toEqual(['Stopped', 'danger', 'gone']);
  });

  it('says why it waits, and for whom', () => {
    const reasons = ['paused', 'metered', 'place', 'full', 'files', 'module'] as const;
    const label = (mine: boolean, role: TransferSummary['role'], peer_name: string | null = 'Ada') =>
      reasons.map((reason) => {
        const s = transferStatus({ ...base, role, peer_name, waits: [{ mine, reason, text: 'Why.' }] });
        expect(s).toMatchObject({ isPaused: true, isTerminal: false, tone: ['paused', 'metered'].includes(reason) ? 'warning' : 'danger' });
        if (s.tone === 'danger') expect(s.reason).toBe('Why.');
        return s.label;
      });
    const mine = label(true, 'Receiver');
    expect(mine).toEqual(['Paused', 'Waiting for Wi-Fi', "Can't be saved right now", 'Not enough space', 'Some files are missing', 'Needs a module']);
    expect(label(true, 'Sender')[4]).toBe("Can't read some files");
    expect(label(false, 'Sender')).toEqual([
      `Paused by ${ada}`, `${ada} is waiting for Wi-Fi`, `${ada} can't save it right now`, `${ada} doesn't have enough space`,
      `${ada} is missing some files`, `${ada} needs a module`,
    ]);
    expect(label(false, 'Receiver', null)[4]).toBe("The other side can't read some files");
    // The first is what to do something about.
    const both = [{ mine: true, reason: 'full', text: '' }, { mine: false, reason: 'paused', text: '' }] as TransferSummary['waits'];
    expect(transferStatus({ ...base, waits: both }).label).toBe('Not enough space');
    // An offer is to be answered, whatever they do meanwhile.
    expect(transferStatus({ ...base, waits: both, status: { state: 'awaiting_decision' } }).label).toBe('Waiting for your answer');
  });

  it('says how many files were found so far', () => {
    const t = { ...base, status: { state: 'offered' }, role: 'Sender', bytes_total: 2048 } as TransferSummary;
    const found = (files: number) => transferStatus({ ...t, listing: { files, done: 0, without: 0 } });
    expect(found(0)).toMatchObject({ label: 'Preparing', reason: 'Looking for the files' });
    expect(found(1200).reason).toBe(`Looking for the files: ${(1200).toLocaleString()} so far, 2.00 KB`);
    expect(transferStatus(t).label).toBe('Waiting for an answer');
  });

  it('says that they are away', () => {
    expect(transferStatus({ ...base, paths: [] }).label).toBe(OFFLINE);
    expect(transferStatus(base).label).toBe('Active');
    const refused = { ...base, paths: [], refused: 'the relay takes a pass' };
    expect(transferStatus(refused)).toMatchObject({ label: OFFLINE, reason: refused.refused, isPaused: false });
    expect(transferStatus({ ...refused, status: { state: 'offered' } }).reason).toBe(refused.refused);
    const older = transferStatus({ ...base, paths: [], version: 'older' });
    expect(older).toMatchObject({ label: 'Needs an update', tone: 'warning', isTerminal: false });
    expect(older.reason).toContain('updated there');
    expect(transferStatus({ ...base, paths: [], peer_fingerprint: 'mail://a' }).label).toBe('Active');
    expect(transferStatus({ ...base, paths: [], shared: { id: 's', others: 3, here: 1 } }).label).toBe('Active');
  });

  it('counts all files of a transfer, not only the first', () => {
    const trip = apart('trip');
    const t = (n: number, ...paths: string[]) => ({ ...base, counts: { files: n, done: 0, without: 0 }, files: paths.map((path) => ({ path })) }) as TransferSummary;
    expect(describeFiles(t(1, 'trip/a.jpg'))).toBe(trip);
    expect(describeFiles(t(2, 'trip/a.jpg', 'trip/b.jpg'))).toBe(`${trip} (2 files)`);
    expect(describeFiles(t(10_000_000, 'trip/a.jpg'))).toBe(`${trip} (${(10_000_000).toLocaleString()} files)`);
    expect(describeFiles(t(3, 'trip/a.jpg', 'b', 'c'))).toBe(`${trip} and 2 more`);
    expect(describeFiles(t(300, 'trip/a.jpg', 'b', 'c'))).toBe('300 files');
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
