import { describe, expect, it } from 'vitest';
import {
  classifyFileType,
  computeEtaSeconds,
  formatBytes,
  formatEta,
  formatSpeed,
  getStatusInfo,
  hashPrefix,
  initialsFor,
  splitSasWords,
  summarizeTransferPaths,
} from './format';

describe('format helpers', () => {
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
