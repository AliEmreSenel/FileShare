import { describe, expect, it } from 'vitest';
import {
  computeOfferSummary,
  createOfferDraft,
  previewDestinationPath,
  setAllOfferFiles,
  setOfferDestDir,
  toggleOfferFile,
} from './offer';
import type { TransferSummary } from './types';

function makeOffer(overrides: Partial<TransferSummary> = {}): TransferSummary {
  return {
    id: '0123456789abcdef0123456789abcdef',
    role: 'Receiver',
    peer: 'k3qf7xzam2pd0r9c111122223333444455556666777788889999',
    peer_name: 'Studio Mac',
    peer_fingerprint: 'K3QF-7XZA-M2PD-0R9C',
    peer_verified: false,
    sas: 'amber delta otter prism walnut',
    status: 'AwaitingDecision',
    paused_local: false,
    paused_remote: false,
    message: 'Here are the project assets',
    files: [
      {
        index: 0,
        path: 'photos/cover.png',
        size: 1200,
        root: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        mime: 'image/png',
        accepted: false,
        bytes_done: 0,
        destination: null,
        complete: false,
      },
      {
        index: 1,
        path: 'docs/brief.pdf',
        size: 4800,
        root: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        mime: 'application/pdf',
        accepted: false,
        bytes_done: 0,
        destination: null,
        complete: false,
      },
      {
        index: 2,
        path: 'archive.zip',
        size: 4000,
        root: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
        mime: 'application/zip',
        accepted: false,
        bytes_done: 0,
        destination: null,
        complete: false,
      },
    ],
    bytes_total: 10000,
    bytes_done: 0,
    dest_dir: null,
    paths: [{ transport: 'tcp', remote: 'tcp://192.168.1.42:7000', relayed: false }],
    created_at: 1700000000,
    ...overrides,
  };
}

describe('offer sheet logic', () => {
  it('defaults all files to selected and uses default download folder when dest_dir is null', () => {
    const offer = makeOffer();
    const draft = createOfferDraft(offer, '/home/alice/Downloads');
    const summary = computeOfferSummary(offer, draft);

    expect(draft.destDir).toBe('/home/alice/Downloads');
    expect(summary.totalFiles).toBe(3);
    expect(summary.selectedCount).toBe(3);
    expect(summary.selectedIndices).toEqual([0, 1, 2]);
    expect(summary.totalBytes).toBe(10000);
    expect(summary.selectedBytes).toBe(10000);
    expect(summary.allSelected).toBe(true);
    expect(summary.canAccept).toBe(true);
  });

  it('tracks partial file selection and prevents accept when zero files selected', () => {
    const offer = makeOffer();
    let draft = createOfferDraft(offer, '/home/alice/Downloads');
    draft = toggleOfferFile(draft, 1);

    let summary = computeOfferSummary(offer, draft);
    expect(summary.selectedCount).toBe(2);
    expect(summary.selectedIndices).toEqual([0, 2]);
    expect(summary.selectedBytes).toBe(5200);
    expect(summary.allSelected).toBe(false);
    expect(summary.canAccept).toBe(true);

    draft = setAllOfferFiles(draft, offer.files, false);
    summary = computeOfferSummary(offer, draft);
    expect(summary.selectedCount).toBe(0);
    expect(summary.noneSelected).toBe(true);
    expect(summary.selectedBytes).toBe(0);
    expect(summary.canAccept).toBe(false);
  });

  it('respects custom destination folder and sanitizes preview paths', () => {
    const offer = makeOffer({ dest_dir: '/mnt/shared/inbox' });
    let draft = createOfferDraft(offer, '/home/alice/Downloads');
    expect(draft.destDir).toBe('/mnt/shared/inbox');

    draft = setOfferDestDir(draft, '/tmp/review');
    expect(computeOfferSummary(offer, draft).canAccept).toBe(true);

    expect(previewDestinationPath('/tmp/review/', 'photos/cover.png')).toBe(
      '/tmp/review/photos/cover.png'
    );
    expect(previewDestinationPath('/tmp/review', '../../etc/passwd')).toBe(
      '/tmp/review/etc/passwd'
    );
  });
});
