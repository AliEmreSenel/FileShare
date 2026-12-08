import type { FileSummary, TransferSummary } from './types';

export interface OfferDraft {
  transferId: string;
  selected: Record<number, boolean>;
  destDir: string;
}

export interface OfferComputedSummary {
  totalFiles: number;
  selectedFiles: FileSummary[];
  selectedCount: number;
  selectedIndices: number[];
  totalBytes: number;
  selectedBytes: number;
  allSelected: boolean;
  noneSelected: boolean;
  canAccept: boolean;
}

/** Create initial editable offer state from an incoming `TransferSummary`. */
export function createOfferDraft(
  transfer: TransferSummary,
  defaultDownloadDir: string
): OfferDraft {
  const selected: Record<number, boolean> = {};
  for (const file of transfer.files) {
    // Before user accepts, `file.accepted` may be false in AwaitingDecision, so default all files to selected.
    selected[file.index] = transfer.files.some((f) => f.accepted) ? file.accepted : true;
  }
  const destDir = (transfer.dest_dir || defaultDownloadDir || '').trim();
  return {
    transferId: transfer.id,
    selected,
    destDir,
  };
}

export function toggleOfferFile(draft: OfferDraft, index: number): OfferDraft {
  return {
    ...draft,
    selected: {
      ...draft.selected,
      [index]: !draft.selected[index],
    },
  };
}

export function setAllOfferFiles(
  draft: OfferDraft,
  files: FileSummary[],
  checked: boolean
): OfferDraft {
  const next: Record<number, boolean> = {};
  for (const f of files) {
    next[f.index] = checked;
  }
  return {
    ...draft,
    selected: next,
  };
}

export function setOfferDestDir(draft: OfferDraft, destDir: string): OfferDraft {
  return {
    ...draft,
    destDir,
  };
}

export function computeOfferSummary(
  transfer: TransferSummary,
  draft: OfferDraft
): OfferComputedSummary {
  const totalFiles = transfer.files.length;
  const selectedFiles = transfer.files.filter((f) => Boolean(draft.selected[f.index]));
  const selectedIndices = selectedFiles.map((f) => f.index);
  const totalBytes = transfer.files.reduce((acc, f) => acc + f.size, 0);
  const selectedBytes = selectedFiles.reduce((acc, f) => acc + f.size, 0);
  const selectedCount = selectedFiles.length;
  const allSelected = totalFiles > 0 && selectedCount === totalFiles;
  const noneSelected = selectedCount === 0;
  const canAccept = selectedCount > 0 && draft.destDir.trim().length > 0;

  return {
    totalFiles,
    selectedFiles,
    selectedCount,
    selectedIndices,
    totalBytes,
    selectedBytes,
    allSelected,
    noneSelected,
    canAccept,
  };
}

/**
 * Preview where a relative manifest path lands inside `destDir`, stripping any
 * unsafe segments (`..`, empty, leading slashes) to match `fileshare-core::manifest::safe_join`.
 */
export function previewDestinationPath(destDir: string, relPath: string): string {
  const base = destDir.trim().replace(/[\\/]+$/, '');
  const parts = relPath
    .split(/[\\/]+/)
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
  if (!base) return parts.join('/');
  const sep = base.includes('\\') && !base.includes('/') ? '\\' : '/';
  return `${base}${sep}${parts.join(sep)}`;
}
