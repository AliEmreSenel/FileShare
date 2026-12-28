// What the app's page needs from what it runs in: the desktop and phone apps
// (tauri.ts), or a browser (../web/page.ts). `$host` is the one it's built for.
import type { BackendEvent, ConnectionState, SharedBatch, TransferSummary } from './types';

export type Unlisten = () => void;

/** In CSS pixels. */
type Position = { x: number; y: number };
export type DragDrop =
  | { type: 'enter'; paths: string[]; position: Position }
  | { type: 'over'; position: Position }
  /** A browser: they were dropped, and are being looked at. */
  | { type: 'reading'; position: Position }
  | { type: 'drop'; paths: string[]; position: Position; failed?: number; error?: string }
  | { type: 'leave' };

/** Whether notifications show, or would after asking the user. */
export type MayNotify = 'yes' | 'ask' | 'no';

export interface Host {
  /** Ask FileShare: a method of `App` in crates/fileshare-app. Fails with a
   * text. */
  call<T>(name: string, args?: Record<string, unknown>): Promise<T>;
  /** A phone or tablet. */
  isMobile: boolean;
  canPickFolder: boolean;
  /** Paths to send, or null if the user picked nothing. */
  pickFilesOrFolders(directory: boolean, title?: string): Promise<string[] | null>;
  /** Null as well where files can't be saved just anywhere. */
  pickDestinationFolder(defaultPath?: string): Promise<string | null>;
  /** Open a file received with this transfer with its usual app; a browser saves
   * it again. */
  openPath(id: string, path: string): Promise<void>;
  /** A browser: save all that came in with this transfer, again. */
  save?(t: TransferSummary): Promise<void>;
  /** How many bytes fit into a folder, if that can be told. */
  freeSpace(dir: string): Promise<number | null>;
  /** Show a received file in the file manager. */
  revealPath(id: string, path: string): Promise<void>;
  /** Whether it starts with the computer, after changing that if it's said;
   * null where there's no such thing. */
  startAtLogin(on?: boolean): Promise<boolean | null>;
  /** Start again, or here instead of in another tab. */
  restart(): Promise<void>;
  /** `fileshare://` links the app was opened with. */
  takeLinks(): Promise<string[]>;
  /** What other apps shared with this one. */
  takeShared(): Promise<SharedBatch[]>;
  listenBackendEvents(cb: (ev: BackendEvent) => void): Promise<Unlisten>;
  /** FileShare itself was lost, came back, or is gone. */
  listenConnection(cb: (state: ConnectionState) => void): Promise<Unlisten>;
  /** Links wait in `takeLinks`. */
  listenDeepLinks(cb: () => void): Promise<Unlisten>;
  /** Files shared with the app while it runs (Open with, share sheet, Send to). */
  listenShared(cb: () => void): Promise<Unlisten>;
  listenTraySend(cb: () => void): Promise<Unlisten>;
  /** A tap on an incoming-offer notification: the offer's transfer ID. */
  listenOpenOffer(cb: (id: string) => void): Promise<Unlisten>;
  listenDragDrop(cb: (p: DragDrop) => void): Promise<Unlisten>;
  mayNotify(): Promise<MayNotify>;
  /** Ask the user to let them. */
  askToNotify(): Promise<MayNotify>;
}
