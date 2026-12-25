// Files the user picked, as folders the program can walk through.

export interface Picked {
  /** Its name, with the folders it's in if it came with them. */
  path: string;
  file: File;
}

export type Folder = Map<string, Folder | File>;

/** Put `files` in the folder `at` (`picked/3`) of all of them. */
export function tree(root: Folder, at: string, files: Picked[]) {
  for (const { path, file } of files) {
    const parts = [...at.split('/').slice(1), ...path.split('/')].filter((p) => p && p !== '.' && p !== '..');
    const name = parts.pop();
    if (!name) continue;
    let folder = root;
    for (const part of parts) {
      const next = folder.get(part);
      if (next instanceof Map) folder = next;
      else folder.set(part, (folder = new Map()));
    }
    folder.set(name, file);
  }
}

/** What was picked: these files, or the folders they came in. */
export const tops = (files: Picked[]) => [...new Set(files.map((f) => f.path.split('/').filter(Boolean)[0]))];

/** Those with the same name can't be in one folder. */
export function apart(files: Picked[]): Picked[][] {
  const folders: Map<string, Picked>[] = [];
  for (const f of files) {
    let folder = folders.find((all) => !all.has(f.path));
    if (!folder) folders.push((folder = new Map()));
    folder.set(f.path, f);
  }
  return folders.map((all) => [...all.values()]);
}

/** What was dropped on the page, with everything in its folders. */
export async function dropped(data: DataTransfer): Promise<Picked[]> {
  const found: Picked[] = [];
  const walk = async (entry: FileSystemEntry, within: string) => {
    const path = within + entry.name;
    if (entry.isFile) {
      const file = await new Promise<File>((ok, no) => (entry as FileSystemFileEntry).file(ok, no));
      found.push({ path, file });
      return;
    }
    const reader = (entry as FileSystemDirectoryEntry).createReader();
    for (;;) {
      const some = await new Promise<FileSystemEntry[]>((ok, no) => reader.readEntries(ok, no));
      if (some.length === 0) return;
      for (const inside of some) await walk(inside, `${path}/`);
    }
  };
  // They have to be taken before anything is waited for.
  const entries = [...data.items].map((item) => item.webkitGetAsEntry()).filter((e) => !!e);
  for (const entry of entries) await walk(entry, '');
  return found;
}
