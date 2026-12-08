/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** "web" for the browser build served by the FileShare server. */
  readonly VITE_TARGET?: string;
}
