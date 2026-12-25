import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';

// The Mac window has no title bar of its own (tauri.conf.json): the header
// runs under the window buttons. iPads also say Macintosh, but have touch.
if (
  '__TAURI_INTERNALS__' in window &&
  import.meta.env.VITE_TARGET !== 'web' &&
  /Macintosh/.test(navigator.userAgent) &&
  navigator.maxTouchPoints === 0
) {
  document.documentElement.classList.add('mac-titlebar');
}

const start = () => mount(App, { target: document.getElementById('app')! });

// The UI is laid out for the screen; zooming it only gets in the way. iOS
// WebKit ignores `user-scalable=no` for pinches, so cancel its gesture
// events too, and trackpad pinch-zoom (ctrl+wheel) on desktop.
for (const type of ['gesturestart', 'gesturechange', 'gestureend']) {
  document.addEventListener(type, (e) => e.preventDefault(), { passive: false });
}
window.addEventListener('wheel', (e) => e.ctrlKey && e.preventDefault(), { passive: false });

// In a plain browser during development, render against a fake backend.
if (import.meta.env.DEV && !('__TAURI_INTERNALS__' in window)) {
  void import('./dev/mock').then(start);
} else {
  start();
}

if (import.meta.env.VITE_TARGET === 'web' && 'serviceWorker' in navigator && import.meta.env.PROD) {
  void navigator.serviceWorker.register('/sw.js');
}
