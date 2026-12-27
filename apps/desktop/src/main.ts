import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';
import { isWeb } from './lib/api';

// The Mac window has no title bar of its own (tauri.conf.json): the header
// runs under the window buttons. iPads also say Macintosh, but have touch.
if (
  '__TAURI_INTERNALS__' in window &&
  /Macintosh/.test(navigator.userAgent) &&
  navigator.maxTouchPoints === 0
) {
  document.documentElement.classList.add('mac-titlebar');
}

const start = () => mount(App, { target: document.getElementById('app')! });

// The app is laid out for the screen; zooming it only gets in the way. iOS
// WebKit ignores `user-scalable=no` for pinches, so cancel its gesture
// events too, and trackpad pinch-zoom (ctrl+wheel) on desktop. A page can be
// zoomed.
if (!isWeb) {
  for (const type of ['gesturestart', 'gesturechange', 'gestureend']) {
    document.addEventListener(type, (e) => e.preventDefault(), { passive: false });
  }
  window.addEventListener('wheel', (e) => e.ctrlKey && e.preventDefault(), { passive: false });
}

// In a plain browser during development, render against a fake backend.
if (import.meta.env.DEV && !isWeb && !('__TAURI_INTERNALS__' in window)) {
  void import('./dev/mock').then(start);
} else {
  start();
}

if (isWeb && 'serviceWorker' in navigator && import.meta.env.PROD) {
  void navigator.serviceWorker.register('/sw.js');
}
