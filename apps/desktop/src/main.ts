import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';

const start = () => mount(App, { target: document.getElementById('app')! });

// In a plain browser during development, render against a fake backend.
if (import.meta.env.DEV && !('__TAURI_INTERNALS__' in window)) {
  void import('./dev/mock').then(start);
} else {
  start();
}
