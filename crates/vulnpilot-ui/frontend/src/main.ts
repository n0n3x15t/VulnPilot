import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import '@fontsource/jetbrains-mono/700.css';
import '@fontsource/jetbrains-mono/800.css';
import './app.css';
import './themes.css';
import { mount } from 'svelte';
import App from './App.svelte';

// On macOS the desktop window uses an overlay title bar, so the native traffic-light buttons sit on top of
// the app's top-left corner. Mark the document so the sidebar can reserve space for them (see app.css).
const inTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
if (inTauri && /Macintosh|Mac OS X/i.test(navigator.userAgent)) {
  document.documentElement.dataset.os = 'mac';
}

export default mount(App, { target: document.getElementById('app')! });
