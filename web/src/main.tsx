import { consumeFragment } from './api';
if ('serviceWorker' in navigator) {
  void navigator.serviceWorker.register('/sw.js').catch(() => {});
}
// Clear the credential fragment before loading or mounting any application code.
const loginError = await consumeFragment().then(() => false, () => true);
const [{
  render,
  h
}, {
  App
}] = await Promise.all([import('preact'), import('./App')]);
render(h(App, { loginError }), document.getElementById('app')!);
