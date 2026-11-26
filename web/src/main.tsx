import { consumeFragment } from './api';
// Clear the credential fragment before loading or mounting any application code.
await consumeFragment().catch(() => {});
const [{
  render,
  h
}, {
  App
}] = await Promise.all([import('preact'), import('./App')]);
render(h(App, {}), document.getElementById('app')!);
