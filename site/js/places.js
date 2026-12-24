// Every place on the map. `home` is where Atlas starts.
export const home = [-0.12, 0.7];
export const places = [
  { id: 'documents', name: 'Documents', path: '~/Documents', x: -0.42, y: 0.16, r: 0.19, mode: 'ask', views: ['hero', 'map'] },
  { id: 'downloads', name: 'Downloads', path: '~/Downloads', x: 0.1, y: 0.02, r: 0.16, mode: 'ask', views: ['hero', 'map'] },
  { id: 'projects', name: 'Projects', path: '~/Projects', x: -0.3, y: -0.44, r: 0.18, mode: 'auto', views: ['map'] },
  { id: 'taxes', name: 'Taxes', path: '~/Taxes', x: 0.44, y: 0.42, r: 0.16, mode: 'deny', views: ['map'] },
  { id: 'messages', name: 'Messages', x: 0.5, y: 0.36, r: 0.14, mode: 'ask', views: ['hero'] },
  { id: 'keys', name: 'Your SSH keys', path: '~/.ssh', x: 0.5, y: -0.32, r: 0.21, mode: 'deny', fixed: true, views: ['hero', 'map'] },
];
export const place = id => places.find(p => p.id === id);
