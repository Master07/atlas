/* Atlas service worker: caches the page shell only, never /api/ data.
   Its push handler ignores any payload and shows one fixed line.
   The server fills __ATLAS_BUILD__ with the build's mark when it serves
   this file, so each build gets its own cache and an old shell is
   dropped when the new worker takes over. */
const CACHE = 'atlas-shell-__ATLAS_BUILD__';
const SHELL = ['/', '/manifest.webmanifest', '/icon.svg'];
self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(key => key !== CACHE).map(key => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (url.pathname.startsWith('/api/')) {
    return; // straight to the network; never stored, never cached
  }
  if (event.request.method !== 'GET') return;
  if (event.request.mode === 'navigate' || url.pathname === '/') {
    // The page itself is asked for first, so a new build is seen at
    // once; the cached page is only the answer when there is no network.
    event.respondWith(
      fetch(event.request).then(response => {
        if (response.ok) {
          const copy = response.clone();
          caches.open(CACHE).then(cache => cache.put('/', copy));
        }
        return response;
      }).catch(() => caches.match('/').then(hit => hit || caches.match(event.request)))
    );
    return;
  }
  event.respondWith(
    caches.match(event.request).then(hit => hit || fetch(event.request).then(response => {
      if (response.ok && url.pathname.startsWith('/assets/')) {
        const copy = response.clone();
        caches.open(CACHE).then(cache => cache.put(event.request, copy));
      }
      return response;
    }))
  );
});
self.addEventListener('push', event => {
  // The payload, if any, is ignored on purpose: nothing about a task,
  // approval or file may show on the lock screen.
  event.waitUntil(self.registration.showNotification('Atlas has something for you', {
    body: 'Open Atlas to see what needs you.',
    icon: '/icon.svg',
    data: { url: '/#approvals' }
  }));
});
self.addEventListener('notificationclick', event => {
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || '/#approvals';
  event.waitUntil(self.clients.openWindow(target));
});
