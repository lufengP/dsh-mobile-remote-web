const CACHE_NAME = 'dsh-mobile-remote-v22'

self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting())
})

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.map((k) => caches.delete(k)))).then(() => self.clients.claim()),
  )
})

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url)
  if (url.origin !== self.location.origin || url.pathname.endsWith('/ws') || url.pathname.endsWith('/healthz') || url.pathname.endsWith('/vapid-public-key')) return
  event.respondWith(
    fetch(event.request, { cache: 'no-cache' })
      .then((res) => {
        if (res.ok && event.request.method === 'GET') {
          const copy = res.clone()
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy))
        }
        return res
      })
      .catch(() => caches.match(event.request)),
  )
})

// Zero-payload VAPID Web Push: Apple APNs / FCM only sends a wake-up ping (no private data ever leaves your PC)
self.addEventListener('push', (event) => {
  event.waitUntil(
    self.registration.showNotification('DSH Mobile Remote', {
      body: '电脑端任务已完成或有新的审批请求，点击查看',
      tag: 'dsh-remote-notify',
      renotify: true,
    }),
  )
})

self.addEventListener('notificationclick', (event) => {
  event.notification.close()
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const c of clients) {
        if ('focus' in c) return c.focus()
      }
      if (self.clients.openWindow) return self.clients.openWindow('./')
    }),
  )
})
