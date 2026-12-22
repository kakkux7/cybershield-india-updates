const CACHE = 'cybershield-editorial-0.9.14-r1';
const OFFLINE = ['./','./community.mjs','./community.css','./index.html','./app.mjs','./notice.mjs','./notice-ui.mjs','./notice.css','./access.mjs','./catalog.mjs','./localize.mjs','./languages.mjs','./voice.mjs','./access.css','./score.mjs','./detector.mjs','./styles.css','./ui-refresh.css','./extras.css','./intelligence.mjs','./phone-phishing.mjs','./permission-dashboard.mjs','./ai-companion.mjs','./ai-companion.css','./remote-config.mjs','./remote-config.css','./extras.mjs','./easy-touch.mjs','./easy-touch.css','./online.mjs','./release-policy.mjs','./online.css','./trust-report.mjs','./trust-insights.mjs','./trust-insights.css','./archive-intelligence.mjs','./file-security.mjs','./device-security.mjs','./device-security.css','./manifest.webmanifest','./icons/icon-192.png','./icons/icon-512.png'];
self.addEventListener('install', event => event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(OFFLINE)).then(()=>self.skipWaiting())));
self.addEventListener('activate', event => event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('cybershield-editorial-')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET' || new URL(event.request.url).origin !== self.location.origin) return;
  if (new URL(event.request.url).pathname.startsWith('/api/')) return;
  if (new URL(event.request.url).pathname.endsWith('/releases/latest.json') || new URL(event.request.url).pathname.endsWith('/api/updates')) { event.respondWith(fetch(event.request,{cache:'no-store'})); return; }
  if(event.request.mode==='navigate') {
    event.respondWith(fetch(event.request,{cache:'no-store'}).catch(()=>caches.match(event.request)));
    return;
  }
  // Prefer current scripts/styles so existing users get published changes.
  // Previously cached files remain available when the network is offline.
  if (event.request.destination === 'script' || event.request.destination === 'style') {
    event.respondWith((async () => {
      try {
        const response = await fetch(event.request,{cache:'no-store'});
        if (response.ok) {
          const cache = await caches.open(CACHE);
          if (await cache.match(event.request)) await cache.put(event.request,response.clone());
        }
        return response;
      } catch {
        return (await caches.match(event.request)) || Response.error();
      }
    })());
    return;
  }
  event.respondWith(caches.match(event.request).then(found => found || fetch(event.request)));
});
