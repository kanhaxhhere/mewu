// MewU service worker — caches the app SHELL only.
// Data (posts, messages, stories...) always comes fresh from Supabase;
// we never cache API responses, so nothing private ends up in the
// Cache Storage API.

// SECURITY/CORRECTNESS FIX (v1 -> v2): the old SHELL_FILES check did
// `url.pathname.endsWith(f.replace('./', ''))`. For the './' entry,
// './'.replace('./', '') produces the EMPTY STRING, and every string
// ends with '' — so `.some(...)` was always true, for every GET request,
// not just the app shell. In practice that meant fonts.googleapis.com,
// the Supabase JS CDN script, and any Supabase Storage image URL not
// caught by the earlier supabase.co check were all being treated as
// cache-first "shell" files. Bumping the cache name so old, mis-cached
// entries from v1 are discarded on activate.
const CACHE_NAME = 'mewu-shell-v2';

// Exact filenames only — no bare './' entry, so there is nothing that can
// collapse to an empty-string match.
const SHELL_FILES = ['index.html', 'styles.css', 'app.js', 'manifest.json'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(['./', ...SHELL_FILES]))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

// True only for the exact app-shell files on OUR OWN origin — never for
// cross-origin requests (fonts, CDN scripts, Supabase Storage URLs).
function isShellRequest(url) {
  if (url.origin !== self.location.origin) return false;
  if (url.pathname === '/' || url.pathname.endsWith('/index.html')) return true;
  return SHELL_FILES.some((f) => url.pathname.endsWith(`/${f}`));
}

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return; // never touch non-GET requests

  const url = new URL(event.request.url);

  // Never cache Supabase API/auth/realtime/storage traffic — always go to
  // network. This is what keeps private data out of Cache Storage.
  if (url.hostname.endsWith('supabase.co') || url.hostname.endsWith('supabase.in')) {
    return;
  }

  if (isShellRequest(url)) {
    // Shell files: cache-first so the app boots instantly & offline.
    event.respondWith(
      caches.match(event.request).then((cached) => cached || fetch(event.request))
    );
    return;
  }

  // Everything else (including cross-origin fonts/CDN scripts): network
  // first, falling back to cache only if there's a previously-cached
  // response for that exact request. We don't proactively cache these.
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request))
  );
});
