/* =====================================================================
   MewU — app.js
   A private two-person social app. See README.md for the full
   architecture write-up (auth model, E2E encryption design, RLS).
   ===================================================================== */

/* ---------------------------------------------------------------------
   0. CONFIG — fill these in from your Supabase project settings.
   The anon key is PUBLIC by design (it only works within RLS policies)
   — never put the service-role key here or anywhere in frontend code.
   --------------------------------------------------------------------- */
const SUPABASE_URL = 'https://zzulrejrgkiuqkjsqgjv.supabase.co';
const SUPABASE_ANON_KEY = 'sb_publishable_ONnVWs6vVxCBkB67KH5Y1A_tKIFzpjQ';

const supabase = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: { persistSession: true, autoRefreshToken: true },
});

const AUTHORIZED_USERNAMES = ['anand', 'bhavuu'];
const NOTE_MAX_LEN = 60;

/* ---------------------------------------------------------------------
   1. TINY STATE STORE
   --------------------------------------------------------------------- */
const state = {
  session: null,
  me: null,             // profiles row for the signed-in user
  other: null,          // profiles row for the other authorized user
  conversationId: null,
  sharedKey: null,       // CryptoKey (AES-GCM) derived via ECDH — kept in memory only
  safetyNumber: null,    // human-verifiable fingerprint of both public keys — see computeSafetyNumber
  presenceChannel: null,
  otherOnline: false,
  replyTarget: null,
  currentScreen: 'home',
  storyQueue: [],
  storyIndex: 0,
  storyTimer: null,
  theme: localStorage.getItem('mewu-theme') || 'light',
};

/* ---------------------------------------------------------------------
   2. SMALL DOM HELPERS
   --------------------------------------------------------------------- */
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function showToast(msg, ms = 2600) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => t.classList.remove('show'), ms);
}

function setBanner(stateName, text) {
  const b = $('#banner');
  b.className = `state-${stateName}`;
  b.textContent = text;
  if (stateName === 'connected') {
    b.setAttribute('data-hidden', 'true');
  } else {
    b.setAttribute('data-hidden', 'false');
  }
}

function openSheet(id) { $(id).classList.add('show'); }
function closeSheet(id) { $(id).classList.remove('show'); }
$$('.sheet-backdrop').forEach((el) => {
  el.addEventListener('click', (e) => { if (e.target === el) el.classList.remove('show'); });
});

function timeAgo(iso) {
  const diff = (Date.now() - new Date(iso).getTime()) / 1000;
  if (diff < 60) return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)}m`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h`;
  return `${Math.floor(diff / 86400)}d`;
}

function escapeHtml(str) {
  const d = document.createElement('div');
  d.textContent = str ?? '';
  return d.innerHTML;
}

function renderMentions(text) {
  return escapeHtml(text).replace(/@(anand|bhavuu)\b/gi, '<span class="mention-tag">@$1</span>');
}

/* ---------------------------------------------------------------------
   3. THEME
   --------------------------------------------------------------------- */
function applyTheme() {
  document.documentElement.setAttribute('data-theme', state.theme);
  const btn = $('#theme-toggle-btn');
  if (btn) btn.textContent = state.theme === 'dark' ? '☀️' : '🌙';
}
applyTheme();

/* ---------------------------------------------------------------------
   4. E2E ENCRYPTION MODULE
   ---------------------------------------------------------------------
   Design (documented in full in README.md):
     - Each device generates an ECDH P-256 keypair the first time it
       logs in. The PRIVATE key is stored only in IndexedDB on that
       device (never localStorage, never sent anywhere).
     - The PUBLIC key is uploaded to `user_keys` so the other person's
       device can find it.
     - Once both public keys are available, each device independently
       derives the SAME shared secret via ECDH, then runs it through
       HKDF to get an AES-GCM 256-bit key. Both sides land on the exact
       same symmetric key without ever transmitting it.
     - Every message is encrypted with AES-GCM using a fresh random
       12-byte IV. The server only ever stores { ciphertext, iv }.
   --------------------------------------------------------------------- */
const Crypto = {
  db: null,

  async openDb() {
    if (this.db) return this.db;
    this.db = await new Promise((resolve, reject) => {
      const req = indexedDB.open('mewu-keys', 1);
      req.onupgradeneeded = () => req.result.createObjectStore('keys');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    return this.db;
  },

  async idbGet(key) {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readonly').objectStore('keys').get(key);
      tx.onsuccess = () => resolve(tx.result || null);
      tx.onerror = () => reject(tx.error);
    });
  },

  async idbSet(key, value) {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readwrite').objectStore('keys').put(value, key);
      tx.onsuccess = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  },

  // Returns this device's long-term ECDH keypair, generating one on first use.
  async getOrCreateDeviceKeyPair() {
    const existing = await this.idbGet('device-keypair');
    if (existing) {
      return {
        publicKey: await crypto.subtle.importKey('jwk', existing.publicJwk, { name: 'ECDH', namedCurve: 'P-256' }, true, []),
        privateKey: await crypto.subtle.importKey('jwk', existing.privateJwk, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']),
        publicJwk: existing.publicJwk,
        deviceId: existing.deviceId,
      };
    }
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
    const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
    const deviceId = crypto.randomUUID();
    await this.idbSet('device-keypair', { publicJwk, privateJwk, deviceId });
    return { publicKey: pair.publicKey, privateKey: pair.privateKey, publicJwk, deviceId };
  },

  // Publishes our public key so the other device can find it, and pulls
  // theirs. Then derives the shared AES-GCM key.
  async establishSharedKey(myUserId, otherUserId) {
    const mine = await this.getOrCreateDeviceKeyPair();

    await supabase.from('user_keys').upsert({
      user_id: myUserId,
      device_id: mine.deviceId,
      public_key: mine.publicJwk,
    });

    const { data: theirKeys, error } = await supabase
      .from('user_keys')
      .select('public_key, device_id, created_at')
      .eq('user_id', otherUserId)
      .order('created_at', { ascending: false })
      .limit(1);

    if (error || !theirKeys || theirKeys.length === 0) {
      // Other person hasn't logged in on a device yet — chat will show
      // "waiting to establish encryption" until they do.
      return null;
    }

    const theirPublicKey = await crypto.subtle.importKey(
      'jwk', theirKeys[0].public_key, { name: 'ECDH', namedCurve: 'P-256' }, true, []
    );

    // ECDH shared secret -> HKDF -> AES-GCM 256 key. Both devices derive
    // the identical key without it ever crossing the network.
    const sharedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: theirPublicKey }, mine.privateKey, 256
    );
    const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode('mewu-chat-v1') },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );

    // Key verification (safety number). This does NOT add cryptographic
    // strength to the channel — it lets the two of you manually confirm
    // you're each talking to the key you think you are, which is the one
    // thing static ECDH key exchange cannot guarantee on its own (see
    // README "E2E encryption — limitations"). Stashed for the UI to read;
    // computed from the raw public key bytes with a standard SHA-256
    // digest only — no custom cryptographic algorithm.
    this.lastSafetyNumber = await computeSafetyNumber(myUserId, mine.publicKey, otherUserId, theirPublicKey);

    return aesKey;
  },

  async encryptText(key, plaintext) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext));
    return { ciphertext: bufToB64(ciphertext), iv: bufToB64(iv) };
  },

  async decryptText(key, ciphertextB64, ivB64) {
    try {
      const plain = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBuf(ivB64) }, key, b64ToBuf(ciphertextB64)
      );
      return new TextDecoder().decode(plain);
    } catch (e) {
      return '[could not decrypt this message]';
    }
  },

  async encryptBlob(key, arrayBuffer) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, arrayBuffer);
    return { blob: new Blob([ciphertext]), iv: bufToB64(iv) };
  },

  async decryptBlob(key, arrayBuffer, ivB64) {
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBuf(ivB64) }, key, arrayBuffer);
  },
};

function bufToB64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}
function b64ToBuf(b64) {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)).buffer;
}

/* ---------------------------------------------------------------------
   KEY VERIFICATION (safety number / fingerprint)
   ---------------------------------------------------------------------
   Standard building block only: SHA-256 via crypto.subtle.digest. No
   custom cryptographic algorithm or protocol is implemented here — this
   is formatting on top of a standard hash, in the same spirit as
   Signal's "safety numbers" or PGP fingerprints.

   Both devices compute this from the SAME two raw public keys, sorted by
   user id (not by "who's asking"), so both land on the identical digits
   independent of who ran the computation. If the two of you read this
   number to each other (in person, or over a channel you both already
   trust — NOT over MewU chat itself, since that's the thing being
   verified) and they match, that confirms neither of you has had your
   public key silently swapped for someone else's since the last time you
   checked. It does not detect a swap that happens AFTER you verify — you'd
   need to re-check after e.g. a new device is added.
   --------------------------------------------------------------------- */
async function computeSafetyNumber(myUserId, myPublicKey, otherUserId, otherPublicKey) {
  const mineRaw = new Uint8Array(await crypto.subtle.exportKey('raw', myPublicKey));
  const theirRaw = new Uint8Array(await crypto.subtle.exportKey('raw', otherPublicKey));
  const [first, second] = myUserId < otherUserId ? [mineRaw, theirRaw] : [theirRaw, mineRaw];
  const combined = new Uint8Array(first.length + second.length);
  combined.set(first, 0);
  combined.set(second, first.length);

  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', combined));

  // Render as 6 groups of 5 digits (30 digits) — enough bytes of the
  // digest consumed to make guessing/collision impractical, short enough
  // for two people to read aloud and compare.
  const groups = [];
  for (let i = 0; i < 6; i++) {
    const chunk = digest.slice(i * 4, i * 4 + 4);
    const num = new DataView(chunk.buffer, chunk.byteOffset, 4).getUint32(0) % 100000;
    groups.push(String(num).padStart(5, '0'));
  }
  return groups.join(' ');
}

/* ---------------------------------------------------------------------
   5. CONNECTION STATE
   --------------------------------------------------------------------- */
window.addEventListener('online', () => setBanner('connected', 'Connected'));
window.addEventListener('offline', () => setBanner('offline', 'Offline — messages will send once you reconnect'));

/* ---------------------------------------------------------------------
   6. AUTH
   --------------------------------------------------------------------- */
$('#show-create-account').addEventListener('click', () => {
  $('#screen-login').classList.add('hidden');
  $('#screen-create-account').classList.remove('hidden');
});
$('#back-to-login').addEventListener('click', () => {
  $('#screen-create-account').classList.add('hidden');
  $('#screen-login').classList.remove('hidden');
});

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = $('#login-username').value.trim().toLowerCase();
  const password = $('#login-password').value;
  const errBox = $('#login-error');
  errBox.classList.add('hidden');

  if (!AUTHORIZED_USERNAMES.includes(username)) {
    errBox.textContent = 'MewU is private — that username is not recognized.';
    errBox.classList.remove('hidden');
    return;
  }

  const submitBtn = $('#login-submit');
  submitBtn.disabled = true;
  submitBtn.textContent = 'Logging in…';

  // Usernames map to the real email each account was actually registered
  // with in Supabase Auth (confirmed directly against the project — see
  // README's auth setup note) so Anand & Bhavuu can log in with just a
  // username instead of remembering which email they signed up with.
  const EMAIL_BY_USERNAME = {
    anand: 'anand25raj1106@gmail.com',
    bhavuu: 'anandoffice268@gmail.com',
  };
  const email = EMAIL_BY_USERNAME[username];
  const { error } = await supabase.auth.signInWithPassword({ email, password });

  submitBtn.disabled = false;
  submitBtn.textContent = 'Login';

  if (error) {
    errBox.textContent = 'Incorrect username or password.';
    errBox.classList.remove('hidden');
  }
  // onAuthStateChange handles the successful case.
});

$('#create-account-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = $('#ca-username').value.trim().toLowerCase();
  const email = $('#ca-email').value.trim();
  const password = $('#ca-password').value;
  const invite = $('#ca-invite').value.trim();
  const errBox = $('#create-error');
  errBox.classList.add('hidden');

  if (!AUTHORIZED_USERNAMES.includes(username)) {
    errBox.textContent = 'Only "anand" or "bhavuu" can create an account here.';
    errBox.classList.remove('hidden');
    return;
  }
  // The invite code itself is just a client-side speed bump against
  // stumbling onto the page — the REAL security boundary is the
  // `allowed_users` allowlist + RLS enforced in Postgres (see schema.sql
  // and README). Even a correct invite code cannot create a third user.
  if (invite !== window.MEWU_INVITE_CODE) {
    errBox.textContent = 'Invalid invite code.';
    errBox.classList.remove('hidden');
    return;
  }

  const { error } = await supabase.auth.signUp({ email, password });
  if (error) {
    errBox.textContent = error.message;
    errBox.classList.remove('hidden');
    return;
  }
  showToast('Account created — check your email to confirm, then log in.');
  $('#screen-create-account').classList.add('hidden');
  $('#screen-login').classList.remove('hidden');
});

$('#logout-btn').addEventListener('click', async () => {
  await supabase.auth.signOut();
});

supabase.auth.onAuthStateChange(async (event, session) => {
  state.session = session;
  if (session) {
    await bootApp();
  } else {
    teardownApp();
  }
});

/* ---------------------------------------------------------------------
   7. BOOT / TEARDOWN
   --------------------------------------------------------------------- */
async function bootApp() {
  setBanner('connecting', 'Connecting…');
  $('#screen-login').classList.add('hidden');
  $('#screen-create-account').classList.add('hidden');
  $('#main-app').classList.remove('hidden');

  const uid = state.session.user.id;

  const { data: profiles, error } = await supabase.from('profiles').select('*');
  if (error || !profiles) {
    setBanner('offline', 'Could not load your profile. Check your connection.');
    return;
  }
  state.me = profiles.find((p) => p.id === uid);
  state.other = profiles.find((p) => p.id !== uid);

  if (!state.me) {
    showToast('This account is not authorized for MewU.');
    await supabase.auth.signOut();
    return;
  }

  renderProfileScreen();

  const { data: convo } = await supabase
    .from('conversations')
    .select('id')
    .or(`and(user_a.eq.${state.me.id},user_b.eq.${state.other.id}),and(user_a.eq.${state.other.id},user_b.eq.${state.me.id})`)
    .maybeSingle();

  if (convo) {
    state.conversationId = convo.id;
  } else {
    const { data: created } = await supabase
      .from('conversations')
      .insert({ user_a: state.me.id, user_b: state.other.id })
      .select('id')
      .single();
    state.conversationId = created?.id ?? null;
  }

  state.sharedKey = await Crypto.establishSharedKey(state.me.id, state.other.id);
  state.safetyNumber = state.sharedKey ? Crypto.lastSafetyNumber : null;
  if (!state.sharedKey) {
    showToast(`Waiting for ${state.other.username} to log in once to finish setting up encryption.`);
  }

  setupPresence();
  await Promise.all([loadFeed(), loadStories(), loadNotes(), loadNotifications()]);
  subscribeRealtime();

  setBanner('connected', 'Connected');
  setTimeout(() => setBanner('connected', ''), 1200);
}

function teardownApp() {
  $('#main-app').classList.add('hidden');
  $('#screen-login').classList.remove('hidden');
  state.me = null;
  state.other = null;
  state.sharedKey = null;
  state.conversationId = null;
  if (state.presenceChannel) supabase.removeChannel(state.presenceChannel);
}

/* ---------------------------------------------------------------------
   8. NAVIGATION
   --------------------------------------------------------------------- */
function goToScreen(name) {
  state.currentScreen = name;
  $$('.screen').forEach((s) => s.classList.add('hidden'));
  const target = $(`#screen-${name}`);
  if (target) target.classList.remove('hidden');
  $$('.nav-btn[data-screen]').forEach((b) => b.classList.toggle('active', b.dataset.screen === name));
  if (name === 'notifications') markAllNotificationsRead();
}
$$('.nav-btn[data-screen]').forEach((btn) => btn.addEventListener('click', () => goToScreen(btn.dataset.screen)));
$('#open-notifications').addEventListener('click', () => goToScreen('notifications'));

$('#open-create').addEventListener('click', () => openSheet('#create-sheet-backdrop'));
$$('.create-option').forEach((btn) => btn.addEventListener('click', () => {
  closeSheet('#create-sheet-backdrop');
  const kind = btn.dataset.create;
  if (kind === 'post') openSheet('#post-sheet-backdrop');
  if (kind === 'story') openSheet('#story-sheet-backdrop');
  if (kind === 'note') openSheet('#note-sheet-backdrop');
}));

$('#theme-toggle-btn').addEventListener('click', () => {
  state.theme = state.theme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('mewu-theme', state.theme);
  applyTheme();
});

/* ---------------------------------------------------------------------
   9. PRESENCE (online/offline) — Supabase Realtime Presence, no table.
   --------------------------------------------------------------------- */
function setupPresence() {
  const channel = supabase.channel('mewu-presence', { config: { presence: { key: state.me.id } } });
  channel.on('presence', { event: 'sync' }, () => {
    const p = channel.presenceState();
    state.otherOnline = Boolean(p[state.other.id]?.length);
    updateOnlineIndicator();
  });
  channel.subscribe(async (status) => {
    if (status === 'SUBSCRIBED') await channel.track({ online_at: new Date().toISOString() });
  });
  state.presenceChannel = channel;
}
function updateOnlineIndicator() {
  const dot = $('#chat-status-dot');
  const text = $('#chat-status-text');
  if (!dot) return;
  dot.classList.toggle('offline', !state.otherOnline);
  text.textContent = state.otherOnline ? 'Online' : 'Offline';
}

/* ---------------------------------------------------------------------
   10. REALTIME SUBSCRIPTIONS
   --------------------------------------------------------------------- */
function subscribeRealtime() {
  supabase.channel('mewu-messages')
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'messages', filter: `conversation_id=eq.${state.conversationId}` },
      (payload) => handleIncomingMessage(payload.new))
    .on('postgres_changes', { event: 'UPDATE', schema: 'public', table: 'typing_status' },
      (payload) => handleTypingUpdate(payload.new))
    .subscribe();

  supabase.channel('mewu-notifications')
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'notifications', filter: `recipient_id=eq.${state.me.id}` },
      (payload) => { prependNotification(payload.new); bumpNotifBadge(); showToast(notificationText(payload.new)); })
    .subscribe();

  supabase.channel('mewu-stories')
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'stories' }, () => loadStories())
    .subscribe();

  supabase.channel('mewu-notes')
    .on('postgres_changes', { event: '*', schema: 'public', table: 'notes' }, () => loadNotes())
    .subscribe();

  supabase.channel('mewu-posts')
    .on('postgres_changes', { event: '*', schema: 'public', table: 'posts' }, () => loadFeed())
    .subscribe();
}

/* ---------------------------------------------------------------------
   11. FEED / POSTS
   --------------------------------------------------------------------- */
async function loadFeed() {
  const { data: posts, error } = await supabase
    .from('posts')
    .select('*, profiles!posts_author_id_fkey(username, display_name, avatar_url)')
    .order('created_at', { ascending: false });

  const list = $('#feed-list');
  if (error) { list.innerHTML = `<div class="empty-state"><span class="emoji">😿</span><h3>Couldn't load the feed</h3><p>${escapeHtml(error.message)}</p></div>`; return; }
  if (!posts || posts.length === 0) {
    list.innerHTML = `<div class="empty-state"><span class="emoji">🐾</span><h3>No posts yet</h3><p>Share your first cat photo!</p></div>`;
    return;
  }

  const { data: likes } = await supabase.from('post_likes').select('post_id, user_id');

  list.innerHTML = posts.map((post) => {
    const author = post.profiles;
    const postLikes = (likes || []).filter((l) => l.post_id === post.id);
    const iLiked = postLikes.some((l) => l.user_id === state.me.id);
    const mediaTag = post.media_type === 'video'
      ? `<video class="post-media" src="${post.media_url}" controls playsinline></video>`
      : post.media_url ? `<img class="post-media" src="${post.media_url}" alt="" />` : '';
    return `
      <article class="post-card" data-post-id="${post.id}">
        <div class="post-head">
          <img class="avatar" width="36" height="36" src="${author?.avatar_url || defaultAvatar(author?.username)}" alt="" />
          <div class="post-head-meta">
            <span class="name">${escapeHtml(author?.display_name || author?.username)}</span>
            <span class="time">${timeAgo(post.created_at)}</span>
          </div>
          ${post.author_id === state.me.id ? `<button class="icon-btn delete-post" data-id="${post.id}">🗑️</button>` : ''}
        </div>
        ${mediaTag}
        <div class="post-actions">
          <button class="like-btn ${iLiked ? 'liked' : ''}" data-id="${post.id}">${iLiked ? '❤️' : '🤍'}</button>
          <span style="font-size:0.8rem; align-self:center; color:var(--ink-soft);">${postLikes.length || ''}</span>
        </div>
        ${post.caption ? `<div class="post-caption"><b>${escapeHtml(author?.username)}</b>${renderMentions(post.caption)}</div>` : ''}
      </article>`;
  }).join('');

  $$('.like-btn').forEach((btn) => btn.addEventListener('click', () => toggleLike(btn.dataset.id, btn.classList.contains('liked'))));
  $$('.delete-post').forEach((btn) => btn.addEventListener('click', () => deletePost(btn.dataset.id)));
}

function defaultAvatar(username) {
  const hue = username === 'anand' ? '#8C5B6B' : '#F2C6A0';
  return `data:image/svg+xml;utf8,${encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" width="80" height="80"><rect width="80" height="80" fill="${hue}"/></svg>`)}`;
}

async function toggleLike(postId, currentlyLiked) {
  if (currentlyLiked) {
    await supabase.from('post_likes').delete().match({ post_id: postId, user_id: state.me.id });
  } else {
    await supabase.from('post_likes').insert({ post_id: postId, user_id: state.me.id });
    const { data: post } = await supabase.from('posts').select('author_id').eq('id', postId).single();
    if (post && post.author_id !== state.me.id) {
      await supabase.from('notifications').insert({ recipient_id: post.author_id, actor_id: state.me.id, type: 'like', reference_id: postId });
    }
  }
  loadFeed();
}

async function deletePost(postId) {
  if (!confirm('Delete this post?')) return;
  await supabase.from('posts').delete().eq('id', postId);
  loadFeed();
}

$('#post-media-box').addEventListener('click', () => $('#post-media-input').click());
let pendingPostFile = null;
$('#post-media-input').addEventListener('change', (e) => {
  pendingPostFile = e.target.files[0];
  if (!pendingPostFile) return;
  const url = URL.createObjectURL(pendingPostFile);
  const isVideo = pendingPostFile.type.startsWith('video');
  $('#post-media-box').innerHTML = isVideo
    ? `<video src="${url}" muted></video>`
    : `<img src="${url}" alt="" />`;
});

$('#post-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const caption = $('#post-caption').value.trim();
  const submitBtn = e.target.querySelector('button[type=submit]');
  submitBtn.disabled = true; submitBtn.textContent = 'Sharing…';

  try {
    let media_url = null, media_type = null;
    if (pendingPostFile) {
      const path = `posts/${state.me.id}/${crypto.randomUUID()}-${pendingPostFile.name}`;
      const { error: upErr } = await supabase.storage.from('media').upload(path, pendingPostFile);
      if (upErr) throw upErr;
      media_url = supabase.storage.from('media').getPublicUrl(path).data.publicUrl;
      media_type = pendingPostFile.type.startsWith('video') ? 'video' : 'image';
    }
    const { data: newPost, error } = await supabase.from('posts')
      .insert({ author_id: state.me.id, caption, media_url, media_type })
      .select('id').single();
    if (error) throw error;

    await handleMentionsIn(caption, 'post', newPost.id);

    closeSheet('#post-sheet-backdrop');
    e.target.reset();
    pendingPostFile = null;
    $('#post-media-box').innerHTML = '<span>Tap to add a photo or video 🐱</span>';
    loadFeed();
  } catch (err) {
    showToast(`Couldn't share post: ${err.message}`);
  } finally {
    submitBtn.disabled = false; submitBtn.textContent = 'Share';
  }
});

async function handleMentionsIn(text, sourceType, sourceId) {
  if (!text) return;
  const mentioned = new Set((text.match(/@(anand|bhavuu)/gi) || []).map((m) => m.slice(1).toLowerCase()));
  for (const username of mentioned) {
    if (username === state.me.username) continue;
    await supabase.from('mentions').insert({ source_type: sourceType, source_id: sourceId, mentioned_user: state.other.id, author_id: state.me.id });
    await supabase.from('notifications').insert({ recipient_id: state.other.id, actor_id: state.me.id, type: 'mention', reference_id: sourceId });
  }
}

/* ---------------------------------------------------------------------
   12. STORIES
   --------------------------------------------------------------------- */
async function loadStories() {
  const { data: stories } = await supabase.from('stories').select('*').order('created_at', { ascending: true });
  const { data: views } = await supabase.from('story_views').select('story_id, viewer_id');
  const row = $('#stories-row');
  const byAuthor = { [state.me.id]: [], [state.other.id]: [] };
  (stories || []).forEach((s) => { if (byAuthor[s.author_id]) byAuthor[s.author_id].push(s); });

  const meHasUnseen = false; // your own stories never show as "unseen" to you
  const otherStories = byAuthor[state.other.id] || [];
  const otherUnseen = otherStories.some((s) => !(views || []).some((v) => v.story_id === s.id && v.viewer_id === state.me.id));

  row.innerHTML = `
    <div class="story-item" id="add-story-item">
      <div class="add-icon">＋</div>
      <span>Your story</span>
    </div>
    ${(byAuthor[state.me.id] || []).length ? storyAvatarHtml(state.me, true, false) : ''}
    ${otherStories.length ? storyAvatarHtml(state.other, otherUnseen, true) : ''}
  `;
  $('#add-story-item').addEventListener('click', () => openSheet('#story-sheet-backdrop'));
  $$('.story-item[data-open]').forEach((el) => el.addEventListener('click', () => openStoryViewer(byAuthor[el.dataset.open])));

  state._storiesByAuthor = byAuthor;
}

function storyAvatarHtml(profile, unseen, openable) {
  return `
    <div class="story-item" ${openable ? `data-open="${profile.id}"` : ''}>
      <div class="avatar-ring ${unseen ? '' : 'seen'}">
        <span class="avatar-ring-inner"><img class="avatar" width="60" height="60" src="${profile.avatar_url || defaultAvatar(profile.username)}" alt="" /></span>
      </div>
      <span>${profile.id === state.me.id ? 'You' : profile.display_name}</span>
    </div>`;
}

$$('[data-story-type]').forEach((btn) => btn.addEventListener('click', () => {
  const type = btn.dataset.storyType;
  $('#story-media-box').classList.toggle('hidden', type === 'text');
  $('#story-text-input').classList.toggle('hidden', type !== 'text');
  $('#story-form').dataset.type = type;
}));
$('#story-media-box').addEventListener('click', () => $('#story-media-input').click());
let pendingStoryFile = null;
$('#story-media-input').addEventListener('change', (e) => {
  pendingStoryFile = e.target.files[0];
  if (!pendingStoryFile) return;
  const url = URL.createObjectURL(pendingStoryFile);
  $('#story-media-box').innerHTML = pendingStoryFile.type.startsWith('video') ? `<video src="${url}" muted></video>` : `<img src="${url}" alt="" />`;
});

$('#story-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const type = e.target.dataset.type || 'image';
  const caption = $('#story-caption').value.trim();
  try {
    let payload = { author_id: state.me.id, media_type: type, caption };
    if (type === 'text') {
      payload.text_content = $('#story-text-input').value.trim();
      if (!payload.text_content) return showToast('Write something for your story.');
    } else {
      if (!pendingStoryFile) return showToast('Choose a photo or video first.');
      const path = `stories/${state.me.id}/${crypto.randomUUID()}-${pendingStoryFile.name}`;
      const { error: upErr } = await supabase.storage.from('media').upload(path, pendingStoryFile);
      if (upErr) throw upErr;
      payload.media_url = supabase.storage.from('media').getPublicUrl(path).data.publicUrl;
    }
    await supabase.from('stories').insert(payload);
    await supabase.from('notifications').insert({ recipient_id: state.other.id, actor_id: state.me.id, type: 'story' });
    closeSheet('#story-sheet-backdrop');
    e.target.reset();
    pendingStoryFile = null;
    $('#story-media-box').innerHTML = '<span>Tap to choose media</span>';
    loadStories();
  } catch (err) {
    showToast(`Couldn't post story: ${err.message}`);
  }
});

function openStoryViewer(stories) {
  if (!stories || !stories.length) return;
  state.storyQueue = stories;
  state.storyIndex = 0;
  $('#story-viewer').classList.remove('hidden');
  renderStorySlide();
}
function renderStorySlide() {
  clearTimeout(state.storyTimer);
  const s = state.storyQueue[state.storyIndex];
  if (!s) return closeStoryViewer();
  const author = s.author_id === state.me.id ? state.me : state.other;

  $('#story-progress-row').innerHTML = state.storyQueue.map((_, i) =>
    `<div class="story-progress-track"><div class="story-progress-fill" style="width:${i < state.storyIndex ? '100' : '0'}%" data-idx="${i}"></div></div>`
  ).join('');
  $('#story-viewer-avatar').src = author.avatar_url || defaultAvatar(author.username);
  $('#story-viewer-name').textContent = author.display_name;
  $('#story-viewer-time').textContent = timeAgo(s.created_at);

  const wrap = $('#story-media-wrap');
  wrap.innerHTML = '';
  if (s.media_type === 'text') {
    wrap.innerHTML = `<div class="story-text-slide">${escapeHtml(s.text_content)}</div>`;
  } else if (s.media_type === 'video') {
    wrap.innerHTML = `<video src="${s.media_url}" autoplay playsinline></video>`;
  } else {
    wrap.innerHTML = `<img src="${s.media_url}" alt="" />`;
  }
  wrap.innerHTML += `<div class="story-tap-zones"><div class="zone" id="story-prev-zone"></div><div class="zone" id="story-next-zone"></div></div>`;
  $('#story-prev-zone').addEventListener('click', () => stepStory(-1));
  $('#story-next-zone').addEventListener('click', () => stepStory(1));

  const capEl = $('#story-viewer-caption');
  if (s.caption) { capEl.textContent = s.caption; capEl.classList.remove('hidden'); } else { capEl.classList.add('hidden'); }

  if (s.author_id !== state.me.id) {
    supabase.from('story_views').upsert({ story_id: s.id, viewer_id: state.me.id });
  }

  animateProgressFill(state.storyIndex);
  state.storyTimer = setTimeout(() => stepStory(1), 6000);
}
function animateProgressFill(idx) {
  const track = $$('.story-progress-fill')[idx];
  if (!track) return;
  track.style.transition = 'none';
  track.style.width = '0%';
  requestAnimationFrame(() => {
    track.style.transition = 'width 6s linear';
    track.style.width = '100%';
  });
}
function stepStory(dir) {
  state.storyIndex += dir;
  if (state.storyIndex < 0) return closeStoryViewer();
  if (state.storyIndex >= state.storyQueue.length) return closeStoryViewer();
  renderStorySlide();
}
function closeStoryViewer() {
  clearTimeout(state.storyTimer);
  $('#story-viewer').classList.add('hidden');
  loadStories();
}
$('#close-story-viewer').addEventListener('click', closeStoryViewer);
$('#story-reply-input').addEventListener('keydown', async (e) => {
  if (e.key !== 'Enter') return;
  const text = e.target.value.trim();
  if (!text) return;
  e.target.value = '';
  await sendChatMessage(`(replying to story) ${text}`);
  showToast('Reply sent in Messages');
});

/* ---------------------------------------------------------------------
   13. NOTES
   --------------------------------------------------------------------- */
async function loadNotes() {
  const { data: notes } = await supabase.from('notes').select('*, profiles!notes_author_id_fkey(username, display_name, avatar_url)').order('created_at', { ascending: false });
  const row = $('#notes-row');
  if (!notes || notes.length === 0) { row.innerHTML = ''; return; }
  row.innerHTML = notes.map((n) => `
    <div class="note-bubble" data-id="${n.id}">
      <img class="avatar" width="26" height="26" src="${n.profiles?.avatar_url || defaultAvatar(n.profiles?.username)}" alt="" />
      <div>
        <span class="note-text">${escapeHtml(n.text_content)}</span>
        <span class="note-author">${n.author_id === state.me.id ? 'You' : n.profiles?.display_name}</span>
      </div>
      ${n.author_id === state.me.id ? `<button class="icon-btn delete-note" data-id="${n.id}" style="font-size:0.9rem;">✕</button>` : ''}
    </div>
  `).join('');
  $$('.delete-note').forEach((b) => b.addEventListener('click', async () => { await supabase.from('notes').delete().eq('id', b.dataset.id); loadNotes(); }));
}

$('#note-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const text = $('#note-text').value.trim().slice(0, NOTE_MAX_LEN);
  if (!text) return;
  await supabase.from('notes').insert({ author_id: state.me.id, text_content: text });
  await supabase.from('notifications').insert({ recipient_id: state.other.id, actor_id: state.me.id, type: 'note' });
  closeSheet('#note-sheet-backdrop');
  e.target.reset();
  loadNotes();
});

/* ---------------------------------------------------------------------
   14. MESSAGES LIST -> CHAT
   --------------------------------------------------------------------- */
function renderMessagesEntry() {
  $('#conversation-entry').innerHTML = `
    <button class="post-card" style="display:flex; align-items:center; gap:12px; padding:14px; width:calc(100% - 28px); border:none; cursor:pointer;" id="open-chat-btn">
      <img class="avatar" width="48" height="48" src="${state.other.avatar_url || defaultAvatar(state.other.username)}" alt="" />
      <div style="flex:1; text-align:left;">
        <div style="font-weight:700;">${escapeHtml(state.other.display_name)}</div>
        <div style="font-size:0.8rem; color:var(--ink-soft);">🔒 End-to-end encrypted</div>
      </div>
      <span class="status-dot ${state.otherOnline ? '' : 'offline'}"></span>
    </button>`;
  $('#open-chat-btn').addEventListener('click', openChat);
}

async function openChat() {
  goToScreen('chat');
  $('#chat-avatar').src = state.other.avatar_url || defaultAvatar(state.other.username);
  $('#chat-name').textContent = state.other.display_name;
  updateOnlineIndicator();
  await loadMessages();
}
$('#chat-back').addEventListener('click', () => goToScreen('messages'));

// Key verification entry point — reuses the existing "🔒 E2E" chip that
// was already in the chat header rather than adding new UI. Tapping it
// shows the safety number so the two of you can read it to each other
// (in person, or over a channel other than MewU chat) and confirm neither
// public key has been swapped. See computeSafetyNumber() for what this
// does and does not guarantee.
$('.encryption-chip').addEventListener('click', () => {
  if (!state.safetyNumber) {
    alert('Encryption is still being set up with ' + (state.other?.display_name || 'the other device') + ' — there is no safety number to verify yet.');
    return;
  }
  alert(
    'Safety number\n\n' + state.safetyNumber +
    '\n\nRead this out to ' + state.other.display_name + ' in person (or another channel you already trust) — ' +
    'not inside MewU chat. If both of your apps show the same number, your connection has not been tampered with. ' +
    'Re-check this after either of you logs in on a new device.'
  );
});

let messagesCache = [];
async function loadMessages() {
  const { data: msgs, error } = await supabase.from('messages')
    .select('*').eq('conversation_id', state.conversationId).eq('deleted', false)
    .order('created_at', { ascending: true });
  if (error) { showToast('Could not load messages.'); return; }
  messagesCache = msgs || [];
  await renderChat();
  markVisibleMessagesRead();
}

async function renderChat() {
  const scroll = $('#chat-scroll');
  if (!state.sharedKey) {
    scroll.innerHTML = `<div class="empty-state"><span class="emoji">🔒</span><h3>Setting up encryption…</h3><p>Ask ${state.other.display_name} to open MewU once so your devices can exchange keys.</p></div>`;
    return;
  }
  let lastDate = null;
  const parts = [];
  for (const m of messagesCache) {
    const day = new Date(m.created_at).toDateString();
    if (day !== lastDate) { parts.push(`<div class="date-sep">${day}</div>`); lastDate = day; }
    const mine = m.sender_id === state.me.id;
    const text = m.ciphertext ? await Crypto.decryptText(state.sharedKey, m.ciphertext, m.iv) : '';
    parts.push(`
      <div class="msg-row ${mine ? 'mine' : 'theirs'}" data-id="${m.id}">
        <div class="msg-bubble ${m._failed ? 'failed' : ''}">
          ${m.media_url ? `<img class="msg-media" src="${m.media_url}" alt="attachment" />` : ''}
          ${escapeHtml(text)}
        </div>
        <div class="msg-meta">
          ${timeAgo(m.created_at)}
          ${mine ? `<span class="receipt ${m._read ? 'read' : ''}">${m._read ? '✓✓ read' : m._delivered ? '✓✓' : '✓'}</span>` : ''}
        </div>
        ${m._failed ? `<button class="msg-retry" data-retry="${m._localId}">Message failed to send. Tap to retry.</button>` : ''}
      </div>`);
  }
  scroll.innerHTML = parts.join('') || `<div class="empty-state"><span class="emoji">💌</span><h3>Say hi</h3><p>This is the start of your private, encrypted conversation.</p></div>`;
  scroll.scrollTop = scroll.scrollHeight;
  $$('.msg-retry').forEach((b) => b.addEventListener('click', () => retryFailedMessage(b.dataset.retry)));
}

function handleIncomingMessage(row) {
  if (row.conversation_id !== state.conversationId) return;
  if (!messagesCache.some((m) => m.id === row.id)) messagesCache.push(row);
  if (state.currentScreen === 'chat') renderChat().then(markVisibleMessagesRead);
  if (row.sender_id !== state.me.id) {
    supabase.from('message_receipts').insert({ message_id: row.id, user_id: state.me.id, status: 'delivered' });
  }
}

async function markVisibleMessagesRead() {
  if (state.currentScreen !== 'chat') return;
  const unread = messagesCache.filter((m) => m.sender_id !== state.me.id);
  for (const m of unread) {
    await supabase.from('message_receipts').upsert({ message_id: m.id, user_id: state.me.id, status: 'read' });
  }
}

/* Typing indicator */
let typingTimeout;
$('#chat-input').addEventListener('input', (e) => {
  $('#chat-send').disabled = !e.target.value.trim();
  e.target.style.height = 'auto';
  e.target.style.height = `${Math.min(e.target.scrollHeight, 100)}px`;

  supabase.from('typing_status').upsert({ conversation_id: state.conversationId, user_id: state.me.id, is_typing: true });
  clearTimeout(typingTimeout);
  typingTimeout = setTimeout(() => {
    supabase.from('typing_status').upsert({ conversation_id: state.conversationId, user_id: state.me.id, is_typing: false });
  }, 1500);
});
function handleTypingUpdate(row) {
  if (row.user_id === state.me.id || row.conversation_id !== state.conversationId) return;
  $('#typing-indicator').classList.toggle('hidden', !row.is_typing);
}

$('#chat-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const input = $('#chat-input');
  const text = input.value.trim();
  if (!text) return;
  input.value = ''; input.style.height = 'auto';
  $('#chat-send').disabled = true;
  await sendChatMessage(text);
});

async function sendChatMessage(text) {
  if (!state.sharedKey) return showToast('Encryption is not ready yet.');
  const localId = crypto.randomUUID();
  const optimistic = {
    id: localId, _localId: localId, conversation_id: state.conversationId,
    sender_id: state.me.id, created_at: new Date().toISOString(),
    ciphertext: null, iv: null, _plainPreview: text, _delivered: false,
  };
  messagesCache.push(optimistic);
  await renderChatOptimistic(optimistic, text);

  try {
    const { ciphertext, iv } = await Crypto.encryptText(state.sharedKey, text);
    const replyTo = state.replyTarget?.id || null;
    const { data, error } = await supabase.from('messages')
      .insert({ conversation_id: state.conversationId, sender_id: state.me.id, ciphertext, iv, reply_to: replyTo })
      .select().single();
    if (error) throw error;
    messagesCache = messagesCache.map((m) => (m._localId === localId ? data : m));
    clearReply();
    renderChat();
  } catch (err) {
    const failed = messagesCache.find((m) => m._localId === localId);
    if (failed) failed._failed = true;
    renderChat();
    showToast('Message failed to send. Tap to retry.');
  }
}

async function renderChatOptimistic(optimistic, text) {
  const scroll = $('#chat-scroll');
  const div = document.createElement('div');
  div.className = 'msg-row mine';
  div.dataset.id = optimistic.id;
  div.innerHTML = `<div class="msg-bubble">${escapeHtml(text)}</div><div class="msg-meta">sending…</div>`;
  scroll.appendChild(div);
  scroll.scrollTop = scroll.scrollHeight;
}

async function retryFailedMessage(localId) {
  const msg = messagesCache.find((m) => m._localId === localId);
  if (!msg) return;
  messagesCache = messagesCache.filter((m) => m._localId !== localId);
  await sendChatMessage(msg._plainPreview);
}

$('#cancel-reply').addEventListener('click', clearReply);
function clearReply() {
  state.replyTarget = null;
  $('#reply-preview-bar').classList.add('hidden');
}

$('#attach-media').addEventListener('click', () => $('#chat-media-input').click());
$('#chat-media-input').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file || !state.sharedKey) return;
  try {
    const buf = await file.arrayBuffer();
    const { blob, iv } = await Crypto.encryptBlob(state.sharedKey, buf);
    const path = `chat-media/${state.conversationId}/${crypto.randomUUID()}`;
    const { error: upErr } = await supabase.storage.from('encrypted-media').upload(path, blob);
    if (upErr) throw upErr;
    await supabase.from('encrypted_media_metadata').insert({ storage_path: path, iv, mime_type: file.type, uploaded_by: state.me.id });
    // NOTE: media_url here stores a signed/reference path; the receiving
    // client must download + decrypt with `iv` before it can display the
    // file. A minimal inline preview is omitted from this scaffold — see
    // README "Encrypted media" section for the fetch+decrypt snippet.
    const { ciphertext, iv: textIv } = await Crypto.encryptText(state.sharedKey, `📎 Sent an encrypted attachment (${file.name})`);
    await supabase.from('messages').insert({
      conversation_id: state.conversationId, sender_id: state.me.id,
      ciphertext, iv: textIv, media_url: path, media_type: file.type.startsWith('video') ? 'video' : 'image',
    });
    showToast('Encrypted attachment sent.');
  } catch (err) {
    showToast(`Could not send attachment: ${err.message}`);
  }
});

/* Mention autocomplete inside chat + post caption */
function wireMentionAutocomplete(inputEl) {
  inputEl.addEventListener('input', () => {
    const val = inputEl.value;
    const match = /@(\w*)$/.exec(val.slice(0, inputEl.selectionStart));
    const box = $('#mention-suggestions');
    if (!match) { box.classList.add('hidden'); return; }
    const query = match[1].toLowerCase();
    const candidate = state.other.username.startsWith(query) ? state.other : null;
    if (!candidate) { box.classList.add('hidden'); return; }
    const rect = inputEl.getBoundingClientRect();
    box.style.left = `${rect.left}px`;
    box.style.top = `${rect.top - 44}px`;
    box.innerHTML = `<button class="create-option" style="padding:10px 14px; border:none;">@${candidate.username}</button>`;
    box.classList.remove('hidden');
    box.querySelector('button').onclick = () => {
      inputEl.value = val.slice(0, inputEl.selectionStart).replace(/@(\w*)$/, `@${candidate.username} `) + val.slice(inputEl.selectionStart);
      box.classList.add('hidden');
      inputEl.focus();
    };
  });
  inputEl.addEventListener('blur', () => setTimeout(() => $('#mention-suggestions').classList.add('hidden'), 150));
}
wireMentionAutocomplete($('#chat-input'));
wireMentionAutocomplete($('#post-caption'));

/* ---------------------------------------------------------------------
   15. NOTIFICATIONS
   --------------------------------------------------------------------- */
function notificationText(n) {
  const actorName = n.actor_id === state.other.id ? state.other.display_name : 'You';
  const map = {
    like: `${actorName} liked your post ❤️`,
    comment: `${actorName} commented on your post 💬`,
    message: `${actorName} sent you a message 💬`,
    story: `${actorName} added a story 📸`,
    note: `${actorName} added a note 📝`,
    mention: `${actorName} mentioned you 🏷️`,
  };
  return map[n.type] || 'New notification';
}
function notifIcon(type) {
  return { like: '❤️', comment: '💬', message: '💬', story: '📸', note: '📝', mention: '🏷️' }[type] || '🔔';
}

async function loadNotifications() {
  const { data } = await supabase.from('notifications').select('*').eq('recipient_id', state.me.id).order('created_at', { ascending: false }).limit(50);
  renderNotifications(data || []);
  updateNotifBadgeFrom(data || []);
}
function renderNotifications(list) {
  const el = $('#notifications-list');
  if (!list.length) { el.innerHTML = `<div class="empty-state"><span class="emoji">🔔</span><h3>All quiet</h3><p>You'll see likes, messages, and mentions here.</p></div>`; return; }
  el.innerHTML = list.map((n) => `
    <div class="notif-row ${n.is_read ? '' : 'unread'}" data-id="${n.id}">
      <span class="notif-icon">${notifIcon(n.type)}</span>
      <div>
        <div class="notif-text">${escapeHtml(notificationText(n))}</div>
        <div class="notif-time">${timeAgo(n.created_at)}</div>
      </div>
    </div>`).join('');
}
function prependNotification(n) {
  const el = $('#notifications-list');
  const html = `
    <div class="notif-row unread" data-id="${n.id}">
      <span class="notif-icon">${notifIcon(n.type)}</span>
      <div><div class="notif-text">${escapeHtml(notificationText(n))}</div><div class="notif-time">just now</div></div>
    </div>`;
  el.insertAdjacentHTML('afterbegin', html);
}
function updateNotifBadgeFrom(list) {
  const anyUnread = list.some((n) => !n.is_read);
  $('#notif-badge').classList.toggle('hidden', !anyUnread);
}
function bumpNotifBadge() { $('#notif-badge').classList.remove('hidden'); }
async function markAllNotificationsRead() {
  await supabase.from('notifications').update({ is_read: true }).eq('recipient_id', state.me.id).eq('is_read', false);
  $('#notif-badge').classList.add('hidden');
}

/* ---------------------------------------------------------------------
   16. PROFILE
   --------------------------------------------------------------------- */
function renderProfileScreen() {
  $('#profile-avatar').src = state.me.avatar_url || defaultAvatar(state.me.username);
  $('#profile-display-name').textContent = state.me.display_name;
  $('#profile-username').textContent = `@${state.me.username}`;
  $('#profile-bio').textContent = state.me.bio || '';
  renderMessagesEntry();
  loadProfileGrid();
}
async function loadProfileGrid() {
  const { data: posts } = await supabase.from('posts').select('id, media_url, media_type').eq('author_id', state.me.id).order('created_at', { ascending: false });
  $('#profile-grid').innerHTML = (posts || []).filter((p) => p.media_url).map((p) => `
    <div class="cell">${p.media_type === 'video' ? `<video src="${p.media_url}" muted></video>` : `<img src="${p.media_url}" alt="" />`}</div>
  `).join('');
}

$('#edit-profile-btn').addEventListener('click', () => {
  $('#edit-display-name').value = state.me.display_name || '';
  $('#edit-username').value = state.me.username || '';
  $('#edit-bio').value = state.me.bio || '';
  openSheet('#edit-profile-sheet-backdrop');
});
$('#edit-avatar-box').addEventListener('click', () => $('#edit-avatar-input').click());
let pendingAvatarFile = null;
$('#edit-avatar-input').addEventListener('change', (e) => {
  pendingAvatarFile = e.target.files[0];
  if (!pendingAvatarFile) return;
  $('#edit-avatar-box').innerHTML = `<img src="${URL.createObjectURL(pendingAvatarFile)}" style="border-radius:50%;" alt="" />`;
});
$('#edit-profile-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    let avatar_url = state.me.avatar_url;
    if (pendingAvatarFile) {
      const path = `avatars/${state.me.id}-${Date.now()}`;
      await supabase.storage.from('media').upload(path, pendingAvatarFile, { upsert: true });
      avatar_url = supabase.storage.from('media').getPublicUrl(path).data.publicUrl;
    }
    const updates = {
      display_name: $('#edit-display-name').value.trim(),
      username: $('#edit-username').value.trim().toLowerCase(),
      bio: $('#edit-bio').value.trim(),
      avatar_url,
      updated_at: new Date().toISOString(),
    };
    const { error } = await supabase.from('profiles').update(updates).eq('id', state.me.id);
    if (error) throw error;
    state.me = { ...state.me, ...updates };
    renderProfileScreen();
    closeSheet('#edit-profile-sheet-backdrop');
    showToast('Profile updated.');
  } catch (err) {
    showToast(`Couldn't save: ${err.message}`);
  }
});

/* ---------------------------------------------------------------------
   17. PWA — service worker + install
   --------------------------------------------------------------------- */
if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('service-worker.js').catch(() => {
      // Non-fatal: app still works without offline shell caching.
    });
  });
}
