# MewU — just you & me.

A private, two-person social + messaging app for exactly one couple: Anand and Bhavuu. No public sign-up, no discovery, no ads, no reels — just a small encrypted corner of the internet for two people.

This README covers the architecture, security design, setup steps, and what's implemented vs. stubbed in this scaffold.

---

## 1. Folder structure

```
mewu/
├── index.html              # App shell — all screens live here, toggled by JS
├── styles.css               # Design tokens + all styling
├── app.js                   # Auth, crypto, realtime chat, feed, stories, notes...
├── manifest.json             # PWA manifest
├── service-worker.js         # Offline app-shell caching (never caches API calls)
├── database/
│   └── schema.sql             # Full Postgres schema + Row Level Security policies
└── README.md
```

Hosting: this folder can be served as-is from GitHub Pages (or any static host). Everything dynamic goes through Supabase.

---

## 2. Screen map

```
Login ──► Home ──┬──► Story viewer (fullscreen overlay)
                  ├──► Messages ──► Chat (E2E encrypted)
                  ├──► Notifications
                  └──► Profile ──► Edit profile

Center (+) button → Create sheet → New Post / New Story / New Note
```

Bottom nav: 🏠 Home · 💬 Messages · ＋ Create · 🔔 Notifications · 👤 Profile — always visible except inside a full-screen chat/story view.

---

## 3. Authentication & the two-person allowlist

MewU uses **Supabase Auth** for real password handling (bcrypt hashing, sessions, refresh tokens) — nothing is invented here. On top of that sits an allowlist so only Anand and Bhavuu can ever have an account:

1. In the Supabase Dashboard, turn **off** public sign-ups (Authentication → Settings).
2. Create exactly two Auth users yourself (Dashboard → Authentication → Add user, or the Admin API from a trusted machine — **never** from frontend code):
   - `anand@mewu.internal`
   - `bhavuu@mewu.internal`
   (Any internal, non-deliverable domain works — the app maps the *username* Anand/Bhavuu type at login to this fixed email internally, so neither of you has to remember an email address.)
3. Insert their two `auth.users` UUIDs into `public.allowed_users` (see the seed section at the bottom of `schema.sql`).
4. A Postgres trigger (`handle_new_user`) mirrors `auth.users` → `public.profiles`, but only for UUIDs present in `allowed_users`. Even if sign-up were accidentally re-enabled, a third account could never get a profile, and RLS blocks every table for non-allowlisted UUIDs regardless.

The in-app "Create account" screen (`ca-invite` field) is a **convenience speed bump**, not the security boundary — real enforcement is the database allowlist + RLS above. Set `window.MEWU_INVITE_CODE` in a small inline script before `app.js` loads if you want to use that screen; otherwise create both accounts directly from the dashboard and skip it entirely.

---

## 4. End-to-end encryption design

**Goal:** the Supabase database and storage buckets only ever see ciphertext for chat content. Not even someone with full database access can read message text.

### Key exchange (ECDH, P-256)

```
Anand's device                         Bhavuu's device
  generate ECDH keypair                  generate ECDH keypair
  (private key → IndexedDB only)         (private key → IndexedDB only)
       │  upload public key                    │  upload public key
       ▼                                        ▼
              public.user_keys (public keys only)
       │                                        │
       │ fetch Bhavuu's public key              │ fetch Anand's public key
       ▼                                        ▼
  ECDH(my private, their public)         ECDH(my private, their public)
       │                                        │
       ▼                                        ▼
   identical shared secret  ═══════════════  identical shared secret
       │                                        │
       ▼ HKDF-SHA256                            ▼ HKDF-SHA256
   AES-256-GCM key                         AES-256-GCM key   (same key, never transmitted)
```

- Both sides land on the **same symmetric key** without it ever crossing the network — that's the point of ECDH.
- Private keys are generated with `crypto.subtle.generateKey` (Web Crypto API, not a custom algorithm) and stored **only** in IndexedDB on that device — never localStorage, never uploaded, never logged.
- Only the **public** half of each keypair is written to `user_keys`.

### Message encryption

- Every message is encrypted with **AES-256-GCM** using a fresh random 12-byte IV per message (`crypto.getRandomValues`).
- The `messages` table stores `ciphertext` + `iv` only. There is no plaintext column, and the RLS policies mean only the two conversation participants can even `select` those rows.
- Attachments: the file bytes are encrypted client-side with the same AES-GCM key before upload; the storage bucket (`encrypted-media`) never receives plaintext bytes. `encrypted_media_metadata` stores the IV and MIME type (not secret) so the *other* device can decrypt after downloading.

### What E2E does **not** hide

Shown directly in the chat header and login screen so this is never a surprise:

> 🔒 End-to-end encrypted — Only you and the other person can read these messages.

Metadata that the backend necessarily sees: who is in the conversation, message timestamps, delivery/read status, and connection/presence info. This is normal for any E2E messenger (Signal has the same property) and is disclosed rather than hidden.

### Key verification (safety number)

Static ECDH key exchange has one structural weakness on its own: if the party publishing public keys (`user_keys`) is ever tricked or compromised, a device could start encrypting to the wrong public key without either of you noticing — the app has no way to tell "Bhavuu's real key" from "a key that says it belongs to Bhavuu."

To close that gap without inventing any new cryptography, MewU computes a **safety number**: a SHA-256 digest (via `crypto.subtle.digest` — a standard primitive, not a custom algorithm) of both of your raw public keys, formatted as 30 human-readable digits. Both devices compute it from the same inputs in a fixed order, so they land on the identical number if — and only if — both sides hold the genuine public keys.

Tap the "🔒 E2E" label in the chat header to see it. **Read it to each other in person or over a channel other than MewU chat** (the whole point is verifying MewU itself hasn't been tampered with) — if the numbers match, your keys haven't been swapped since you last checked. Re-verify after either of you logs in on a new device, since that publishes a new key.

### ⚠️ Explicit non-equivalence disclaimer

**MewU's encryption is real, but it is not equivalent to Signal, WhatsApp, or iMessage, and shouldn't be described or trusted as such.** Specifically, compared to those protocols:

- **No forward secrecy / no ratcheting.** Signal's Double Ratchet rotates keys per-message, so compromising today's key doesn't expose yesterday's or tomorrow's messages. MewU derives **one static key per device pair** and reuses it for every message indefinitely. If that key is ever extracted, every message ever sent with it — past and future — is exposed.
- **No automated key-change alerts.** Signal automatically warns you when your contact's key changes. MewU requires you to manually re-check the safety number yourself; nothing prompts you to.
- **Verification is opt-in and manual**, not a mandatory first-run step.
- **Multi-device is unhandled** (see below) — a second device silently starts a fresh, incompatible session rather than joining an existing one.

None of this means the encryption is fake — plaintext genuinely never reaches Supabase, and the primitives (ECDH P-256, HKDF-SHA256, AES-256-GCM, all via Web Crypto) are real and standard. It means this is appropriate for keeping casual chat content private from the database operator and from anyone without your device, but it is a lighter-weight design than a purpose-built secure messenger, and it should be described that way.

### Multi-device note

This scaffold derives one shared key per **device pair** (the first device each person logs in on). If either of you logs in on a second device, that device generates its own keypair and the app re-derives a session against the most recently published key for the other person — extending this to true multi-device (per-device key lists + re-encrypting for each) is a good Phase 9 if you need it, and is called out as a `// TODO` region in `app.js`.

---

## 5. Row Level Security — the actual security boundary

Every table in `schema.sql` has RLS **enabled**, and every policy ultimately checks `public.is_authorized()` (are you one of the two allowlisted UUIDs) and, for private data like messages, that you're a participant in that specific conversation. Key guarantees enforced **in Postgres**, not just in JavaScript:

- A user can read their own profile and the other authorized user's profile — nobody else's (there is nobody else).
- Only conversation participants can `select`/`insert` into `messages` for that `conversation_id`.
- Users can only `insert`/`delete` likes, comments, stories, and notes as themselves.
- Story/`note` rows become unreadable once `expires_at` has passed (`select ... and expires_at > now()`), enforced at the database level, not just hidden in the UI.
- `notifications` are only readable by their `recipient_id`.
- No table allows "access arbitrary records by changing an ID" — every policy filters by `auth.uid()` or conversation membership, never by a client-supplied flag.

Never trust the frontend for anything security-relevant — `app.js` does plenty of client-side validation for UX, but the RLS policies are what actually protect the data.

---

## 6. Supabase setup checklist

1. Create a new Supabase project.
2. Run `database/schema.sql` in the SQL editor.
3. Enable Realtime replication for `messages`, `typing_status`, `notifications`, `stories`, `notes` (Database → Replication, or the `alter publication` lines at the bottom of the schema file).
4. Create two Storage buckets — `media` and `encrypted-media` (names must match exactly, `schema.sql`'s storage policies reference them by name). Bucket "public/private" toggle in the dashboard is a default only; the real access control is the `storage.objects` RLS policies in `schema.sql` §8b, which you must run.
   - Before running §8b, check whether your project's `storage.objects` table uses an `owner` or `owner_id` column (query given in the SQL comments) and adjust if needed — this changed across Supabase versions.
5. Turn off public sign-ups (Authentication → Settings).
6. Create the two Auth users, then run the seed section at the bottom of `schema.sql` with their real UUIDs.
7. Copy your project URL + anon public key into `SUPABASE_URL` / `SUPABASE_ANON_KEY` at the top of `app.js`. The anon key is meant to be public — RLS is what keeps it safe.
8. Deploy the folder to GitHub Pages (or any static host) over HTTPS — Web Crypto's `crypto.subtle` requires a secure context.

---

## 7. Build phases (what's in this scaffold)

| Phase | Scope | Status |
|---|---|---|
| 1 | Auth + profiles + allowlist | ✅ implemented |
| 2 | Home, posts, likes, comments-ready schema | ✅ posts/likes implemented; comment UI is schema-ready, not yet wired into the feed UI |
| 3 | Real-time E2E chat | ✅ implemented (text); typing indicator, read/delivered receipts, presence included |
| 4 | Stories | ✅ implemented (image/video/text, 24h expiry, viewer, replies route into chat) |
| 5 | Notes | ✅ implemented |
| 6 | Mentions + notifications | ✅ implemented for posts; notification realtime + read state included |
| 7 | Encrypted media (chat attachments) | ⚠️ upload/encrypt path implemented; inline decrypt-and-preview on the receiving side is left as a documented next step (see comment in `app.js` near `chat-media-input`) |
| 8 | PWA + polish | ✅ manifest + service worker + dark mode + connection banner |

This is a strong, secure foundation rather than a "finished, pixel-perfect at every edge" app — the security-critical parts (auth allowlist, RLS, E2E key exchange, AES-GCM message encryption) are complete and are the parts you should be least willing to have cut corners on. UI polish and the comment thread can keep growing from here.

---

## 8. Design language

- **Palette:** warm cream surface, dusty mauve primary, soft peach accent, muted sage for presence/online states.
- **Type:** Fraunces (display, used sparingly for the wordmark and headings) + Manrope (body/UI).
- **Signature element:** the paw + heart mark — used as the wordmark's dot, the loading indicator ("paw trail"), and sprinkled subtly rather than everywhere. Cat-forward, but never a generic Instagram clone.
- Dark mode is a CSS-variable swap (`[data-theme="dark"]`), toggled from Profile.

---

## 9. Security hardening pass (changelog)

A dedicated audit pass found and fixed the following in `database/schema.sql`, `service-worker.js`, and `app.js`. No new social/messaging features (stories, comments, replies, new notification types) were added in this pass — security and infrastructure only.

- Added missing `UPDATE` RLS policies for `user_keys`, `message_receipts`, and `story_views` — all three are written via `.upsert()` in `app.js`, which silently failed past the first write without an UPDATE policy.
- Added a complete `storage.objects` RLS section (previously missing entirely) locking `encrypted-media` to the two authorized accounts and restricting `media` bucket writes to them, while keeping `media` reads public (by design, for `getPublicUrl()`).
- Closed a notification actor-spoofing gap: `notifications` inserts now require `actor_id = auth.uid()` and `recipient_id = public.other_user()` at the database level, so a client can no longer insert a notification claiming to be from the other person.
- Renamed and tightened the messages soft-delete policy: it now only grants column-level `UPDATE` on `deleted`, so a sender can no longer rewrite their own message's ciphertext after sending.
- Fixed a service-worker bug where `'./'.replace('./','')` produced an empty string, making the "is this a shell file" check match every GET request instead of just the app shell.
- Added safety-number key verification (see §4) to give the E2E design a way to detect a swapped public key, which it previously had no mechanism for at all.

See the inline `-- SECURITY FIX` comments in `schema.sql` for the full reasoning behind each change.

## 10. Things intentionally left out

Per the brief: no Reels, no Explore/discovery page, no public search, no third-party social login, no ads, no analytics/tracking scripts. If you ever see a fork of this add any of those back in, that's a sign it's drifted from what MewU is for.
