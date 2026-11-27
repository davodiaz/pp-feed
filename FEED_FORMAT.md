# Pipilinos trip feed (format version 1)

The feed lets trips update on everyone's phone without importing files by hand. Claude (or David with Claude Code) publishes **encrypted** trip packs to a public GitHub repository; each phone downloads only the packs addressed to its own key and decrypts them on the phone.

The repository is public, so **nothing readable is ever stored in it**: no names, no trip titles, no dates, no places. Everything that means anything is inside the encrypted packs.

## Layout of the repository

```
feed/index.json        list of published packs (no readable trip information)
feed/p/<fileId>.bin    one encrypted pack per trip
recipients.json        public keys only, and which packs each key receives (no names)
app/latest.json        the newest app version (see "App updates" below)
app/*.apk              signed release builds of the app (contain no trips or personal data)
tools/                 the publisher script and tests
FEED_FORMAT.md         this file
```

The app reads `https://raw.githubusercontent.com/<owner>/<repo>/main/feed/index.json` (the owner and repo are settings in the app, with a default built in). GitHub's raw server can serve a cached copy for a few minutes after a publish.

## Keys

- Each phone creates its own **X25519 key pair** the first time it is set up. The private key never leaves the phone (stored encrypted with a key held in the Android Keystore).
- The phone shows its **public key** as text and a QR code, in this exact text form:
  `pipilinos-key:v1:<base64url public key, 32 bytes, no padding>`
- The **key id** (`kid`) is the first 16 bytes of SHA-256(public key), as 32 lowercase hex characters.
- Public keys are safe to send by WhatsApp or email; they cannot decrypt anything by themselves.

## fileId

`fileId` = the first 20 hex characters of SHA-256 of the UTF-8 text `pipilinos-feed:` + the trip `id`. It stays the same for every revision of a trip.

## index.json

```json
{
  "format": "pipilinos-feed-index",
  "version": 1,
  "updatedAt": "2026-11-27T12:30:00Z",
  "packs": [
    {"fileId": "3f1c…", "file": "p/3f1c….bin", "rev": 4, "size": 6123456,
     "sha256": "<hex of the .bin file>", "kids": ["<kid>", "<kid>"]}
  ]
}
```

- `rev` goes up by 1 at every publish of that trip. The app downloads a pack only if one of its `kids` is the phone's own kid **and** `rev` is higher than the one it last imported for that `fileId`.
- A pack that disappears from the index is not deleted from phones (people keep their trips); the app just stops updating it.

## Encrypted pack (`.bin`)

```
bytes 0–3     ASCII "PPT1"
bytes 4–7     header length H, unsigned 32-bit big-endian
bytes 8–8+H   header, UTF-8 JSON (below)
rest          ciphertext: AES-256-GCM of the ordinary .trip ZIP bytes,
              key = the content key, nonce = header.nonce, AAD = the header bytes exactly as stored,
              128-bit tag appended at the end
```

Header:

```json
{
  "format": "pipilinos-feed-pack", "version": 1, "fileId": "3f1c…", "rev": 4,
  "nonce": "<base64 12 bytes>",
  "recipients": [
    {"kid": "<kid>", "epk": "<base64 32 bytes>", "nonce": "<base64 12 bytes>", "wrapped": "<base64 48 bytes>"}
  ]
}
```

For each recipient the content key (32 random bytes) is wrapped like this:

1. Make a fresh ephemeral X25519 key pair (`epk` is its public key).
2. `shared` = X25519(ephemeral private key, recipient public key).
3. `wrapKey` = HKDF-SHA256(input key = `shared`, salt = `epk` ‖ recipient public key, info = UTF-8 `pipilinos-feed-v1 wrap`, length 32).
4. `wrapped` = AES-256-GCM(`wrapKey`, `nonce`, content key, AAD = UTF-8 `kid`) — 32 bytes of ciphertext plus 16 bytes of tag.

To open: find your `kid` in `recipients`, compute `shared` = X25519(your private key, `epk`), derive `wrapKey` the same way with salt `epk` ‖ your public key, unwrap the content key, then decrypt the payload with the header bytes as AAD. Any failure → reject the pack and keep the old trip.

After decrypting, the app imports the inner `.trip` exactly as a manual import would: same validation, keeps the user's ticks, notes, added tasks and diary. The trip's `id` inside must give the same `fileId` (otherwise reject).

## recipients.json

```json
{"format": "pipilinos-feed-recipients", "version": 1,
 "keys": [{"kid": "<kid>", "pub": "<base64url>", "fileIds": ["3f1c…"]}]}
```

No names are stored here. Who each key belongs to is kept privately by David (and in Claude's private memory), never in the repository.

# App updates

`app/latest.json`:

```json
{"format": "pipilinos-app-release", "version": 1,
 "versionCode": 21, "versionName": "2.1", "minSdk": 26,
 "apk": "app/pipilinos-trip-2.1.apk", "size": 23456789, "sha256": "<hex>",
 "signingCertSha256": "<hex of the release signing certificate>",
 "publishedAt": "2026-12-10T18:00:00Z",
 "notes": ["Trip photos tile", "Faster start-up"]}
```

The app downloads `https://raw.githubusercontent.com/<owner>/<repo>/main/<apk>` only when `versionCode` is higher than its own, checks the size, the SHA-256 and that the APK's signing certificate equals both `signingCertSha256` and the installed app's own certificate, then hands it to Android's package installer. Only the two newest APKs are kept in `app/`.
