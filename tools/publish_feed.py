#!/usr/bin/env python3
"""Publish encrypted Pipilinos trip packs to the feed.  See FEED_FORMAT.md.

Usage (from the repository root):
  python3 tools/publish_feed.py add-key "pipilinos-key:v1:..." [TRIP_ID ...]   # register a phone's public key
  python3 tools/publish_feed.py grant KID TRIP_ID                             # give a key access to a trip
  python3 tools/publish_feed.py revoke KID TRIP_ID                            # stop future updates for that key
  python3 tools/publish_feed.py publish path/to/trip.trip [more.trip ...]     # encrypt and publish
  python3 tools/publish_feed.py list
"""
import sys, os, json, zipfile, hashlib, base64, datetime, io
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEED = os.path.join(ROOT, 'feed'); RECIP = os.path.join(ROOT, 'recipients.json')
INFO = b'pipilinos-feed-v1 wrap'

def b64(b): return base64.b64encode(b).decode()
def ub64(s): return base64.b64decode(s)
def b64url(b): return base64.urlsafe_b64encode(b).decode().rstrip('=')
def ub64url(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
def kid_of(pub): return hashlib.sha256(pub).hexdigest()[:32]
def file_id(trip_id): return hashlib.sha256(('pipilinos-feed:' + trip_id).encode()).hexdigest()[:20]
def raw_pub(k):
    k = k.public_key() if hasattr(k, 'public_key') else k
    return k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def now(): return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

def load(path, default):
    return json.load(open(path)) if os.path.exists(path) else default
def save(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f: json.dump(obj, f, indent=1); f.write('\n')
def recipients(): return load(RECIP, {'format': 'pipilinos-feed-recipients', 'version': 1, 'keys': []})
def index(): return load(os.path.join(FEED, 'index.json'), {'format': 'pipilinos-feed-index', 'version': 1, 'updatedAt': None, 'packs': []})

def parse_key(text):
    text = text.strip()
    if not text.startswith('pipilinos-key:v1:'): raise SystemExit('Not a Pipilinos public key (must start with pipilinos-key:v1:)')
    pub = ub64url(text.split(':', 2)[2])
    if len(pub) != 32: raise SystemExit('Public key must be 32 bytes')
    X25519PublicKey.from_public_bytes(pub)
    return pub

def wrap(content_key, pub):
    eph = X25519PrivateKey.generate(); epk = raw_pub(eph)
    shared = eph.exchange(X25519PublicKey.from_public_bytes(pub))
    wk = HKDF(hashes.SHA256(), 32, epk + pub, INFO).derive(shared)
    n = os.urandom(12); kid = kid_of(pub)
    return {'kid': kid, 'epk': b64(epk), 'nonce': b64(n), 'wrapped': b64(AESGCM(wk).encrypt(n, content_key, kid.encode()))}

def encrypt_pack(trip_bytes, fid, rev, pubs):
    ck = os.urandom(32); n = os.urandom(12)
    header = {'format': 'pipilinos-feed-pack', 'version': 1, 'fileId': fid, 'rev': rev, 'nonce': b64(n),
              'recipients': [wrap(ck, p) for p in pubs]}
    hb = json.dumps(header, separators=(',', ':')).encode()
    ct = AESGCM(ck).encrypt(n, trip_bytes, hb)
    return b'PPT1' + len(hb).to_bytes(4, 'big') + hb + ct

def decrypt_pack(blob, priv):
    """Reference decryption, used by the tests (the app does the same in Kotlin)."""
    assert blob[:4] == b'PPT1'
    h = int.from_bytes(blob[4:8], 'big'); hb = blob[8:8 + h]; header = json.loads(hb)
    pub = raw_pub(priv); kid = kid_of(pub)
    r = next(x for x in header['recipients'] if x['kid'] == kid)
    epk = ub64(r['epk']); shared = priv.exchange(X25519PublicKey.from_public_bytes(epk))
    wk = HKDF(hashes.SHA256(), 32, epk + pub, INFO).derive(shared)
    ck = AESGCM(wk).decrypt(ub64(r['nonce']), ub64(r['wrapped']), kid.encode())
    return header, AESGCM(ck).decrypt(ub64(header['nonce']), blob[8 + h:], hb)

def cmd_add_key(text, *trips):
    pub = parse_key(text); kid = kid_of(pub); R = recipients()
    k = next((x for x in R['keys'] if x['kid'] == kid), None)
    if not k: k = {'kid': kid, 'pub': b64url(pub), 'fileIds': []}; R['keys'].append(k)
    for t in trips:
        if file_id(t) not in k['fileIds']: k['fileIds'].append(file_id(t))
    save(RECIP, R); print('key', kid, 'trips', list(trips))

def cmd_grant(kid, trip, revoke=False):
    R = recipients(); k = next(x for x in R['keys'] if x['kid'] == kid); f = file_id(trip)
    if revoke: k['fileIds'] = [x for x in k['fileIds'] if x != f]
    elif f not in k['fileIds']: k['fileIds'].append(f)
    save(RECIP, R); print(('revoked' if revoke else 'granted'), kid, trip)

def cmd_publish(*paths):
    R = recipients(); I = index()
    for p in paths:
        data = open(p, 'rb').read()
        trip = json.loads(zipfile.ZipFile(io.BytesIO(data)).read('trip.json'))
        assert trip.get('schemaVersion') == 1, 'not a schemaVersion 1 pack'
        fid = file_id(trip['id'])
        pubs = [ub64url(k['pub']) for k in R['keys'] if fid in k['fileIds']]
        if not pubs: print('SKIPPED', trip['id'], '- no key has access to this trip yet'); continue
        old = next((x for x in I['packs'] if x['fileId'] == fid), None)
        rev = (old['rev'] + 1) if old else 1
        blob = encrypt_pack(data, fid, rev, pubs)
        rel = f'p/{fid}.bin'; os.makedirs(os.path.join(FEED, 'p'), exist_ok=True)
        open(os.path.join(FEED, rel), 'wb').write(blob)
        entry = {'fileId': fid, 'file': rel, 'rev': rev, 'size': len(blob),
                 'sha256': hashlib.sha256(blob).hexdigest(), 'kids': [kid_of(x) for x in pubs]}
        I['packs'] = [x for x in I['packs'] if x['fileId'] != fid] + [entry]
        print('published', trip['id'], 'rev', rev, 'to', len(pubs), 'key(s)', len(blob), 'bytes')
    I['updatedAt'] = now(); save(os.path.join(FEED, 'index.json'), I)

def cmd_list():
    R = recipients(); I = index()
    for k in R['keys']: print('key', k['kid'], 'packs', k['fileIds'])
    for x in I['packs']: print('pack', x['fileId'], 'rev', x['rev'], 'size', x['size'], 'kids', len(x['kids']))

if __name__ == '__main__':
    a = sys.argv[1:]
    if not a: print(__doc__); sys.exit(1)
    {'add-key': cmd_add_key, 'grant': cmd_grant, 'revoke': lambda k, t: cmd_grant(k, t, True),
     'publish': cmd_publish, 'list': cmd_list}[a[0]](*a[1:])
