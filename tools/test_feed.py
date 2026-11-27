"""Round-trip test: two phones, one trip each; wrong key and tampering are refused."""
import os, sys, json, shutil, tempfile, subprocess, zipfile, io
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import publish_feed as P
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
tmp = tempfile.mkdtemp(); os.makedirs(tmp + '/tools'); shutil.copy(P.__file__, tmp + '/tools/')
def run(*a): subprocess.run([sys.executable, tmp + '/tools/publish_feed.py', *a], check=True, capture_output=True)
pa, pb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
ka = 'pipilinos-key:v1:' + P.b64url(P.raw_pub(pa)); kb = 'pipilinos-key:v1:' + P.b64url(P.raw_pub(pb))
packs = sys.argv[1:]
trips = [json.loads(zipfile.ZipFile(p).read('trip.json'))['id'] for p in packs]
run('add-key', ka, *trips); run('add-key', kb, trips[0])
run('publish', *packs); run('publish', packs[0])
I = json.load(open(tmp + '/feed/index.json'))
for p, t in zip(packs, trips):
    e = next(x for x in I['packs'] if x['fileId'] == P.file_id(t))
    blob = open(tmp + '/feed/' + e['file'], 'rb').read()
    h, data = P.decrypt_pack(blob, pa); assert data == open(p, 'rb').read(), 'A cannot open ' + t
    if t == trips[0]:
        assert e['rev'] == 2; h, d2 = P.decrypt_pack(blob, pb); assert d2 == data
    else:
        try: P.decrypt_pack(blob, pb); raise SystemExit('B opened a trip it is not on!')
        except StopIteration: pass
    bad = bytearray(blob); bad[-5] ^= 1
    try: P.decrypt_pack(bytes(bad), pa); raise SystemExit('tampered pack accepted!')
    except Exception as ex:
        if isinstance(ex, SystemExit): raise
public = open(tmp + '/feed/index.json').read() + open(tmp + '/recipients.json').read()
for word in ['belgium', 'european', 'Gulpen', 'David', 'Christmas']: assert word.lower() not in public.lower(), word
print('feed test OK:', [ (t, next(x['rev'] for x in I['packs'] if x['fileId']==P.file_id(t))) for t in trips])
