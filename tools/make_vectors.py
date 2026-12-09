"""Regenerate vectors/kat.json: python3 -B tools/make_vectors.py > vectors/kat.json"""
import hashlib, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import ringfts as R

SETS = {'TINY': R.TINY, 'ONE_X': R.ONE_X}
out = []
for name, P in SETS.items():
    for n in range(2):
        seed = hashlib.sha256(b'ring-fts-ref kat seed %d' % n).digest()
        msg = b'ring-fts-ref kat message %d' % n
        rand = hashlib.sha256(b'ring-fts-ref kat randomizer %d' % n).digest()[:R.NB]
        sk, pk = R.keygen(P, seed)
        sig = R.sign(sk, msg, rand)
        assert R.verify(pk, msg, sig)
        out.append({'params': name, 'seed': seed.hex(), 'msg': msg.hex(), 'randomizer': rand.hex(),
                    'pub_seed': pk[1].hex(), 'root': pk[2].hex(), 'sig': sig.hex()})
json.dump(out, sys.stdout, indent=1)
print()
