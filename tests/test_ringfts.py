import itertools, os, random, struct, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import ringfts as R

ANALYSIS = os.environ.get('RING_ANALYSIS_DIR', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'layered-ring-hash-signatures'))
sys.dont_write_bytecode = True
sys.path.insert(1, ANALYSIS)
try:
    import ring as analysis       # the paper's analysis code (read-only use)
except ImportError:
    analysis = None
SMALL = R.Params(m=5, D=3, c=2, g=2, E=2)


class Codewords(unittest.TestCase):
    def test_rank_unrank_all(self):
        for P in (R.ONE_X, R.TINY, R.Params(7, 5, 3, 3, 4)):
            words = [w for w in itertools.product(range(P.c + 1), repeat=P.g) if sum(w) == P.E]
            self.assertEqual(P.N, len(words))
            seen = set()
            for x in range(P.N):
                w = R.unrank(P, x)
                self.assertEqual(R.rank(P, w), x)
                self.assertEqual(sum(w), P.E)
                seen.add(tuple(w))
            self.assertEqual(seen, set(words))
        self.assertEqual(R.ONE_X.N, 1190)

    def test_encode_uniform_and_in_range(self):
        P = R.TINY
        H = R.Hasher(b'p' * 16)
        retries = 0
        for n in range(300):
            c, enc = 0, None
            while enc is None:
                enc = R.encode(P, H, b'r' * 16, n.to_bytes(16, 'big'), c, b'm'); retries += c; c += 1
            j0, bits, deps = enc
            self.assertTrue(0 <= j0 < P.m and len(bits) == P.D and len(deps) == P.D + 1)
            for b in range(P.ng):
                self.assertEqual(sum(deps[b * P.g:(b + 1) * P.g]), P.E)


class Signing(unittest.TestCase):
    def test_roundtrip_and_size_and_cost(self):
        for P in (R.TINY, R.ONE_X):
            sk, pk = R.keygen(P, b'seed')
            sig = R.sign(sk, b'hello', b'\x07' * 16)
            self.assertEqual(len(sig) - 16, 4 + 16 * (P.k + P.D + 1))
            calls = []
            self.assertTrue(R.verify(pk, b'hello', sig, calls))
            sv = 2 + P.ng * P.E + P.D * (P.c + 1) + 1 + P.k     # ring_opt.py:103
            print(f'\n{P.m=} verify calls {calls[0]} (paper formula {sv}); sign build+encode {R.sign.last_calls}',
                  end=' ')
            self.assertEqual(calls[0], sv - 1)                    # documented off-by-one, see README
            build = P.m * (P.c + 2) + P.D * P.m * ((P.c if P.shared else 2 * P.c) + 1) + (P.m - 1)
            hashes = R.sign.last_calls[0]
            # top tree has sum(ceil(m/2^l)) hashes instead of m-1, plus k pad constants
            extra = sum(-(-P.m // (1 << l)) for l in range(1, P.k + 1)) - (P.m - 1) + P.k
            self.assertEqual(hashes, build + extra)

    def test_tamper(self):
        for P in (R.TINY,):
            sk, pk = R.keygen(P, b'seed')
            sig = R.sign(sk, b'hello', b'\x01' * 16)
            self.assertFalse(R.verify(pk, b'hellp', sig))
            self.assertFalse(R.verify(pk, b'hello', sig[:-1]))
            for pos in range(len(sig)):
                bad = bytearray(sig); bad[pos] ^= 1
                self.assertFalse(R.verify(pk, b'hello', bytes(bad)), pos)
            sk2, pk2 = R.keygen(P, b'other')
            self.assertFalse(R.verify(pk2, b'hello', sig))

    def test_nonshared(self):
        P = R.Params(m=11, D=3, c=2, g=2, E=2, shared=False)
        sk, pk = R.keygen(P, b's')
        self.assertTrue(R.verify(pk, b'x', R.sign(sk, b'x', bytes(16))))
        extra = sum(-(-P.m // (1 << l)) for l in range(1, P.k + 1)) - (P.m - 1) + P.k
        self.assertEqual(R.sign.last_calls[0], P.m * (P.c + 2) + P.D * P.m * (2 * P.c + 1) + (P.m - 1) + extra)


# ---- forgery cross-check against the analysis code's covered() ---------------------------
def revealed(P, enc, sig):
    """Values a signature discloses, keyed by structure position (independent of the signer)."""
    j0, bits, deps = enc
    path = R.route(P, j0, bits)
    vals = [sig[16 + 4 + 16 * x:16 + 4 + 16 * (x + 1)] for x in range(P.k + P.D + 1)]
    K = {}
    for l in range(P.k):
        K[('top', l, (j0 >> l) ^ 1)] = vals[l]
    for i in range(P.D):
        K[(R.chain_adr(P, i, path[i], 1 - bits[i], 0), P.c - deps[i])] = vals[P.k + i]
    K[('sec', path[P.D], P.c - deps[P.D])] = vals[-1]
    return K


def forge_closure(P, H, K, enc_known):
    """Forward closure.  Chain positions are keyed by (address-of-step-0, position); 'node'/'top'/'sec' as named."""
    m, D, c, X, k = P.m, P.D, P.c, P.X, P.k
    K = dict(K)
    changed = True
    while changed:
        changed = False

        def put(key, val):
            nonlocal changed
            if key not in K:
                K[key] = val; changed = True
        for j in range(m):                              # secret chain and bottom node
            for t in range(c):
                if ('sec', j, t) in K:
                    put(('sec', j, t + 1), H.T((R.SECCH, j, t, 0, 0), K[('sec', j, t)]))
            if ('sec', j, c) in K:
                put(('node', D, j), H.T((R.BOT, j, 0, 0, 0), K[('sec', j, c)]))
        for i in range(D):                              # chains of both children of every parent, then the node
            for j in range(m):
                ends = []
                for side in (0, 1):
                    a0 = R.chain_adr(P, i, j, side, 0)
                    child = (j + side * X[i]) % m
                    if ('node', i + 1, child) in K:
                        put((a0, 0), K[('node', i + 1, child)])
                    for t in range(c):
                        if (a0, t) in K:
                            put((a0, t + 1), H.T(R.chain_adr(P, i, j, side, t), K[(a0, t)]))
                    ends.append(K.get((a0, c)))
                if ends[0] is not None and ends[1] is not None:
                    put(('node', i, j), R.node_hash(P, H, i, j, *ends))
        for j in range(m):
            if ('node', 0, j) in K:
                put(('top', 0, j), K[('node', 0, j)])
        for l in range(k):
            for idx in range(0, -(-m // (1 << l)) + 1, 2):
                a, b = K.get(('top', l, idx)), K.get(('top', l, idx + 1))
                if a is not None and b is not None:
                    put(('top', l + 1, idx >> 1), R.top_hash(H, l + 1, idx >> 1, a, b))
    return K


def try_forge(P, H, root, K, enc, pads):
    j0, bits, deps = enc
    path = R.route(P, j0, bits)
    parts = []
    for l in range(P.k):
        v = K.get(('top', l, (j0 >> l) ^ 1)) or pads.get((l, (j0 >> l) ^ 1))
        if v is None: return False
        parts.append(v)
    for i in range(P.D):
        v = K.get((R.chain_adr(P, i, path[i], 1 - bits[i], 0), P.c - deps[i]))
        if v is None: return False
        parts.append(v)
    v = K.get(('sec', path[P.D], P.c - deps[P.D]))
    if v is None: return False
    return R.verify_core(P, H, root, enc, parts + [v])


@unittest.skipIf(analysis is None, 'analysis code not found (set RING_ANALYSIS_DIR)')
class ForgeryCrossCheck(unittest.TestCase):
    def run_one(self, P, qs, trials, seed):
        rng = random.Random(seed)
        sk, pk = R.keygen(P, b'forge%d' % seed)
        _, pub_seed, root = pk
        ring = analysis.Ring(P.m, P.D, P.c, P.g, P.E, shared=P.shared)
        self.assertEqual((ring.N, ring.total, ring.X), (P.N, P.total, P.X))
        words = [w for w in itertools.product(range(P.c + 1), repeat=P.g) if sum(w) == P.E]
        targets = [(j0, list(bits), [e for w in ws for e in w])
                   for j0 in range(P.m) for bits in itertools.product((0, 1), repeat=P.D)
                   for ws in itertools.product(words, repeat=P.ng)]
        # the forger knows the public padding constants
        pads = {}
        for l in range(P.k):
            zl = R.Hasher(pub_seed).T((R.PAD, l, 0, 0, 0))
            for idx in range(-(-P.m // (1 << l)), 1 << (P.k - l)):
                pads[(l, idx)] = zl
        saw_cov = saw_unc = 0
        self.stats = []
        for _ in range(trials):
            q = rng.choice(qs)
            K, hist = {}, []
            for n in range(q):
                msg = rng.randbytes(8)
                sig = R.sign(sk, msg, rng.randbytes(16))
                H = R.Hasher(pub_seed)
                ctr = struct.unpack('>I', sig[16:20])[0]
                enc = R.encode(P, H, root, sig[:16], ctr, msg)
                self.assertTrue(R.verify(pk, msg, sig))
                K.update(revealed(P, enc, sig))
                hist.append((R.route(P, enc[0], enc[1]), enc[1], enc[2]))
            H = R.Hasher(pub_seed)
            for key, v in list(pads.items()):
                K[('top', *key)] = v
            Kc = forge_closure(P, H, K, None)
            forged = sum(try_forge(P, H, root, Kc, t, {}) for t in targets)
            self.assertEqual(forged, ring.covered(hist), (q, seed))
            self.stats.append((q, forged))
            saw_cov += forged >= 1; saw_unc += forged < len(targets)
        self.assertTrue(saw_cov and saw_unc)
        print(f'\n{P} {len(targets)} targets; (q, forgeable) e.g. {self.stats[:8]}; max {max(f for _, f in self.stats)}', end=' ')

    def test_shared_tiny(self):
        self.run_one(SMALL, (1, 2, 3, 5, 8), 25, 1)

    def test_nonshared_tiny(self):
        self.run_one(R.Params(5, 3, 2, 2, 2, shared=False), (1, 2, 3, 5, 8), 15, 2)

    def test_shared_m11(self):
        self.run_one(R.TINY, (1, 3, 6), 6, 3)

    def test_same_message_mauling(self):
        """A third party holding one signature on msg grinds the counter for the same msg and
        randomizer.  Each other counter gives a fresh uniform target, and the signatures it can
        assemble are exactly the targets that the one signature covers: mauling is forgery at q=1."""
        P = R.TINY
        rng = random.Random(4)
        sk, pk = R.keygen(P, b'maul')
        _, pub_seed, root = pk
        ring = analysis.Ring(P.m, P.D, P.c, P.g, P.E, shared=P.shared)
        words = [w for w in itertools.product(range(P.c + 1), repeat=P.g) if sum(w) == P.E]
        targets = [(j0, list(bits), [e for w in ws for e in w])
                   for j0 in range(P.m) for bits in itertools.product((0, 1), repeat=P.D)
                   for ws in itertools.product(words, repeat=P.ng)]
        mauled = tried = 0
        for _ in range(6):
            msg, rand = rng.randbytes(8), rng.randbytes(16)
            sig = R.sign(sk, msg, rand)
            H = R.Hasher(pub_seed)
            ctr0 = struct.unpack('>I', sig[16:20])[0]
            enc0 = R.encode(P, H, root, rand, ctr0, msg)
            K = revealed(P, enc0, sig)
            for l in range(P.k):
                for idx in range(-(-P.m // (1 << l)), 1 << (P.k - l)):
                    K[('top', l, idx)] = H.T((R.PAD, l, 0, 0, 0))
            Kc = forge_closure(P, H, K, None)
            forgeable = {(t[0], tuple(t[1]), tuple(t[2])) for t in targets if try_forge(P, H, root, Kc, t, {})}
            self.assertEqual(len(forgeable), ring.covered([(R.route(P, enc0[0], enc0[1]), enc0[1], enc0[2])]))
            for ctr in range(400):
                enc = R.encode(P, H, root, rand, ctr, msg)
                if enc is None or ctr == ctr0:
                    continue
                tried += 1
                ok = try_forge(P, H, root, Kc, enc, {})
                self.assertEqual(ok, (enc[0], tuple(enc[1]), tuple(enc[2])) in forgeable)
                mauled += ok
        print(f'\nsame-message mauling on {P}: {mauled}/{tried} other counters gave a valid signature', end=' ')
        # one signature covers only its own target (fixed-sum depths are incomparable), so the
        # mauled signatures are other counters that land on the very same encoding
        self.assertGreater(mauled, 0)

if __name__ == '__main__':
    unittest.main()
