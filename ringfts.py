"""Reference implementation of the bottom-key few-time signature of the layered-ring paper
(ring + top Merkle tree; no hypertree above).  Python 3, hashlib only.  Readability over speed.

API:  keygen(P, seed) -> (sk, pk);  sign(sk, msg, randomizer) -> bytes;  verify(pk, msg, sig) -> bool
"""
import hashlib
import struct
from dataclasses import dataclass

NB = 16  # hash value size n, bytes
SK, SECCH, BOT, CH, NODE, TOP, PAD = range(7)  # address roles


@dataclass(frozen=True)
class Params:
    m: int
    D: int
    c: int
    g: int
    E: int
    shared: bool = True

    def __post_init__(self):
        assert self.m % 2 == 1 and (self.D + 1) % self.g == 0 and 0 <= self.E <= self.g * self.c
        cnt = [[0] * (self.E + 1) for _ in range(self.g + 1)]   # cnt[r][s]: r depths in 0..c summing to s
        cnt[0][0] = 1
        for r in range(1, self.g + 1):
            for s in range(self.E + 1):
                cnt[r][s] = sum(cnt[r - 1][s - e] for e in range(min(self.c, s) + 1))
        object.__setattr__(self, 'cnt', cnt)

    @property
    def k(self): return (self.m - 1).bit_length()
    @property
    def ng(self): return (self.D + 1) // self.g
    @property
    def N(self): return self.cnt[self.g][self.E]
    @property
    def X(self): return [pow((self.m + 1) // 2, i, self.m) for i in range(self.D)]   # 2^-i mod m
    @property
    def total(self): return self.m * (1 << self.D) * self.N ** self.ng
    @property
    def sig_size(self): return 4 + NB * (self.k + self.D + 1)


ONE_X = Params(m=1019, D=44, c=6, g=5, E=12)   # paper's 1x set (N = 1190)
TINY = Params(m=11, D=3, c=2, g=2, E=2)         # fast tests (N = 3)


# ---- fixed-sum compositions: exact rank / unrank (lexicographic) -------------------------
def unrank(P, x):
    """Integer 0 <= x < N -> depth vector (e_1..e_g) in {0..c}^g with sum E."""
    assert 0 <= x < P.N
    out, s = [], P.E
    for r in range(P.g, 0, -1):
        for e in range(min(P.c, s) + 1):
            w = P.cnt[r - 1][s - e]
            if x < w:
                break
            x -= w
        out.append(e)
        s -= e
    return out


def rank(P, word):
    x, s = 0, P.E
    for r, e in zip(range(P.g, 0, -1), word):
        x += sum(P.cnt[r - 1][s - f] for f in range(e))
        s -= e
    return x


# ---- tweakable hashing --------------------------------------------------------------------
class Hasher:
    """SHA-256 truncated to 16 bytes, keyed by public seed + a 5-word address.  Counts calls."""
    def __init__(self, pub_seed):
        self.ps, self.calls = pub_seed, 0

    def T(self, adr, *data):
        self.calls += 1
        return hashlib.sha256(self.ps + struct.pack('>5I', *adr) + b''.join(data)).digest()[:NB]

    def prf(self, sk_seed, adr):
        self.calls += 1
        return hashlib.sha256(sk_seed + struct.pack('>5I', *adr)).digest()[:NB]

    def stream(self, P, root, rand, counter, msg):
        """Digest expanded to the bits the encoding needs; one SHA call per 32 bytes."""
        nbytes = (P.total.bit_length() + 7) // 8
        out = b''
        for blk in range((nbytes + 31) // 32):
            self.calls += 1
            out += hashlib.sha256(b'msg' + self.ps + root + rand + struct.pack('>2I', counter, blk) + msg).digest()
        return int.from_bytes(out[:nbytes], 'big') & ((1 << P.total.bit_length()) - 1)


def encode(P, H, root, rand, counter, msg):
    """-> (j0, bits, depths) or None if the digest is out of range (caller bumps the counter)."""
    v = H.stream(P, root, rand, counter, msg)
    if v >= P.total:                      # reject-and-retry: exactly uniform on [0, total)
        return None
    v, j0 = divmod(v, P.m)
    v, b = divmod(v, 1 << P.D)
    deps = []
    for _ in range(P.ng):
        v, x = divmod(v, P.N)
        deps += unrank(P, x)
    return j0, [(b >> i) & 1 for i in range(P.D)], deps


def route(P, j0, bits):
    path = [j0]
    for i in range(P.D):
        path.append((path[-1] + bits[i] * P.X[i]) % P.m)
    return path


# ---- structure addressing -----------------------------------------------------------------
def chain_adr(P, i, parent, side, t):
    """Address of chain step t -> t+1 for the chain feeding layer i from child (i+1, parent+side*X_i)."""
    if P.shared:
        return (CH, i + 1, (parent + side * P.X[i]) % P.m, 2, t)
    return (CH, i, parent, side, t)


def run_chain(P, H, i, parent, side, start, frm=0):
    """Apply steps frm..c-1 to `start` (the value at position frm); return the value at position c."""
    v = start
    for t in range(frm, P.c):
        v = H.T(chain_adr(P, i, parent, side, t), v)
    return v


def node_hash(P, H, i, j, left, right):
    return H.T((NODE, i, j, 0, 0), left, right)


def top_hash(H, l, idx, left, right):
    return H.T((TOP, l, idx, 0, 0), left, right)


def build(P, H, sk_seed):
    """Regenerate the whole structure.  Returns (chains, top) where chains[(i,parent,side)] or
    chains[('s',layer,node)] is the list of c+1 chain values and top[l] the Merkle level l."""
    m, D, c, X = P.m, P.D, P.c, P.X
    chains = {}

    def chain_of(i, parent, side, v):
        vals = [v]
        for t in range(c):
            vals.append(H.T(chain_adr(P, i, parent, side, t), vals[-1]))
        return vals

    def cend(i, j, side, v_child):               # chain end of the child for edge (i, j, side)
        if P.shared:
            key = ('s', i + 1, (j + side * X[i]) % m)
            if key not in chains:
                chains[key] = chain_of(i, j, side, v_child)
        else:
            key = (i, j, side)
            chains[key] = chain_of(i, j, side, v_child)
        return chains[key][c]

    v = []
    for j in range(m):                               # bottom layer D
        a = [H.prf(sk_seed, (SK, j, 0, 0, 0))]
        for t in range(c):
            a.append(H.T((SECCH, j, t, 0, 0), a[-1]))
        chains[('sec', j)] = a
        v.append(H.T((BOT, j, 0, 0, 0), a[c]))
    for i in range(D - 1, -1, -1):                   # layers D-1 .. 0
        v = [node_hash(P, H, i, j, cend(i, j, 0, v[j]), cend(i, j, 1, v[(j + X[i]) % m])) for j in range(m)]
    k = P.k
    z = [H.T((PAD, l, 0, 0, 0)) for l in range(k)] + [None]   # all-padding subtrees: public constants
    top = [v + [z[0]] * ((1 << k) - m)]                 # level l has 2^(k-l) entries; padding = constants
    for l in range(1, k + 1):
        prev, size = top[-1], 1 << (k - l)
        real = -(-m // (1 << l))                       # entries with at least one real leaf below
        top.append([top_hash(H, l, idx, prev[2 * idx], prev[2 * idx + 1]) if idx < real else
                    (z[l] if l < k else None) for idx in range(size)])
    return chains, top


def keygen(P, seed):
    sk_seed = hashlib.sha256(b'sk' + seed).digest()[:NB]
    pub_seed = hashlib.sha256(b'pub' + seed).digest()[:NB]
    _, top = build(P, Hasher(pub_seed), sk_seed)
    pk = (P, pub_seed, top[-1][0])
    return (P, sk_seed, pk), pk


def sign(sk, msg, randomizer):
    """randomizer: 16 bytes of signer randomness, sent in the clear in front of the paper-format body.
    Rebuilds the whole structure, like the paper."""
    P, sk_seed, (_, pub_seed, root) = sk
    assert len(randomizer) == NB
    H = Hasher(pub_seed)
    chains, top = build(P, H, sk_seed)
    sk_hashcalls = H.calls
    counter = 0
    while (enc := encode(P, H, root, randomizer, counter, msg)) is None:
        counter += 1
    j0, bits, deps = enc
    path = route(P, j0, bits)
    parts = [(top[l][(j0 >> l) ^ 1]) for l in range(P.k)]
    for i in range(P.D):
        sib = (path[i], 1 - bits[i])                 # the child the route does not take
        key = ('s', i + 1, (path[i] + sib[1] * P.X[i]) % P.m) if P.shared else (i, *sib)
        parts.append(chains[key][P.c - deps[i]])
    parts.append(chains[('sec', path[P.D])][P.c - deps[P.D]])
    sign.last_calls = (sk_hashcalls, H.calls - sk_hashcalls)
    return randomizer + struct.pack('>I', counter) + b''.join(parts)


def verify_core(P, H, root, enc, parts):
    """parts = k top siblings + D sibling chain values + bottom secret value (lists of bytes)."""
    j0, bits, deps = enc
    path = route(P, j0, bits)
    top, sibs, a = parts[:P.k], parts[P.k:P.k + P.D], parts[-1]
    for t in range(P.c - deps[P.D], P.c):             # finish the secret chain, then the bottom node
        a = H.T((SECCH, path[P.D], t, 0, 0), a)
    v = H.T((BOT, path[P.D], 0, 0, 0), a)
    for i in range(P.D - 1, -1, -1):
        b = bits[i]
        own = run_chain(P, H, i, path[i], b, v)       # full chain of the child the route takes
        sib = run_chain(P, H, i, path[i], 1 - b, sibs[i], P.c - deps[i])
        v = node_hash(P, H, i, path[i], *((own, sib) if b == 0 else (sib, own)))
    idx = j0
    for l in range(P.k):
        sb = top[l]
        v = top_hash(H, l + 1, idx >> 1, *((v, sb) if idx % 2 == 0 else (sb, v)))
        idx >>= 1
    return v == root


def verify(pk, msg, sig, calls=None):
    """sig = randomizer (16 B) + paper-format body (counter + k + D + 1 values)."""
    P, pub_seed, root = pk
    if len(sig) != NB + P.sig_size:
        return False
    H = Hasher(pub_seed)
    rand, body = sig[:NB], sig[NB:]
    enc = encode(P, H, root, rand, struct.unpack('>I', body[:4])[0], msg)
    ok = enc is not None
    if ok:
        vals = [body[4 + NB * x:4 + NB * (x + 1)] for x in range(P.k + P.D + 1)]
        ok = verify_core(P, H, root, enc, vals)
    if calls is not None:
        calls.append(H.calls)
    return ok
