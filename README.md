# ring-fts-ref

[![test](https://github.com/ohohoreilly/ring-fts-ref/actions/workflows/test.yml/badge.svg)](https://github.com/ohohoreilly/ring-fts-ref/actions/workflows/test.yml)

Small reference implementation (Python 3, `hashlib` only, ~250 lines) of the **bottom-key
few-time signature** of Bram Cohen's layered-ring hash-signature paper (`paper/ring-fts.tex` in
https://github.com/bramcohen/layered-ring-hash-signatures): the ring of
`D+1` layers of `m` nodes plus the top Merkle tree. The hypertree above it is out of scope.
Readability over speed.

    keygen(P, seed) -> (sk, pk)        pk = (P, public seed, top-tree root)
    sign(sk, msg, randomizer16) -> bytes
    verify(pk, msg, sig) -> bool

Run the tests (about 3 s):

    python3 -B -m unittest discover -s tests

The forgery cross-check imports `ring.py` from the analysis repo,
https://github.com/bramcohen/layered-ring-hash-signatures, cloned next to this one (or set
`RING_ANALYSIS_DIR`).  It is skipped if that is not found.

## Test vectors

`vectors/kat.json` holds known-answer vectors for `TINY` and `ONE_X`: seed, message,
randomizer, public key (`pub_seed`, `root`) and the expected signature. Signing is
deterministic given the randomizer, so another implementation of the same choices (below)
should reproduce them byte for byte. `tests/test_vectors.py` checks them; regenerate with
`python3 -B tools/make_vectors.py > vectors/kat.json`.

## Parameter sets

| name | m | D | c | g | E | shared | N | notes |
|---|---|---|---|---|---|---|---|---|
| `ONE_X` | 1019 | 44 | 6 | 5 | 12 | yes | 1190 | paper's 1x set, X_i = 2^-i mod m |
| `TINY` | 11 | 3 | 2 | 2 | 2 | yes | 3 | tests; 792 targets |

Tests also use m=5 sets (shared and per-edge chains, 360 targets). `shared=False` (one chain per
parent-child edge) is supported because `ring.py` models it.

## Measured vs paper formulas

| quantity | paper / ring.py | measured (ONE_X) | measured (TINY) |
|---|---|---|---|
| signature body | 4+16(k+D+1) = 884 B | 884 B | 132 B |
| wire signature | - | 900 B (+16 B randomizer, see below) | 148 B |
| sign hashes (excl. encoder) | `build_cost` = 323,022 | 323,034 | 159 (formula 153 + 6) |
| verify hashes | `sv` = 2+(D+1)E/g+D(c+1)+1+k = 429 | 428 | 19 (formula 20) |

Both differences are explained, not fudged:

* **Sign +12 (ONE_X)**: `build_cost`'s top-tree term `m-1` counts a perfect tree. Padding a
  tree of m=1019 leaves to 1024 leaves needs sum(ceil(m/2^l)) = 1020 real hashes (+2), and I
  also compute k=10 public all-padding constants (+10). The test asserts
  `hashes == build_cost + (sum ceil(m/2^l) - (m-1)) + k` exactly, so everything else in
  `build_cost` (m(c+2) + D m (c+1), i.e. no chain at layer 0, a doubled chain at the bottom) is
  confirmed. Encoder hashes are extra: one SHA call per attempt (19 bytes needed), expected
  <= 2 attempts.
* **Verify -1**: I count 1 encoder call + 1 (bottom node H0) + (D+1)E/g chain finishing +
  D(c+1) (own chain + node hash per layer) + k = 2 + (D+1)E/g + D(c+1) + k. The paper formula
  (`ring-fts.tex` "Size and cost", `ring_opt.py:103`) has an extra `+1` that I cannot place;
  it may be a message-hash or hypertree-leaf call outside the bottom key. Unresolved.

## Message encoding

`SHA-256(b'msg' || pub_seed || root || randomizer || counter || msg || block)` is expanded to
`B = total.bit_length()` bits, where `total = m * 2^D * N^((D+1)/g)`. If the value is >= `total`
the counter is incremented (reject-and-retry, acceptance probability in (1/2, 1], so exactly
uniform). The value is split by `divmod` into start node, D branch bits, and `(D+1)/g` ranks in
`[0, N)`, each unranked to a fixed-sum composition (`unrank`/`rank`, same lexicographic order as
`ring.py:_codeword`). Tests round-trip all N codewords (1190 for ONE_X).

## Forgery cross-check (tests/test_ringfts.py, `ForgeryCrossCheck`)

For random histories of q = 1..8 real signatures on three tiny sets, the test computes the
forward closure of the actually revealed hash values (using the real hash functions), tries to
assemble and `verify_core`-check a signature for **every** target, and requires the number of
successfully forged targets to equal `Ring.covered(history)` from `ring.py`. They agree in
every trial (shared with and without wrap-around, per-edge chains), so there is no discrepancy
between the implementation and the analysis model on these cases. (Only the count is compared,
plus every forged target really verifies; a coincidental count match with different sets is
not excluded, but is unlikely over this many trials.)

## Choices not fixed by the paper

1. Hash: SHA-256 truncated to 16 bytes, `SHA256(pub_seed || adr || data)[:16]`; adr = five
   big-endian uint32 `(role, layer, node, side, step)`. Roles: SK, secret chain, bottom node,
   chain, ring node, top tree, padding. Shared chains use side=2 and the child's node index.
2. PRF `F_K(j)`: `SHA256(sk_seed || adr)[:16]`. `sk_seed` and `pub_seed` come from SHA-256 of
   `seed` with a tag.
3. The paper's address includes the bottom-key address; omitted (single key). Mix it into
   `pub_seed` when embedding.
4. Top tree padding: padding leaves and all-padding subtrees are per-level constants
   `H(PAD, level)` (not hashed upward); nodes with a real descendant use `H(TOP, level, idx, L, R)`.
5. Encoding: hash input includes the public root; whole-product rejection (not per field);
   field order j0, bits (bit i = layer i), blocks top to bottom; layer 0..g-1 form block 0.
6. Counter is 4 bytes big-endian, retried from 0.
7. **Randomizer**: the bottom-key layout in the paper is "4-byte counter + k+D+1 values"; the
   randomizer is carried with the hypertree (the paper's size table counts "hypertree and
   randomizer" together). Here, with no hypertree, `sign` prepends a 16-byte randomizer to the
   paper-format body.
8. The paper's 32-bit retry value (threshold tau) and the h-bit bottom-key address are
   hypertree-level and not implemented.
9. Chain address for step t -> t+1 includes t; verifier finishing from position c-e uses steps c-e..c-1.
10. Parameter check requires only odd m (paper wants prime m with 2 primitive; m=5, 11 qualify).

## Ambiguities / observations about the paper

* Verify cost off by one, and top-tree hashing m-1 vs 1020 (above); `ring.py:build_cost`
  (`ring.py:54-57`) shares the m-1 term with the `build` line at `ring_opt.py:100`.
* "The counter is retried until ... the remaining fields are in range" does not say whether
  ranges are checked per field or on the product; per-field checks would also be unbiased
  but need more bits per attempt; whole-product keeps it to about two attempts at most.
* Layer 0 nodes need no chain and the bottom layer needs two chains (secret chain and node
  chain); the paper's formula agrees, its prose ("every node value carries one chain") does not
  say so.

## Same-message mauling (strong unforgeability)

Can a third party who sees one signature on `msg` make a *different* valid signature on the same
`msg`?  The verifier accepts any counter that passes, not only the signer's first, so the third
party can grind counters.  Each counter gives a fresh uniform target, and the third party can
only open it if the signature it holds covers that target.

`test_same_message_mauling` checks this on `TINY`.  One signature covers exactly one target, its
own: fixed-sum depth blocks are incomparable and every route is distinct.  So the only mauled
signatures are other counters that land on the very same encoding (2 of 1,842 counters there,
against 792 targets).

At full size that is a collision on the whole target space.  For `ONE_X` one signature covers
2^-145.9 of it (the coverage count at q=1, matching the paper's "145.9 bits on first use"), and
the retry rule adds 15.4 bits, so mauling a key's first signature costs about 2^161 hashes.  With
more signatures on the key, mauling is just forgery and has the paper's bound.  A different
randomizer is the same thing.  Signatures are noncanonical for the signer (randomizer and counter
are free), but not for anyone else.

