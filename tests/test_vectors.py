import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import ringfts as R

KAT = os.path.join(os.path.dirname(__file__), '..', 'vectors', 'kat.json')


class KnownAnswers(unittest.TestCase):
    def test_kat(self):
        for v in json.load(open(KAT)):
            P = getattr(R, v['params'])
            sk, pk = R.keygen(P, bytes.fromhex(v['seed']))
            self.assertEqual(pk[1].hex(), v['pub_seed'])
            self.assertEqual(pk[2].hex(), v['root'])
            msg, sig = bytes.fromhex(v['msg']), bytes.fromhex(v['sig'])
            self.assertEqual(R.sign(sk, msg, bytes.fromhex(v['randomizer'])).hex(), v['sig'])
            self.assertTrue(R.verify(pk, msg, sig))
            bad = bytearray(sig); bad[-1] ^= 1
            self.assertFalse(R.verify(pk, msg, bytes(bad)))
            self.assertFalse(R.verify(pk, msg + b'x', sig))


if __name__ == '__main__':
    unittest.main()
