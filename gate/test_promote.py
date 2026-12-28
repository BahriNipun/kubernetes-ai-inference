import unittest

from gate.promote import SHA, update


class PromotionTests(unittest.TestCase):
    def setUp(self):
        prefix = "devacr.azurecr.io/inference/"
        self.weights = prefix + "weights@sha256:" + "a" * 64
        self.runtime = prefix + "runtime@sha256:" + "b" * 64
        self.release = (f"SOURCE_COMMIT=abc\nMODEL_SHA256={SHA}\n"
                        f"MODEL_IMAGE={self.weights}\nRUNTIME_IMAGE={self.runtime}\n")
        self.expected = (f"  image: {self.weights}\n  image: {self.runtime}\n"
                         f'    echo "{SHA}  /tmp/model.gguf" | sha256sum -c -\n')

    def test_promote_and_repeat(self):
        old = self.expected.replace("a" * 64, "0" * 64).replace("b" * 64, "1" * 64).replace(SHA, "2" * 64)
        for manifest in (old, self.expected):
            self.assertEqual(update(manifest, self.release, "devacr", "abc")[0], self.expected)

    def test_reject_unexpected_inputs(self):
        for artifact in (self.release.replace("abc", "def"), self.release.replace(SHA, "0" * 64),
                         self.release.replace("devacr", "other"), self.release.replace(self.weights, "latest"),
                         self.release + "SOURCE_COMMIT=abc\n", self.release.replace("weights", "runtime")):
            with self.subTest(artifact=artifact), self.assertRaises(ValueError):
                update(self.expected, artifact, "devacr", "abc")
        for manifest in ("", self.expected * 2, self.expected.replace("sha256sum", "other")):
            with self.assertRaises(ValueError):
                update(manifest, self.release, "devacr", "abc")
