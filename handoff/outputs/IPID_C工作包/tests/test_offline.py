"""Synthetic software checks only. These are not network experiment results."""
import pathlib
import sys
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'scripts'))
from analyze import ipid_summary, trial_summary, wilson
from connection_probe import classify


class OfflineChecks(unittest.TestCase):
    def test_wrap_and_fragments(self):
        rows = []
        for i, identifier in enumerate([65535, 0, 1]):
            rows.append(dict(src='10.77.0.1', dst='10.77.0.2', proto='17', df='0', mf='0',
                             frag_offset='0', udp_sport='1', udp_dport='2', timestamp=str(i), ipid=str(identifier)))
        rows.append(dict(rows[0], mf='1', ipid='99'))
        result = ipid_summary(rows)
        self.assertEqual(result['excluded_fragment_packets'], 1)
        self.assertEqual(result['groups'][0]['delta_plus1_ratio'], 1)

    def test_unknown_not_deleted(self):
        rows = []
        for truth, prediction in [('present','present'), ('absent','absent'), ('present','unknown'), ('absent','unknown')]:
            rows.append(dict(run_id='synthetic',condition='synthetic',truth=truth,prediction=prediction,elapsed_ms='1',probes_sent='2'))
        g = trial_summary(rows)['groups'][0]
        self.assertEqual(g['accuracy_resolved'], 1)
        self.assertEqual(g['correct_per_all_trials'], .5)
        self.assertEqual(g['recall_per_all_positive'], .5)

    def test_sparse_and_wilson(self):
        self.assertIsNone(wilson(0,0))
        self.assertLess(wilson(10,10)[0], 1)
        self.assertGreater(wilson(0,10)[1], 0)

    def test_detector_requires_majority(self):
        self.assertEqual(classify([1,1,1,5,None],4),'present')
        self.assertEqual(classify([5,5,5,1,None],4),'absent')
        self.assertEqual(classify([1,1,5,5,None],4),'unknown')
        self.assertEqual(classify([1,1,1,1,1],4,zero=True),'unknown')


if __name__ == '__main__':
    unittest.main()
