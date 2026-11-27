import runpy
import unittest

class Labs(unittest.TestCase):
    def test_ml(self):
        self.assertGreater(runpy.run_path('labs/01_machine_learning.py')['run'](),.8)
    def test_retrieval(self):
        self.assertEqual(runpy.run_path('labs/02_rag_retrieval.py')['retrieve']('vector',['vector search','neural network']),'vector search')

if __name__=='__main__': unittest.main()
