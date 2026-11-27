import unittest
from fastapi.testclient import TestClient
from app import app

class Reader(unittest.TestCase):
    def test_register_form(self):
        r=TestClient(app).get('/register')
        self.assertEqual(r.status_code,200)
        self.assertIn('csrf',r.cookies)
        self.assertIn('AI Engineering',r.text)

if __name__=='__main__': unittest.main()
