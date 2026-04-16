import os
import io
import json
import unittest
from backend.app import create_app
from backend.config import Config
from backend.models import db, User, LogFile, Threat

class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False

class APITestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app(TestConfig)
        cls.client = cls.app.test_client()
        
        with cls.app.app_context():
            db.create_all()
            # Create a test user ONCE
            u = User(username='testadmin', email='test@test.com', role='admin')
            u.set_password('testpass')
            db.session.add(u)
            db.session.commit()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.session.remove()
            db.drop_all()

    def login(self):
        res = self.client.post('/api/auth/login', json={
            'username': 'testadmin',
            'password': 'testpass'
        })
        return res

    def test_1_auth_endpoints(self):
        print("\nTesting: Auth Endpoints...")
        # Test Login
        res = self.login()
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data['success'])
        
        # Test Me
        res = self.client.get('/api/auth/me')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(json.loads(res.data)['data']['username'], 'testadmin')

        # Test valid Register (should fail without permissions or if exists)
        # Note: We just test logout
        res = self.client.post('/api/auth/logout')
        self.assertEqual(res.status_code, 200)

        # Test unauthorized Me
        res = self.client.get('/api/auth/me')
        self.assertEqual(res.status_code, 401)

    def test_2_logs_endpoints(self):
        print("\nTesting: Logs Endpoints...")
        self.login()

        # Test Upload Log
        data = {
            'file': (io.BytesIO(b"192.168.1.1 - - [10/Oct/2026:13:55:36] 'GET / HTTP/1.1' 200\n"), 'test.log'),
            'log_type': 'apache'
        }
        res = self.client.post('/api/logs/upload', data=data, content_type='multipart/form-data')
        self.assertEqual(res.status_code, 200)
        json_data = json.loads(res.data)
        self.assertTrue(json_data['success'])
        log_id = json_data['data']['id']

        # Test Get Logs
        res = self.client.get('/api/logs')
        self.assertEqual(res.status_code, 200)
        logs = json.loads(res.data)['data']
        self.assertEqual(len(logs), 1)

        # Test Get Specific Log
        res = self.client.get(f'/api/logs/{log_id}')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(json.loads(res.data)['data']['id'], log_id)

        # Test Raw Log
        res = self.client.get(f'/api/logs/{log_id}/raw')
        self.assertEqual(res.status_code, 200)

        # Test Delete Log
        res = self.client.delete(f'/api/logs/{log_id}')
        self.assertEqual(res.status_code, 200)

    def test_3_threats_and_dashboard_endpoints(self):
        print("\nTesting: Dashboard & Threats Endpoints...")
        self.login()
        
        # Manually inject a threat since upload is async background processing
        with self.app.app_context():
            u = User.query.first()
            l = LogFile(filename="dummy", original_name="dummy", uploaded_by=u.id, status="done")
            db.session.add(l)
            db.session.commit()
            t = Threat(log_file_id=l.id, threat_type="SQL Injection", severity="critical", source_ip="1.2.3.4")
            db.session.add(t)
            db.session.commit()
            threat_id = t.id

        # Test Dashboard Stats
        res = self.client.get('/api/dashboard/stats')
        self.assertEqual(res.status_code, 200)
        stats = json.loads(res.data)['data']
        self.assertEqual(stats['total_threats'], 1)
        self.assertEqual(stats['critical_threats'], 1)

        # Test Dashboard Severity Dist
        res = self.client.get('/api/dashboard/severity-dist')
        self.assertEqual(res.status_code, 200)

        # Test Threats List
        res = self.client.get('/api/threats?page=1')
        self.assertEqual(res.status_code, 200)
        threats = json.loads(res.data)['data']['threats']
        self.assertEqual(len(threats), 1)

        # Test Threat Review
        res = self.client.patch(f'/api/threats/{threat_id}/review')
        self.assertEqual(res.status_code, 200)
        
        # Test Treat False Positive
        res = self.client.patch(f'/api/threats/{threat_id}/false-positive')
        self.assertEqual(res.status_code, 200)

        # Check DB updated
        with self.app.app_context():
            t_updated = db.session.get(Threat, threat_id)
            self.assertTrue(t_updated.reviewed)
            self.assertTrue(t_updated.is_false_positive)

if __name__ == '__main__':
    unittest.main(verbosity=2)
