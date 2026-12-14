import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from discovery import Discovery, SNMP, device
from rest_discovery import ReadOnlyClient


class DiscoveryReloadTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'discovery.json'
        env = patch.dict(os.environ, {'DISCOVERY_CONFIG': str(self.path)}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.cfg = SimpleNamespace(demo=False)
        self.stop = threading.Event()
        self.config = {
            'scope': ['192.0.2.0/24'],
            'seeds': ['192.0.2.1'],
            'snmp_profiles': [{'version': 'v2c', 'targets': ['192.0.2.0/24'], 'community': 'sample'}],
        }

    def write(self, config):
        pending = self.path.with_suffix('.pending')
        pending.write_text(json.dumps(config), encoding='utf-8')
        pending.replace(self.path)

    def test_valid_config_applies_without_waiting_for_the_normal_interval(self):
        self.write(self.config)
        discovery = Discovery(self.cfg, self.stop)
        polled = []
        waits = 0

        def wait(seconds):
            nonlocal waits
            waits += 1
            self.assertLessEqual(seconds, 2)
            if waits == 1:
                self.config['scope'].append('198.51.100.1/32')
                self.config['rest_credentials'] = {'new-user': {'username': 'sample', 'password': 'new password'}}
                self.config['rest_devices'] = [{'ip': '198.51.100.1', 'adapter': 'routeros', 'credential': 'new-user'}]
                self.write(self.config)
            else:
                self.stop.set()

        cycle = discovery.cycle
        def run_cycle():
            cycle()
            polled.append(set(discovery.devices))

        with patch.object(discovery, 'cycle', side_effect=run_cycle), patch.object(self.stop, 'wait', side_effect=wait), \
             patch.object(SNMP, 'poll', side_effect=lambda ip: device(ip, ip, 'SNMP')), \
             patch('discovery.rest_discovery.poll', return_value=device('198.51.100.1', 'REST', 'REST')):
            discovery.run()
        self.assertEqual(polled, [{'192.0.2.1'}, {'192.0.2.1', '198.51.100.1'}])
        client = ReadOnlyClient('198.51.100.1', discovery.s.rest_profiles['198.51.100.1'])
        self.assertEqual(client.auth['Authorization'], 'Basic c2FtcGxlOm5ldyBwYXNzd29yZA==')

    def test_bad_save_and_missing_file_keep_the_last_valid_scope(self):
        self.write(self.config)
        discovery = Discovery(self.cfg, self.stop)
        previous = discovery.s
        self.path.write_text('null', encoding='utf-8')
        with self.assertLogs('vision.discovery', level='WARNING') as invalid:
            self.assertFalse(discovery.reload_config())
        self.assertIn('Invalid discovery configuration', invalid.output[0])
        self.assertIs(discovery.s, previous)
        self.path.unlink()
        with self.assertLogs('vision.discovery', level='WARNING'):
            self.assertFalse(discovery.reload_config())
        self.assertIs(discovery.s, previous)
        discovery.devices['192.0.2.1'] = device('192.0.2.1', 'Old device', 'SNMP')
        self.write({'enabled': False})
        self.assertTrue(discovery.reload_config())
        self.assertEqual(discovery.snapshot(), ([], {}, None))

    def test_more_specific_snmp_profile_takes_precedence(self):
        self.config['snmp_profiles'].append({'version': 'v3', 'targets': ['192.0.2.1/32'],
                                             'username': 'sample', 'auth_passphrase': 'sample-auth',
                                             'privacy_passphrase': 'sample-privacy'})
        self.write(self.config)
        discovery = Discovery(self.cfg, self.stop)
        self.assertEqual(discovery.s.snmp_args('192.0.2.1')[0], '-v3')
        self.assertEqual(discovery.s.snmp_args('192.0.2.2')[0], '-v2c')
        self.assertFalse(discovery.s.can_poll('198.51.100.1'))
