import io
import json
import os
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError

from discovery import Discovery, SNMP, device
from rest_discovery import ReadOnlyClient, load_profiles, parse_profiles, poll


class RestDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.profile = {'ip': '192.0.2.10', 'adapter': 'routeros', 'port': 443,
                        'verify_tls': False, 'username_env': 'REST_TEST_USER',
                        'password_env': 'REST_TEST_PASSWORD'}

    def test_client_uses_get_https_and_never_follows_redirects(self):
        with patch.dict(os.environ, {'REST_TEST_USER': 'sample', 'REST_TEST_PASSWORD': 'sample'}), patch('rest_discovery.build_opener') as build:
            client = ReadOnlyClient('192.0.2.10', self.profile)
            opener = build.return_value
            opener.open.return_value.__enter__.return_value.read.return_value = b'[]'
            self.assertEqual(client.get('/rest/interface', 'name'), [])
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), 'GET')
        self.assertEqual(request.full_url, 'https://192.0.2.10:443/rest/interface?.proplist=name')
        self.assertEqual(build.call_args.args[1]._context.verify_mode, ssl.CERT_NONE)
        self.assertIsNone(build.call_args.args[2].redirect_request())

    def test_routeros_loads_interfaces_and_active_peers(self):
        responses = {
            '/rest/interface': [{'name': 'vti-remote', 'running': 'true', 'type': 'gre-tunnel'}],
            '/rest/system/identity': [{'name': 'Router REST'}],
            '/rest/ip/address': [{'address': '192.0.2.10/30', 'interface': 'vti-remote'}],
            '/rest/ipv6/address': [],
            '/rest/ip/arp': [],
            '/rest/ip/ipsec/active-peers': [{'remote-address': '198.51.100.13', 'local-address': '192.0.2.10', 'state': 'established', 'ph2-total': '2'}],
            '/rest/ip/ipsec/installed-sa': [{'spi': '0x843', 'src-address': '192.0.2.10:4500', 'dst-address': '198.51.100.13:23626',
                                            'state': 'mature', 'auth-key': 'fixture-must-not-be-kept'},
                                           {'spi': '0x844', 'src-address': '192.0.2.10', 'dst-address': '198.51.100.13', 'state': 'dying'},
                                           {'spi': '0x845', 'src-address': '[2001:db8::1]:4500', 'dst-address': '[2001:db8::2]:4500', 'state': 'mature'}],
            '/rest/interface/gre': [{'name': 'vti-remote', 'running': 'true', 'disabled': 'false',
                                     'local-address': '10.0.0.1', 'remote-address': '10.1.0.1'}],
            '/rest/interface/ipip': [],
            '/rest/ip/ipsec/policy': [{'action': 'encrypt', 'sa-dst-address': '198.51.100.13'}],
        }
        with patch('rest_discovery.ReadOnlyClient') as client:
            client.return_value.get.side_effect = lambda path, _: responses[path]
            result = poll('192.0.2.10', self.profile)
        self.assertEqual(result['name'], 'Router REST')
        self.assertEqual(result['addresses'], [{'cidr': '192.0.2.10/30', 'interface': 'vti-remote'}])
        self.assertEqual(result['peers'][0]['state'], 'established')
        self.assertEqual(result['peers'][0]['ph2-total'], '2')
        self.assertEqual(result['peers'][0]['local-address'], '192.0.2.10')
        self.assertEqual(result['ipsec_associations'], [('192.0.2.10','198.51.100.13',0x843),('2001:db8::1','2001:db8::2',0x845)])
        client.return_value.get.assert_any_call('/rest/ip/ipsec/installed-sa', 'spi,src-address,dst-address,state')
        self.assertEqual(result['tunnel_transports'][0]['protocol'], 'gre')
        self.assertEqual(result['ipsec_policies'][0]['sa-dst-address'], '198.51.100.13')

    def test_restconf_and_asa_interfaces(self):
        by_adapter = {
            'restconf': [
                {'ietf-interfaces:interfaces': {'interface': [{'name': 'lan1', 'oper-status': 'up',
                    'ietf-ip:ipv6': {'address': [{'ip': 'fd00::1', 'prefix-length': 64}]}}]}},
                {'ietf-system:hostname': 'YANG router'},
            ],
            'cisco-asa': [{ 'items': [{'hardwareName': 'GigabitEthernet0/1',
                'ipAddress': {'ipAddress': '192.0.2.10', 'netmask': '255.255.255.0'}}]}, {'items': []}],
        }
        for adapter, responses in by_adapter.items():
            with self.subTest(adapter=adapter), patch('rest_discovery.ReadOnlyClient') as client:
                client.return_value.get.side_effect = responses
                result = poll('192.0.2.10', {**self.profile, 'adapter': adapter})
                self.assertEqual(len(result['addresses']), 1)

    def test_fortigate_token_and_interface_inventory(self):
        profile, = parse_profiles([{'ip': self.profile['ip'], 'adapter': 'fortigate', 'vdom': 'branch',
                                    'credential': 'monitor'}], {'monitor': {'token': 'sample-token'}}).values()
        replies = [
            {'status': 'success', 'results': [{'name': 'port1', 'ip': '192.0.2.10 255.255.255.0',
                'secondary-IP': 'enable', 'secondaryip': [{'ip': '192.0.2.11 255.255.255.0'}],
                'ipv6': {'ip6-address': '2001:db8::10/64'}}, {'name': 'cloud', 'type': 'tunnel'}]},
            {'status': 'success', 'results': {'hostname': 'FortiGate fixture'}},
            {'status': 'success', 'results': [{'rgwy': '198.51.100.1', 'name': 'cloud', 'proxyid': [{'status': 'up'}]},
                                             {'rgwy': '198.51.100.2', 'name': 'backup', 'proxyid': [{'status': 'down'}]}]},
        ]
        with patch('rest_discovery.build_opener') as build:
            opener = build.return_value
            opener.open.return_value.__enter__.return_value.read.side_effect = [json.dumps(reply).encode() for reply in replies]
            result = poll(self.profile['ip'], profile)
        request = opener.open.call_args_list[0].args[0]
        self.assertEqual(request.full_url, 'https://192.0.2.10:443/api/v2/cmdb/system/interface?vdom=branch')
        self.assertEqual(request.get_header('Authorization'), 'Bearer sample-token')
        self.assertEqual(result['name'], 'FortiGate fixture')
        self.assertEqual([row['cidr'] for row in result['addresses']], ['192.0.2.10/24', '2001:db8::10/64', '192.0.2.11/24'])
        self.assertEqual([(row['ip'],row['interface']) for row in result['peers']], [('198.51.100.1','cloud')])

    def test_panos_key_and_interface_subinterfaces(self):
        profile, = parse_profiles([{'ip': self.profile['ip'], 'adapter': 'panos', 'api_version': '11.1',
                                    'credential': 'monitor'}], {'monitor': {'token': 'sample-key'}}).values()
        ethernet = {'@name': 'ethernet1/1', 'layer3': {'units': {'entry': {'@name': 'ethernet1/1.5',
                     'ip': {'entry': {'@name': '192.0.2.5/24'}}}}}}
        tunnel = {'units': {'entry': [{'@name': 'tunnel.1', 'ip': {'entry': [{'@name': '198.51.100.1/30'}]}}]}}
        replies = [{'@status': 'success', 'result': {'entry': entries}} for entries in [[ethernet], [], [], [], [tunnel]]]
        with patch('rest_discovery.build_opener') as build:
            opener = build.return_value
            opener.open.return_value.__enter__.return_value.read.side_effect = [json.dumps(reply).encode() for reply in replies]
            result = poll(self.profile['ip'], profile)
        request = opener.open.call_args_list[0].args[0]
        self.assertEqual(request.full_url, 'https://192.0.2.10:443/restapi/v11.1/Network/EthernetInterfaces')
        self.assertEqual(request.get_header('X-pan-key'), 'sample-key')
        self.assertEqual([row['interface'] for row in result['addresses']], ['ethernet1/1.5', 'tunnel.1'])
        self.assertEqual(result['interfaces'][-1]['type'], '131')

    def test_verified_tls_keeps_hostname_validation_with_private_ca(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            entry = {**self.profile, 'verify_tls': True, 'ca_file': 'test.pem', 'credential': 'monitor'}
            credentials = {'monitor': {'username': 'sample', 'password': 'sample'}}
            profile, = parse_profiles([entry], credentials, config_dir=path).values()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            with patch('rest_discovery.ssl.create_default_context', return_value=context), \
                 patch.object(context, 'load_verify_locations') as load, patch('rest_discovery.build_opener') as build:
                ReadOnlyClient(self.profile['ip'], profile)
                load.assert_called_once_with(cafile=str(path.resolve() / 'test.pem'))
                self.assertTrue(build.call_args.args[1]._context.check_hostname)
                self.assertEqual(build.call_args.args[1]._context.verify_mode, ssl.CERT_REQUIRED)
            with self.assertRaisesRegex(ValueError, 'relative to the configuration directory'):
                parse_profiles([{**entry, 'ca_file': '../outside.pem'}], credentials, config_dir=path)

    def test_rest_seed_respects_scope_and_merges_with_snmp(self):
        ip = self.profile['ip']
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'rest.json'
            path.write_text(json.dumps({'devices': [self.profile]}), encoding='utf-8')
            self.assertIn(ip, load_profiles(path))
            env = {'DISCOVERY_ENABLED':'true','DISCOVERY_SCOPE':ip+'/32','REST_ENABLED':'true',
                   'REST_CONFIG':str(path),'SNMP_TARGETS':ip+'/32','SNMP_COMMUNITY':'fixture'}
            with patch.dict(os.environ, env, clear=True):
                discovery = Discovery(SimpleNamespace(demo=False), threading.Event())
            self.assertEqual(discovery.s.seeds, [ip])
        base=device(ip,'SNMP name','SNMP')
        base['interfaces']=[{'name':'uplink','ifindex':'7','up':True}]
        rest={'name':'REST name','interfaces':[{'name':'uplink','up':False,'type':'131'}],'addresses':[{'cidr':ip+'/30','interface':'uplink'}],
              'endpoints':[],'neighbors':[],'peers':[],'warnings':[]}
        with patch.object(SNMP,'poll',return_value=base),patch('rest_discovery.poll',return_value=rest):
            discovery.cycle()
        found=discovery.devices[ip]
        self.assertEqual(found['source'],'SNMP + REST')
        self.assertEqual(found['interfaces'],[{'name':'uplink','ifindex':'7','up':True,'type':'131'}])
        self.assertEqual(found['addresses'],rest['addresses'])

    def test_optional_rest_error_retains_inventory(self):
        with patch('rest_discovery.ReadOnlyClient') as client:
            client.return_value.get.side_effect = lambda path, _: [] if path=='/rest/interface' else (_ for _ in ()).throw(HTTPError(path,403,'example',None,None))
            result=poll('192.0.2.10',self.profile)
        self.assertTrue(all('HTTP 403' in warning for warning in result['warnings']))

    def test_routeros_permission_error_has_a_clear_diagnostic(self):
        response = io.BytesIO(b'{"detail":"not enough permissions (9)"}')
        with patch('rest_discovery.ReadOnlyClient') as client:
            client.return_value.get.side_effect = HTTPError('/rest/interface',500,'server error',None,response)
            with self.assertRaisesRegex(ValueError,'HTTP 500, insufficient permissions'):
                poll('192.0.2.10',self.profile)
