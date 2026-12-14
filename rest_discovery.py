"""Read-only HTTPS inventory adapters. Credentials stay in deployment settings."""
import base64
import ipaddress
import json
import os
import re
import ssl
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

TOKEN_HEADERS = {'fortigate': 'Authorization', 'panos': 'X-PAN-KEY'}


def load_profiles(path):
    path = Path(path)
    if not path.exists():
        return {}
    with path.open(encoding='utf-8') as config:
        settings = json.load(config)
    rows = settings.get('devices') if isinstance(settings, dict) else None
    return parse_profiles(rows, config_dir=path.parent)


def parse_profiles(rows, credentials=None, *, config_dir=Path('/config')):
    if not isinstance(rows, list) or len(rows) > 64:
        raise ValueError('REST config requires a devices list of at most 64 entries')
    profiles = {}
    for entry in rows:
        if not isinstance(entry, dict):
            raise ValueError('Invalid REST device entry')
        ip = str(ipaddress.ip_address(entry.get('ip', '')))
        adapter = entry.get('adapter')
        port = entry.get('port', 443)
        verify_tls = entry.get('verify_tls', True)
        if ip in profiles or not isinstance(adapter, str) or adapter not in ADAPTERS:
            raise ValueError('Duplicate REST device or unsupported adapter')
        if type(port) is not int or not 1 <= port <= 65535 or type(verify_tls) is not bool:
            raise ValueError('Invalid REST port or TLS setting')
        profile = {'adapter': adapter, 'port': port, 'verify_tls': verify_tls}
        if 'server_name' in entry:
            server_name = entry['server_name']
            label = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
            if not isinstance(server_name, str) or len(server_name)>253 or not re.fullmatch(fr'{label}(?:\.{label})*', server_name):
                raise ValueError('REST certificate server name requires a valid DNS name')
            profile['server_name'] = server_name
        if 'ca_file' in entry:
            if not isinstance(entry['ca_file'], str) or not entry['ca_file']:
                raise ValueError('Invalid REST CA bundle path')
            ca_file = (config_dir / entry['ca_file']).resolve()
            if Path(entry['ca_file']).is_absolute() or not ca_file.is_relative_to(config_dir.resolve()):
                raise ValueError('REST CA bundle must be relative to the configuration directory')
            profile['ca_file'] = str(ca_file)
        if adapter == 'panos':
            version = entry.get('api_version')
            if not isinstance(version, str) or not re.fullmatch(r'\d{1,2}\.\d{1,2}', version):
                raise ValueError('PAN-OS profile requires an API version such as 11.1')
            profile['api_version'] = version
        if adapter == 'fortigate' and 'vdom' in entry:
            vdom = entry['vdom']
            if not isinstance(vdom, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,31}', vdom):
                raise ValueError('Invalid FortiGate VDOM')
            profile['vdom'] = vdom
        if isinstance(entry.get('name'), str):
            profile['name'] = entry['name']
        fields = ('token',) if adapter in TOKEN_HEADERS else ('username', 'password')
        if credentials is None:
            for field in fields:
                key = field + '_env'
                if not isinstance(entry.get(key), str) or not re.fullmatch(r'REST_[A-Z0-9_]+', entry[key]):
                    raise ValueError('REST credentials require named REST_ environment variables')
                profile[key] = entry[key]
        else:
            reference = entry.get('credential')
            auth = credentials.get(reference) if isinstance(reference, str) else None
            if not isinstance(auth, dict) or not all(valid_credential(auth.get(field)) for field in fields):
                raise ValueError('REST device requires a valid credential reference')
            profile['credentials'] = tuple(auth[field] for field in fields)
        profiles[ip] = profile
    return profiles


def valid_credential(value):
    return isinstance(value, str) and bool(value) and not any(char in value for char in '\x00\r\n')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class NamedHTTPSHandler(HTTPSHandler):
    def __init__(self, context, server_name):
        super().__init__(context=context)
        self.server_name = server_name

    def https_open(self, request):
        server_name = self.server_name

        class NamedConnection(HTTPSConnection):
            def connect(self):
                # The TCP destination stays the explicitly scoped management IP.
                HTTPConnection.connect(self)
                self.sock = self._context.wrap_socket(self.sock, server_hostname=server_name)

        return self.do_open(NamedConnection, request, context=self._context)


class ReadOnlyClient:
    def __init__(self, ip, profile):
        adapter = profile['adapter']
        token_header = TOKEN_HEADERS.get(adapter)
        fields = ('token',) if token_header else ('username', 'password')
        if 'credentials' in profile:
            credentials = profile['credentials']
        else:
            credentials = tuple(os.getenv(profile[field + '_env'], '') for field in fields)
        if not all(valid_credential(value) for value in credentials):
            raise ValueError('REST credentials unavailable')
        if token_header:
            token, = credentials
            self.auth = {token_header: 'Bearer '+token if adapter == 'fortigate' else token}
        else:
            encoded = base64.b64encode(':'.join(credentials).encode()).decode()
            self.auth = {'Authorization': 'Basic '+encoded}
        context = ssl.create_default_context() if profile['verify_tls'] else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if profile['verify_tls'] and 'ca_file' in profile:
            try:
                context.load_verify_locations(cafile=profile['ca_file'])
            except (OSError, ValueError):
                raise ValueError('REST CA bundle could not be loaded') from None
        elif not profile['verify_tls']:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        host = f'[{ip}]' if ':' in ip else ip
        self.base = f'https://{host}:{profile["port"]}'
        handler = NamedHTTPSHandler(context, profile['server_name']) if 'server_name' in profile else HTTPSHandler(context=context)
        self.opener = build_opener(ProxyHandler({}), handler, NoRedirect())
        self.accept = 'application/yang-data+json' if adapter=='restconf' else 'application/json'

    def get(self, path, properties=None):
        url = self.base + path
        if properties:
            url += '?' + urlencode({'.proplist': properties})
        req = Request(url, method='GET', headers={**self.auth, 'Accept': self.accept})
        with self.opener.open(req, timeout=4) as response:
            body = response.read(2_000_001)
        if len(body) > 2_000_000:
            raise ValueError('REST response exceeds size limit')
        return json.loads(body)


def rows(value):
    return (row for row in value if isinstance(row, dict)) if isinstance(value, list) else ()


def nested(value, key):
    data = value.get(key) if isinstance(value, dict) else None
    return data if isinstance(data, dict) else {}


def cidr(value):
    try:
        if not isinstance(value, str) or '/' not in value:
            return None
        interface = ipaddress.ip_interface(value)
        return None if interface.ip.is_unspecified else str(interface)
    except ValueError:
        return None


def association_address(value):
    """RouterOS includes UDP ports in the endpoints of NAT-T associations."""
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        endpoint=re.fullmatch(r'(?:\[([0-9a-fA-F:.]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})',str(value))
        if not endpoint or not 0 <= int(endpoint[3]) <= 65535:
            raise ValueError('Invalid SA endpoint') from None
        return ipaddress.ip_address(endpoint[1] or endpoint[2])


def routeros(read, result):
    interfaces = read('/rest/interface', 'name,running,type', required=True)
    identity = read('/rest/system/identity', 'name')
    result['name'] = (identity.get('name') if isinstance(identity, dict) else
                      next((r['name'] for r in rows(identity) if r.get('name')), None)) or result['name']
    for row in rows(interfaces):
        if row.get('name'):
            result['interfaces'].append({'name': str(row['name'])[:160], 'up': str(row.get('running')).lower() == 'true' if 'running' in row else None,
                                         'type': '131' if row.get('type') in ('gre-tunnel', 'ipip-tunnel', 'ipsec-tunnel', 'xfrm') else row.get('type')})
    for path in ('/rest/ip/address', '/rest/ipv6/address'):
        for row in rows(read(path, 'address,interface,disabled')):
            address = cidr(row.get('address'))
            if address and row.get('interface') and str(row.get('disabled')).lower() != 'true':
                result['addresses'].append({'cidr': address, 'interface': str(row['interface'])[:160]})
    for row in rows(read('/rest/ip/arp', 'address,mac-address,interface,invalid')):
        if row.get('address') and row.get('mac-address') and str(row.get('invalid')).lower() != 'true':
            try:
                address = str(ipaddress.ip_address(row['address']))
            except ValueError:
                continue
            result['endpoints'].append({'ip': address, 'mac': str(row['mac-address'])[:40], 'interface': str(row.get('interface', ''))[:160]})
    for row in rows(read('/rest/ip/ipsec/active-peers', 'local-address,remote-address,state,id,dynamic-address,uptime,ph2-total')):
        try:
            peer = str(ipaddress.ip_address(row.get('remote-address')))
        except ValueError:
            continue
        result['peers'].append({'ip': peer, 'state': str(row.get('state', 'Observed'))[:40], 'evidence': 'RouterOS REST active IPsec peers',
                                **{key: str(row[key])[:100] for key in ('id', 'local-address', 'dynamic-address', 'uptime', 'ph2-total') if key in row}})

    # Keep only identifiers and outer endpoints. SA key material is outside the requested fields.
    if any(peer['state'].lower()=='established' for peer in result['peers']):
        for row in rows(read('/rest/ip/ipsec/installed-sa', 'spi,src-address,dst-address,state')):
            if row.get('state') != 'mature':
                continue
            try:
                value = str(row.get('spi'))
                spi = int(value, 16) if value.lower().startswith('0x') else int(value)
                source = association_address(row.get('src-address'))
                target = association_address(row.get('dst-address'))
            except ValueError:
                continue
            if 0 < spi <= 0xffffffff and source != target:
                result['ipsec_associations'].append((str(source),str(target),spi))


    for protocol in ('gre', 'ipip'):
        for row in rows(read('/rest/interface/'+protocol, 'name,local-address,remote-address,disabled,running')):
            if row.get('name') and row.get('disabled') == 'false' and row.get('running') == 'true':
                result['tunnel_transports'].append({**row, 'protocol': protocol})
    properties = 'src-address,dst-address,protocol,src-port,dst-port,disabled,template,action,active,active-interface,ph2-state,sa-src-address,sa-dst-address'
    result['ipsec_policies'].extend(rows(read('/rest/ip/ipsec/policy', properties)))


def established_policy_peer(rule, active_peers):
    if (rule.get('disabled') != 'true' and rule.get('template') != 'true' and rule.get('action') == 'encrypt'
            and rule.get('active') == 'true' and rule.get('ph2-state') == 'established'):
        try:
            peer = str(ipaddress.ip_address(rule.get('sa-dst-address')))
        except ValueError:
            return None
        if peer in active_peers:
            return peer
    return None


def tunnel_policy_peer(transport, policies, active_peers, *, exact=False):
    """Match the tunnel's outer packet to the first applicable RouterOS policy."""
    try:
        source = ipaddress.ip_address(transport.get('local-address'))
        target = ipaddress.ip_address(transport.get('remote-address'))
    except ValueError:
        return None
    if source.is_unspecified or target.is_unspecified:
        return None
    protocols = {'gre': {'gre', '47'}, 'ipip': {'ipip', 'ipencap', '4'}}.get(transport.get('protocol'), set())
    for rule in policies:
        if rule.get('disabled') == 'true' or rule.get('template') == 'true':
            continue
        if rule.get('protocol') not in protocols | {'all', '0'}:
            continue
        if any(rule.get(field) not in (None, '', '0', 'any') for field in ('src-port', 'dst-port')):
            continue
        try:
            local = ipaddress.ip_network(rule.get('src-address'), strict=False)
            remote = ipaddress.ip_network(rule.get('dst-address'), strict=False)
        except ValueError:
            continue
        if source not in local or target not in remote:
            continue
        if exact and (local.num_addresses!=1 or remote.num_addresses!=1):
            return None
        if peer := established_policy_peer(rule, active_peers):
            matched = 'tunnel interface addresses' if exact else transport['protocol'].upper()+' transport'
            evidence = f'RouterOS active IPsec policy {local} to {remote} matches {matched} {source} to {target}'
            return peer, evidence
        return None
    return None


def restconf(read, result):
    payload = read('/restconf/data/ietf-interfaces:interfaces', required=True)
    system = read('/restconf/data/ietf-system:system/hostname')
    if isinstance(system, dict):
        result['name'] = system.get('ietf-system:hostname') or system.get('hostname') or result['name']
    for row in rows(nested(payload, 'ietf-interfaces:interfaces').get('interface')):
        name = row.get('name')
        if not name:
            continue
        status = row.get('oper-status')
        name = str(name)[:160]
        result['interfaces'].append({'name': name, 'up': status == 'up' if status else None,
                                     'type': '131' if row.get('type') == 'iana-if-type:tunnel' else row.get('type'),
                                     **({'ifindex': str(row['if-index'])} if 'if-index' in row else {})})
        for family in ('ipv4', 'ipv6'):
            for item in rows(nested(row, 'ietf-ip:' + family).get('address')):
                address = cidr(f"{item.get('ip')}/{item.get('prefix-length', item.get('netmask'))}")
                if address:
                    result['addresses'].append({'cidr': address, 'interface': name})


def cisco_asa(read, result):
    for group in ('physical', 'vlan'):
        payload = read('/api/interfaces/' + group, required=group == 'physical')
        for row in rows(payload.get('items') if isinstance(payload, dict) else None):
            name = row.get('name') or row.get('hardwareName') or row.get('interfaceName')
            if not name:
                continue
            name = str(name)[:160]
            result['interfaces'].append({'name': name, 'up': None})
            ip = nested(row, 'ipAddress') or nested(row, 'ipv4')
            address = cidr(f"{ip.get('ipAddress',ip.get('value'))}/{ip.get('netmask',ip.get('netMask',row.get('netmask')))}")
            if address:
                result['addresses'].append({'cidr': address, 'interface': name})


def fortigate(read, result, profile):
    query = '?' + urlencode({'vdom': profile['vdom']}) if 'vdom' in profile else ''
    payload = read('/api/v2/cmdb/system/interface' + query, required=True)
    if not isinstance(payload, dict) or payload.get('status') != 'success' or not isinstance(payload.get('results'), list):
        raise ValueError('REST FortiGate interface inventory response invalid')
    system = read('/api/v2/monitor/system/status' + query)
    if isinstance(system, dict) and system.get('status') == 'success':
        result['name'] = nested(system, 'results').get('hostname') or result['name']
    for row in rows(payload['results']):
        if not isinstance(row.get('name'), str) or not row['name']:
            continue
        name = row['name'][:160]
        kind = row.get('type')
        result['interfaces'].append({'name': name, 'up': False if row.get('status') == 'down' else None,
                                     'type': '131' if kind == 'tunnel' else kind})
        ipv6 = nested(row, 'ipv6')
        values = [row.get('ip'), ipv6.get('ip6-address')]
        if row.get('secondary-IP') == 'enable':
            values.extend(item.get('ip') for item in rows(row.get('secondaryip')))
        values.extend(item.get('prefix') for item in rows(ipv6.get('ip6-extra-addr')))
        for value in values:
            if isinstance(value, str):
                address = cidr('/'.join(value.split()))
                if address:
                    result['addresses'].append({'cidr': address, 'interface': name})
    vpn = read('/api/v2/monitor/vpn/ipsec' + query)
    if not isinstance(vpn, dict) or vpn.get('status') != 'success':
        return
    tunnels = {row['name'] for row in result['interfaces'] if row.get('type') == '131'}
    for row in rows(vpn.get('results')):
        try:
            address = ipaddress.ip_address(row.get('rgwy'))
        except ValueError:
            continue
        if address.is_unspecified:
            continue
        selectors = list(rows(row.get('proxyid')))
        up = [selector for selector in selectors if selector.get('status') == 'up']
        if not up:
            continue
        name = row.get('name')
        peer = {'ip': str(address), 'state': 'established', 'evidence': 'FortiGate REST active IPsec selectors', 'ph2-total': str(len(up))}
        if isinstance(row.get('lgwy'),str):
            peer['local-address'] = row['lgwy'][:100]
        if isinstance(name, str) and name:
            peer['id'] = name[:160]
            if name in tunnels:
                peer['interface'] = name
        result['peers'].append(peer)


def panos_entries(value):
    entries = value.get('entry') if isinstance(value, dict) else None
    return (entries,) if isinstance(entries, dict) else rows(entries)


def panos(read, result, profile):
    root = '/restapi/v' + profile['api_version'] + '/Network/'
    groups = ('EthernetInterfaces', 'AggregateEthernetInterfaces', 'VLANInterfaces', 'LoopbackInterfaces', 'TunnelInterfaces')
    seen = set()
    for group in groups:
        payload = read(root + group, required=group == 'EthernetInterfaces')
        if not isinstance(payload, dict) or payload.get('@status') != 'success' or not isinstance(payload.get('result'), dict):
            if group == 'EthernetInterfaces':
                raise ValueError('REST PAN-OS interface inventory response invalid')
            if payload is not None:
                result['warnings'].append('REST PAN-OS interface resource unavailable: '+group)
            continue
        for entry in panos_entries(payload['result']):
            layer3 = nested(entry, 'layer3')
            units = [*panos_entries(entry.get('units')), *panos_entries(layer3.get('units'))]
            for row in [entry, *units]:
                name = row.get('@name')
                if not isinstance(name, str) or not name or name in seen:
                    continue
                name = name[:160]
                seen.add(name)
                result['interfaces'].append({'name': name, 'up': None, 'type': '131' if group == 'TunnelInterfaces' else group})
                settings = nested(row, 'layer3') or row
                ipv6 = nested(settings, 'ipv6')
                values = [*panos_entries(settings.get('ip')), *panos_entries(ipv6.get('address'))]
                for item in values:
                    address = cidr(item.get('@name'))
                    if address:
                        result['addresses'].append({'cidr': address, 'interface': name})


ADAPTERS = {'routeros': routeros, 'restconf': restconf, 'cisco-asa': cisco_asa, 'fortigate': fortigate, 'panos': panos}


def poll(ip, profile):
    client = ReadOnlyClient(ip, profile)
    result = {'name': profile.get('name'), 'interfaces': [], 'addresses': [], 'neighbors': [], 'endpoints': [], 'peers': [], 'warnings': [],
              'tunnel_transports': [], 'ipsec_policies': [], 'ipsec_associations': []}

    def read(path, properties=None, required=False):
        try:
            return client.get(path, properties)
        except (URLError, OSError, ValueError) as exc:
            status = f'HTTP {exc.code}' if isinstance(exc, HTTPError) else type(exc).__name__
            if isinstance(exc, URLError) and isinstance(exc.reason, ssl.SSLCertVerificationError):
                status = 'TLS certificate verification failed'
            if isinstance(exc, HTTPError) and exc.fp is not None:
                with exc:
                    if profile['adapter']=='routeros' and exc.code==500:
                        try:
                            detail = json.loads(exc.read(4096))
                        except (ValueError, OSError):
                            detail = None
                        if isinstance(detail, dict) and 'not enough permissions' in str(detail.get('detail', '')).lower():
                            status += ', insufficient permissions'
            if required:
                raise ValueError('REST inventory unavailable (' + status + ')') from None
            result['warnings'].append('REST ' + path.partition('?')[0].rsplit('/', 1)[-1] + ' unavailable (' + status + ')')
            return None

    adapter = profile['adapter']
    if adapter in TOKEN_HEADERS:
        ADAPTERS[adapter](read, result, profile)
    else:
        ADAPTERS[adapter](read, result)
    return result
