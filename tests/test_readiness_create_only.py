"""Black-box contract for a bounded, independently approved vault write."""
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = ROOT
# A pre-fix core source can be named here to reproduce the stranded-write RED.
CORE_SOURCE = Path(os.environ.get('SSS_READINESS_TEST_CORE', ROOT / 'readiness-core/main.go'))
PROXY = 'synthetic-proxy-auth-only-0123456789'


class CreateOnlyContract(unittest.TestCase):
    def test_unacknowledged_write_states_never_overwrite_and_stay_receiptable(self):
        """Every core call is a fresh process, so a residue left by a killed call is all the next call sees."""
        with tempfile.TemporaryDirectory(dir='/tmp/opencode') as home:
            root = Path(home); core = root / 'core'; vault = root / 'readiness'
            subprocess.run(['go', 'build', '-o', str(core), str(CORE_SOURCE)], check=True)
            receipt_key = b'synthetic-receipt-key-for-test-only-32bytes'
            (root / 'key').write_bytes(b'k' * 32); (root / 'receipt-key').write_bytes(receipt_key)
            def invoke(**body):
                result = subprocess.run([str(core)], input=json.dumps(body), text=True, capture_output=True, check=True,
                                        env=dict(os.environ, SSS_READINESS_ROOT=home, SSS_READINESS_RECEIPT_KEY_FILE=str(root / 'receipt-key')))
                return json.loads(result.stdout)
            for index, residue in enumerate(('unlinked-temporary-write', 'linked-item')):
                name = f'herder-readiness.residue{index}'; binding = dict(operation_id=f'operation-{index}', grant_id=f'{index + 1:x}' * 32)
                approval = invoke(action='approve', name=name); self.assertEqual(201, approval['status'])
                request = dict(action='create', name=name, value=f'value-{index}', token=approval['token'], **binding)
                if residue == 'linked-item':  # killed after the atomic link, before the reply
                    self.assertEqual(201, invoke(**request)['status'])
                (vault / '.pending-orphan').write_bytes(b'temporary write that was never linked')
                self.assertEqual(409 if residue == 'linked-item' else 401, invoke(**{**request, 'token': '0' * 64})['status'])
                self.assertEqual(409 if residue == 'linked-item' else 201, invoke(**request)['status'])
                self.assertEqual(409, invoke(**{**request, 'value': 'replacement'})['status'])
                payload = f"{binding['operation_id']}|{binding['grant_id']}|{name}|{hashlib.sha256(f'value-{index}'.encode()).hexdigest()}".encode()
                receipt = invoke(action='receipt', name=name, **binding)
                self.assertEqual(200, receipt['status'], 'the owner must be able to prove the durable value after any retry')
                self.assertEqual(payload.hex() + '.' + hmac.new(receipt_key, payload, hashlib.sha256).hexdigest(), receipt['token'])

    def test_owner_approved_item_survives_restart_and_is_create_only(self):
        with tempfile.TemporaryDirectory(dir='/tmp/opencode') as home:
            core = str(Path(home) / 'readiness-core')
            subprocess.run(['go', 'build', '-o', core, str(CORE_SOURCE)], check=True)
            receipt_key=Path(home)/'receipt-key'; receipt_key.write_bytes(b'synthetic-receipt-key-for-test-only-32bytes')
            proxy_key=Path(home)/'proxy-key'; proxy_key.write_text(PROXY)
            secrets=[PROXY, 'synthetic-value']; output=open(Path(home)/'server.log','ab')   # nothing in secrets may reach the captured server output
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            origin = f'http://127.0.0.1:{port}'
            env = dict(os.environ, HOME=home, SSS_API_KEY='synthetic-vault-admin', SSS_PORT=str(port), SSS_SERVER_URL=origin,
                       SSS_READINESS_NAMESPACE_ENABLED='1', SSS_READINESS_GRANT_OWNER='owner', SSS_READINESS_CORE=core,
                       SSS_READINESS_RECEIPT_KEY_FILE=str(receipt_key), SSS_READINESS_PROXY_KEY_FILE=str(proxy_key))
            def start():
                p = subprocess.Popen(['node', str(ROOT/'dist/server.js')], env=env, stdout=output, stderr=output)
                for _ in range(100):
                    try: urllib.request.urlopen(origin+'/', timeout=1).close(); return p
                    except (OSError, urllib.error.URLError): time.sleep(.05)
                self.fail('isolated vault did not start')
            def call(path, body=None, headers=None, timeout=3):
                r=urllib.request.Request(origin+path, data=None if body is None else json.dumps(body).encode(), headers={'Content-Type':'application/json', **(headers or {})}, method='GET' if body is None else 'POST')
                try:
                    with urllib.request.urlopen(r,timeout=timeout) as response: return response.status,response.read()
                except urllib.error.HTTPError as error: return error.code,error.read()
            def repeated(path, body, headers):
                """Sends one header more than once, which urllib cannot express."""
                conn=http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.putrequest('POST', path)
                for name, value in headers + [('Content-Type','application/json')]: conn.putheader(name, value)
                conn.endheaders(json.dumps(body).encode())
                status=conn.getresponse().status; conn.close(); return status
            owner={'x-sss-trusted-proxy':'1','x-gptadmin-user':'owner','Origin':'https://pswd.bezrabotnyi.com','x-forwarded-host':'pswd.bezrabotnyi.com','x-forwarded-proto':'https'}
            legacy={'Authorization':'Bearer synthetic-vault-admin'}
            process=start()
            try:
                item={'name':'herder-readiness.fixture','value':'synthetic-value','approve':True}
                approval={'name':item['name'],'approve':True}
                hop=('x-sss-readiness-proxy-auth', PROXY)
                self.assertEqual(401,call('/api/readiness-grant/approve',approval,owner)[0], 'forged proxy identity alone must never approve')
                for headers in (list(owner.items()) + [('x-sss-readiness-proxy-auth', PROXY[:-1] + '8')],                     # wrong key
                                list(owner.items()) + [hop, hop],                                                     # duplicated, even when valid
                                list(owner.items()) + [hop, ('Authorization', 'Bearer synthetic-vault-admin')]):     # mixed with a bearer
                    self.assertEqual(401, repeated('/api/readiness-grant/approve', approval, headers))
                for forged in ({**owner, hop[0]: PROXY, 'x-gptadmin-user': 'someone-else'}, {**owner, hop[0]: PROXY, 'Origin': 'https://evil.example'}):
                    self.assertEqual(401, call('/api/readiness-grant/approve', approval, forged)[0])
                self.assertEqual(401, call('/api/readiness-grant', item, {hop[0]: PROXY})[0], 'the proxy key is never a write capability')
                owner['x-sss-readiness-proxy-auth']=PROXY
                status,body=call('/api/readiness-grant/approve',approval,owner)
                self.assertEqual(201,status); capability=json.loads(body)['token']; secrets.append(capability)
                self.assertIn(call('/api/readiness-grant',item,legacy)[0], (401,403))
                scoped={'Authorization':'Bearer '+capability}
                self.assertEqual(401,call('/api/readiness-grant',{**item,'name':'herder-readiness.other'},scoped)[0])
                staged={**item,'operation_id':'synthetic-operation','grant_id':'1'*32}
                status,body=call('/api/readiness-grant',staged,scoped)
                self.assertEqual(201,status)
                self.assertEqual(403,call('/api/readiness-grant/receipt',{'name':item['name'],'approve':True,'operation_id':'wrong-operation','grant_id':'1'*32},owner)[0])
                status,body=call('/api/readiness-grant/receipt',{'name':item['name'],'approve':True,'operation_id':'synthetic-operation','grant_id':'1'*32},owner)
                self.assertEqual(200,status)
                receipt=json.loads(body).get('receipt')
                self.assertIsInstance(receipt,str,'durable authenticated receipt is required for SSO activation')
                self.assertNotIn('synthetic-value',receipt)
                self.assertEqual(409,call('/api/readiness-grant',{**item,'value':'replacement'},scoped)[0])
                self.assertEqual(403,call('/api/secrets',{'name':item['name'],'value':'replacement'},legacy)[0])
                crash={'name':'herder-readiness.crash','value':'crash-value','operation_id':'crash-operation','grant_id':'2'*32}; secrets.append('crash-value')
                status,body=call('/api/readiness-grant/approve',{'name':crash['name'],'approve':True},owner)
                self.assertEqual(201,status); crash_auth={'Authorization':'Bearer '+json.loads(body)['token']}; secrets.append(crash_auth['Authorization'][7:])
                vault=Path(home)/'.sss'; vault_key=(vault/'key').read_bytes(); (vault/'key').unlink(); os.mkfifo(vault/'key')   # the next core call blocks at its vault key read, after the approval was accepted
                self.assertEqual(503, call('/api/readiness-grant',crash,crash_auth,timeout=20)[0], 'a write killed before its item is linked must not be acknowledged')
                (vault/'key').unlink(); (vault/'key').write_bytes(vault_key)
                self.assertFalse((vault/'readiness'/f"{crash['name']}.enc").exists())
                process.terminate(); process.wait(timeout=5); process=start()
                self.assertEqual(201, call('/api/readiness-grant',crash,crash_auth)[0], 'the same approved capability completes the interrupted write after restart')
                self.assertEqual(409, call('/api/readiness-grant',{**crash,'value':'replacement'},crash_auth)[0])
                self.assertEqual('crash-value', json.loads(call('/api/secrets/herder-readiness.crash/value',headers=legacy)[1])['value'])
                race_item={'name':'herder-readiness.race','value':'race-original'}
                status,body=call('/api/readiness-grant/approve',{'name':race_item['name'],'approve':True},owner)
                self.assertEqual(201,status); race_auth={'Authorization':'Bearer '+json.loads(body)['token']}; secrets.append(race_auth['Authorization'][7:])
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    a=pool.submit(call,'/api/readiness-grant',race_item,race_auth)
                    b=pool.submit(call,'/api/secrets',{'name':race_item['name'],'value':'race-overwrite'},legacy)
                    self.assertEqual(201,a.result()[0]); self.assertEqual(403,b.result()[0])
                self.assertEqual('race-original',json.loads(call('/api/secrets/herder-readiness.race/value',headers=legacy)[1])['value'])
                process.terminate(); process.wait(timeout=5); process=start()
                status,body=call('/api/secrets/herder-readiness.fixture/value',headers=legacy)
                self.assertEqual(200,status); self.assertEqual('synthetic-value',json.loads(body)['value'])
                status, body = call('/api/readiness-grant/approve-read', {'name':item['name'],'approve':True}, owner)
                self.assertEqual(201, status); read_token=json.loads(body)['token']
                scoped_read={'Authorization':'Bearer '+read_token, 'Accept':'application/json, text/event-stream'}
                status,_=call('/mcp',{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2024-11-05','capabilities':{},'clientInfo':{'name':'synthetic','version':'1'}}},scoped_read)
                self.assertEqual(200,status,'a narrow supported retrieval authority is required for sss-run')
                status,_=call('/mcp',{'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'register_agent','arguments':{'agent_id':'herder-readiness','public_key':'age1attacker'}}},scoped_read)
                self.assertEqual(403,status,'read authority must not enroll an unapproved age recipient')
                identity_dir=Path(home)/'.config'/'sss-mcp'; identity_dir.mkdir(parents=True)
                subprocess.run(['node','--input-type=module','-e',"import {generateX25519Identity,identityToRecipient} from 'age-encryption';import {writeFileSync} from 'node:fs';let secretKey=await generateX25519Identity();let publicKey=await identityToRecipient(secretKey);writeFileSync(process.argv[1],JSON.stringify({secretKey,publicKey}),{mode:0o600})",str(identity_dir/'agent-identity.json')],cwd=ROOT,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                public_key=json.loads((identity_dir/'agent-identity.json').read_text())['publicKey']
                self.assertEqual(200,call('/api/readiness-grant/register-recipient',{'name':item['name'],'public_key':public_key,'approve':True},owner)[0])
                run_env=dict(env, SSS_URL=origin, SSS_API_KEY=read_token, SSS_AGENT_ID='herder-readiness', SSS_REQUIRE_AGE='1')
                consumer="import sys; v=sys.stdin.read(); sys.exit(0 if v=='synthetic-value' else 1)"
                result=subprocess.run(['node',str(ROOT/'bin/sss-run.mjs'),item['name'],'--','python3','-c',consumer],env=run_env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
                self.assertEqual(0,result.returncode,result.stderr.decode()); self.assertNotIn(b'synthetic-value',result.stdout+result.stderr)
                for tool,args in [('delete_secret',{'name':item['name']}),('get_secret',{'name':'unrelated','agent_id':'herder-readiness'}),('list_secrets',{})]:
                    status,_=call('/mcp',{'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':tool,'arguments':args}},scoped_read)
                    self.assertEqual(403,status)
                self.assertEqual(200,call('/api/readiness-grant/revoke-read',{'name':item['name'],'approve':True},owner)[0])
                status,_=call('/mcp',{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2024-11-05','capabilities':{},'clientInfo':{'name':'synthetic','version':'1'}}},scoped_read)
                self.assertEqual(401,status)
                env.pop('SSS_READINESS_PROXY_KEY_FILE'); process.terminate(); process.wait(timeout=5); process=start()
                self.assertEqual(401, call('/api/readiness-grant/approve',{'name':'herder-readiness.keyless','approve':True},owner)[0], 'without a configured proxy key every management route stays closed')
                self.assertEqual({'mode':'sso','user':'owner'}, json.loads(call('/api/session',headers={'x-sss-trusted-proxy':'1','x-gptadmin-user':'owner'})[1]), 'the ordinary owner session does not depend on the readiness proxy gate')
                server_log = (Path(home)/'server.log').read_text()
                self.assertIn('SSS listening', server_log, 'the server output was not captured')
                for secret in secrets + [read_token, receipt]: self.assertNotIn(secret, server_log, 'a credential reached the server output')
            finally:
                process.terminate(); process.wait(timeout=5); output.close()

    def test_existing_reserved_name_disables_capability_without_displacement(self):
        with tempfile.TemporaryDirectory(dir='/tmp/opencode') as home:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            origin = f'http://127.0.0.1:{port}'
            env = dict(os.environ, HOME=home, SSS_API_KEY='synthetic-vault-admin', SSS_PORT=str(port), SSS_SERVER_URL=origin)
            def start():
                p = subprocess.Popen(['node', str(CANONICAL / 'dist/server.js')], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for _ in range(100):
                    try: urllib.request.urlopen(origin+'/', timeout=1).close(); return p
                    except (OSError, urllib.error.URLError): time.sleep(.05)
                self.fail('isolated vault did not start')
            def req(path, data=None):
                r = urllib.request.Request(origin+path, data=None if data is None else json.dumps(data).encode(),
                    headers={'Authorization':'Bearer synthetic-vault-admin', 'Content-Type':'application/json'}, method='GET' if data is None else 'POST')
                try:
                    with urllib.request.urlopen(r, timeout=3) as response: return response.status, response.read()
                except urllib.error.HTTPError as error: return error.code, error.read()
            process = start()
            try:
                self.assertEqual(200, req('/api/secrets', {'name':'herder-readiness.existing', 'value':'original'})[0])
                process.terminate(); process.wait(timeout=5)
                env['SSS_READINESS_NAMESPACE_ENABLED']='1'; process=start()
                self.assertEqual(503, req('/api/readiness-grant', {'name':'herder-readiness.new', 'value':'replacement', 'approve':True})[0])
                self.assertEqual('original', json.loads(req('/api/secrets/herder-readiness.existing/value')[1])['value'])
                self.assertEqual(200, req('/api/secrets', {'name':'herder-readiness.existing', 'value':'preserved-legacy'})[0])
            finally:
                process.terminate(); process.wait(timeout=5)

    def test_reserved_namespace_rejects_legacy_writer(self):
        with tempfile.TemporaryDirectory(dir='/tmp/opencode') as home:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            origin = f'http://127.0.0.1:{port}'
            env = dict(os.environ, HOME=home, SSS_API_KEY='synthetic-vault-admin',
                       SSS_PORT=str(port), SSS_SERVER_URL=origin, SSS_READINESS_NAMESPACE_ENABLED='1')
            process = subprocess.Popen(['node', str(CANONICAL / 'dist/server.js')], env=env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    try:
                        urllib.request.urlopen(origin + '/', timeout=1).close(); break
                    except (OSError, urllib.error.URLError): time.sleep(.05)
                request = urllib.request.Request(origin+'/api/secrets',
                    data=json.dumps({'name':'herder-readiness.synthetic', 'value':'fixture'}).encode(),
                    headers={'Authorization':'Bearer synthetic-vault-admin', 'Content-Type':'application/json'}, method='POST')
                try:
                    response = urllib.request.urlopen(request, timeout=3); status = response.status; response.close()
                except urllib.error.HTTPError as error: status = error.code
                self.assertEqual(403, status)
            finally:
                process.terminate(); process.wait(timeout=5)

    def test_unknown_create_only_capability_denied(self):
        with tempfile.TemporaryDirectory(dir='/tmp/opencode') as home:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            origin = f'http://127.0.0.1:{port}'
            env = dict(os.environ, HOME=home, SSS_API_KEY='synthetic-vault-admin',
                       SSS_PORT=str(port), SSS_SERVER_URL=origin, SSS_READINESS_NAMESPACE_ENABLED='1')
            process = subprocess.Popen(['node', str(CANONICAL / 'dist/server.js')], env=env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    try:
                        urllib.request.urlopen(origin + '/', timeout=1).close(); break
                    except (OSError, urllib.error.URLError): time.sleep(.05)
                body = json.dumps({'name':'synthetic-readiness-grant', 'value':'synthetic-only'}).encode()
                req = urllib.request.Request(origin + '/api/readiness-grant', data=body,
                                             headers={'Authorization':'Bearer synthetic-invalid',
                                                      'Content-Type':'application/json'}, method='POST')
                try:
                    response = urllib.request.urlopen(req, timeout=3); status = response.status; response.close()
                except urllib.error.HTTPError as error: status = error.code
                self.assertEqual(401, status)
            finally:
                process.terminate(); process.wait(timeout=5)
