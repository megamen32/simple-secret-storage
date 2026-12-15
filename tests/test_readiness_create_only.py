"""Black-box contract for a bounded, independently approved vault write."""
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import concurrent.futures
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = ROOT


class CreateOnlyContract(unittest.TestCase):
    def test_owner_approved_item_survives_restart_and_is_create_only(self):
        with tempfile.TemporaryDirectory(dir='/tmp/opencode') as home:
            core = str(Path(home) / 'readiness-core')
            subprocess.run(['go', 'build', '-o', core, str(ROOT/'readiness-core/main.go')], check=True)
            receipt_key=Path(home)/'receipt-key'; receipt_key.write_bytes(b'synthetic-receipt-key-for-test-only-32bytes')
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            origin = f'http://127.0.0.1:{port}'
            env = dict(os.environ, HOME=home, SSS_API_KEY='synthetic-vault-admin', SSS_PORT=str(port), SSS_SERVER_URL=origin,
                       SSS_READINESS_NAMESPACE_ENABLED='1', SSS_READINESS_GRANT_OWNER='owner', SSS_READINESS_CORE=core,
                       SSS_READINESS_RECEIPT_KEY_FILE=str(receipt_key))
            def start():
                p = subprocess.Popen(['node', str(ROOT/'dist/server.js')], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for _ in range(100):
                    try: urllib.request.urlopen(origin+'/', timeout=1).close(); return p
                    except (OSError, urllib.error.URLError): time.sleep(.05)
                self.fail('isolated vault did not start')
            def call(path, body=None, headers=None):
                r=urllib.request.Request(origin+path, data=None if body is None else json.dumps(body).encode(), headers={'Content-Type':'application/json', **(headers or {})}, method='GET' if body is None else 'POST')
                try:
                    with urllib.request.urlopen(r,timeout=3) as response: return response.status,response.read()
                except urllib.error.HTTPError as error: return error.code,error.read()
            owner={'x-sss-trusted-proxy':'1','x-gptadmin-user':'owner','Origin':'https://pswd.bezrabotnyi.com','x-forwarded-host':'pswd.bezrabotnyi.com','x-forwarded-proto':'https'}
            legacy={'Authorization':'Bearer synthetic-vault-admin'}
            process=start()
            try:
                item={'name':'herder-readiness.fixture','value':'synthetic-value','approve':True}
                approval={'name':item['name'],'approve':True}
                status,body=call('/api/readiness-grant/approve',approval,owner)
                self.assertEqual(201,status); capability=json.loads(body)['token']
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
                race_item={'name':'herder-readiness.race','value':'race-original'}
                status,body=call('/api/readiness-grant/approve',{'name':race_item['name'],'approve':True},owner)
                self.assertEqual(201,status); race_auth={'Authorization':'Bearer '+json.loads(body)['token']}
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
            finally:
                process.terminate(); process.wait(timeout=5)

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

    def test_owner_create_only_does_not_overwrite_existing_value(self):
        with tempfile.TemporaryDirectory(dir='/tmp/opencode') as home:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            origin = f'http://127.0.0.1:{port}'
            env = dict(os.environ, HOME=home, SSS_API_KEY='synthetic-vault-admin',
                       SSS_PORT=str(port), SSS_SERVER_URL=origin,
                       SSS_READINESS_GRANT_OWNER='owner')
            process = subprocess.Popen(['node', str(CANONICAL / 'dist/server.js')], env=env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    try:
                        urllib.request.urlopen(origin + '/', timeout=1).close(); break
                    except (OSError, urllib.error.URLError): time.sleep(.05)
                def call(path, body, headers):
                    request = urllib.request.Request(origin + path, data=json.dumps(body).encode(),
                                                     headers={'Content-Type':'application/json', **headers}, method='POST')
                    try:
                        response = urllib.request.urlopen(request, timeout=3); status = response.status; response.close(); return status
                    except urllib.error.HTTPError as error: return error.code
                legacy = {'Authorization':'Bearer synthetic-vault-admin'}
                self.assertEqual(200, call('/api/secrets', {'name':'synthetic-readiness-grant', 'value':'original'}, legacy))
                owner = {'x-sss-trusted-proxy':'1', 'x-gptadmin-user':'owner', 'Origin':'https://pswd.bezrabotnyi.com',
                         'x-forwarded-host':'pswd.bezrabotnyi.com', 'x-forwarded-proto':'https'}
                self.assertEqual(409, call('/api/readiness-grant', {'name':'synthetic-readiness-grant', 'value':'replacement', 'approve':True}, owner))
                req = urllib.request.Request(origin+'/api/secrets/synthetic-readiness-grant/value', headers=legacy)
                with urllib.request.urlopen(req, timeout=3) as response:
                    self.assertEqual('original', json.load(response)['value'])
            finally:
                process.terminate(); process.wait(timeout=5)

    def test_unknown_create_only_capability_denied(self):
        with tempfile.TemporaryDirectory(dir='/tmp/opencode') as home:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            origin = f'http://127.0.0.1:{port}'
            env = dict(os.environ, HOME=home, SSS_API_KEY='synthetic-vault-admin',
                       SSS_PORT=str(port), SSS_SERVER_URL=origin)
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
