'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const tls = require('node:tls');
const https = require('node:https');
const mqtt = require('mqtt-packet');
const { spawn, execFileSync } = require('node:child_process');
const revocationEnvironment = require('./revocation-test-setup');

test('real broker challenges the authenticated device before publishing a commission command', { timeout: 30000 }, async t => {
  const src = path.resolve(__dirname, '..');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'commission-integration-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const name of ['mqtt.js', 'mqtt-client-trust.js', 'mqtt-service-policy.js', 'mqtt-revocation.js', 'service-rotation.js', 'service-certificate-policy.js', 'tr069-client-policy-api.js', 'tr069-issuer-api.js', 'tr069-token-renewer.js', 'idevid-issuer.js', 'idevid-token-renewer.js', 'commission-token.js', 'operational-client-ca.pem', 'log-tail.js', 'ssh-sign-policy.js', 'ssh-plane-policy.js', 'ssh-user-tokens.js', 'clamav-api.js', 'commission-readiness.js', 'package.json']) {
    fs.copyFileSync(path.join(src, name), path.join(dir, name));
  }
  fs.symlinkSync(path.join(src, 'node_modules'), path.join(dir, 'node_modules'), 'dir');
  fs.mkdirSync(path.join(dir, 'certs'));
  const run = args => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  run(['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost',
    '-keyout','certs/privkey.pem','-out','certs/fullchain.pem']);
  fs.copyFileSync(path.join(dir,'certs/fullchain.pem'),path.join(dir,'certs/root-ca.crt'));
  fs.copyFileSync(path.join(dir,'certs/fullchain.pem'),path.join(dir,'certs/intermediate-ca.crt'));
  run(['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Factory CA',
    '-keyout','ca.key','-out','certs/idevid-ca.crt']);
  run(['req','-newkey','rsa:2048','-nodes','-subj','/CN=kms-123.factory.example',
    '-keyout','device.key','-out','device.csr']);
  run(['x509','-req','-in','device.csr','-CA','certs/idevid-ca.crt','-CAkey','ca.key',
    '-CAcreateserial','-out','device.crt','-days','1']);
  for (const prefix of ['operational', 'old']) {
    run(['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj',`/CN=${prefix} CA`,
      '-keyout',`${prefix}-ca.key`,'-out',`certs/${prefix}-ca.crt`, '-addext','basicConstraints=critical,CA:TRUE',
      '-addext','keyUsage=critical,keyCertSign,cRLSign']);
    run(['req','-newkey','rsa:2048','-nodes','-subj',`/CN=${prefix}-client`,
      '-keyout',`${prefix}-client.key`,'-out',`${prefix}-client.csr`]);
    run(['x509','-req','-in',`${prefix}-client.csr`,'-CA',`certs/${prefix}-ca.crt`,
      '-CAkey',`${prefix}-ca.key`,'-CAcreateserial','-out',`${prefix}-client.crt`,'-days','1']);
  }
  for (const service of ['mqtt', 'tr069']) {
    const name = `kms-123.${service}-client.csyang.org`;
    run(['req','-newkey','rsa:2048','-nodes','-subj',`/CN=${name}`,
      '-keyout',`${service}-client.key`,'-out',`${service}-client.csr`]);
    fs.writeFileSync(path.join(dir, `${service}.ext`), `extendedKeyUsage=clientAuth\nsubjectAltName=DNS:${name},URI:urn:wnc:device:IQ9075-123:service:${service}\n`);
    run(['x509','-req','-in',`${service}-client.csr`,'-CA','certs/operational-ca.crt',
      '-CAkey','operational-ca.key','-CAcreateserial','-out',`${service}-client.crt`,
      '-days','1','-extfile',`${service}.ext`]);
  }
  fs.copyFileSync(path.join(dir,'certs/old-ca.crt'),path.join(dir,'certs/root-ca.crt'));
  run(['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost',
    '-addext','subjectAltName=IP:127.0.0.1','-keyout','vault.key','-out','vault.crt']);
  const tokenFile=path.join(dir,'vault-commission.token');
  fs.writeFileSync(tokenFile,'fixture-commission-token\n',{mode:0o600});
  const rotationDir=path.join(dir,'commission-state','service-rotation');
  fs.mkdirSync(rotationDir,{recursive:true,mode:0o700});
  const rotationKey='a'.repeat(64);
  fs.writeFileSync(path.join(rotationDir,'operator.key'),rotationKey,{mode:0o600});
  const roles=['HOST_ADMIN','AUDITOR','OT_ADMIN','OT_OPERATOR','DMZ_ADMIN','IT_ADMIN'];
  const sshEnv={SSH_SIGN_API_KEY:'fixture-ssh-key'};
  for (const role of roles) {
    const file=path.join(dir,`ssh-${role}.token`);
    fs.writeFileSync(file,`token-${role}\n`,{mode:0o600});
    sshEnv[`VAULT_SSH_USER_TOKEN_${role}_FILE`]=file;
    sshEnv[`VAULT_SSH_USER_ROLE_${role}`]=role.toLowerCase().replaceAll('_','-')+'-login';
  }
  for (const plane of ['HOST','OTNS','DMZNS','ITNS']) sshEnv[`VAULT_SSH_USER_MOUNT_${plane}`]=`ssh_user_${plane.toLowerCase()}`;
  const vaultCalls=[];
  const vault=https.createServer({key:fs.readFileSync(path.join(dir,'vault.key')),
    cert:fs.readFileSync(path.join(dir,'vault.crt'))},(req,res)=>{
    const call = {path:req.url,token:req.headers['x-vault-token']};
    vaultCalls.push(call);
    let rawBody = '';
    req.on('data', chunk => { rawBody += chunk; });
    req.on('end',()=>{
      call.body = rawBody ? JSON.parse(rawBody) : undefined;
      if(req.url==='/v1/auth/token/renew-self') return res.end(JSON.stringify({auth:{renewable:true,lease_duration:2592000}}));
      if(req.url==='/v1/auth/approle/role/my-app-role/role-id') return res.end(JSON.stringify({data:{role_id:'fixture-role'}}));
      if(req.url==='/v1/auth/approle/role/my-app-role/secret-id') return res.end(JSON.stringify({data:{secret_id:'fixture-secret'}}));
      if(/^\/v1\/ssh_user_[a-z]+\/sign\//.test(req.url)) return res.end(JSON.stringify({data:{signed_key:'ssh-ed25519-cert-v01@openssh.com fixture'}}));
      res.writeHead(404).end();
    });
  });
  await new Promise(resolve=>vault.listen(0,'127.0.0.1',resolve));
  const revocationEnv = revocationEnvironment(dir, path.join(dir, 'certs/operational-ca.crt'),
    path.join(dir, 'operational-ca.key'), `https://127.0.0.1:${vault.address().port}`);
  t.after(()=>new Promise(resolve=>vault.close(resolve)));
  const freePort = async () => {
    const s = net.createServer();
    await new Promise(resolve => s.listen(0,'127.0.0.1',resolve));
    const port = s.address().port;
    await new Promise(resolve => s.close(resolve));
    return port;
  };
  const httpPort = await freePort();
  const mqttPort = await freePort();
  const shim = path.join(dir,'listen.js');
  fs.writeFileSync(shim, `const net=require('node:net'); const old=net.Server.prototype.listen;
net.Server.prototype.listen=function(...a){if(typeof a[0]==='number'){a[0]=a[0]===3000?Number(process.env.TEST_HTTP_PORT):Number(process.env.TEST_MQTT_PORT);if(typeof a[1]==='function')a.splice(1,0,'127.0.0.1');else a[1]='127.0.0.1';}return old.apply(this,a);};\n`);
  const child = spawn(process.execPath, [path.join(dir,'mqtt.js')], {
    cwd:dir, stdio:['ignore','pipe','pipe'], env:{PATH:process.env.PATH, HOME:dir, NODE_OPTIONS:`--require=${shim}`,
      TEST_HTTP_PORT:String(httpPort), TEST_MQTT_PORT:String(mqttPort), IDEVID_ISSUE_API_KEY:'test-operator',
      IDEVID_CA_ISSUER_CN:'Factory CA', IDEVID_SUBJECT_SUFFIX:'factory.example',
      NODE_EXTRA_CA_CERTS:path.join(dir,'vault.crt'), VAULT_ADDR:`https://127.0.0.1:${vault.address().port}`,
      VAULT_COMMISSION_TOKEN_FILE:tokenFile, VAULT_COMMISSION_TOKEN:'legacy-token',
      ...sshEnv, ...revocationEnv,
      MQTT_OPERATIONAL_CA_FILE:path.join(dir,'certs','operational-ca.crt')}
  });
  let childOutput='';
  for (const stream of [child.stdout,child.stderr]) stream.on('data',chunk=>{ childOutput=(childOutput+chunk).slice(-10000); });
  t.after(() => { if (child.exitCode === null) child.kill('SIGTERM'); });
  const base=`http://127.0.0.1:${httpPort}`;
  for (let n=0; n<100; n++) {
    if (child.exitCode !== null) throw new Error(`server exited ${child.exitCode}: ${childOutput}`);
    try { if ((await fetch(`${base}/version`)).ok) break; } catch (_) {}
    await new Promise(resolve => setTimeout(resolve, 100));
    if (n===99) throw new Error('server did not start');
  }
  const socket=tls.connect({host:'127.0.0.1',port:mqttPort,rejectUnauthorized:false,
    key:fs.readFileSync(path.join(dir,'device.key')),cert:fs.readFileSync(path.join(dir,'device.crt'))});
  t.after(() => socket.destroy());
  await new Promise((resolve,reject) => { socket.once('secureConnect',resolve); socket.once('error',reject); });
  const parser=mqtt.parser(); socket.on('data',chunk=>parser.parse(chunk));
  const send=packet=>socket.write(mqtt.generate(packet));
  let reportReady=true, commands=0, commissionResult, rotations=0;
  const subscribed = new Promise(resolve => parser.on('packet', packet => {
    if (packet.cmd==='connack') send({cmd:'subscribe',messageId:1,qos:1,subscriptions:[
      {topic:'commission/kms-123/readiness-request',qos:0},{topic:'commission/kms-123/command',qos:0},
      {topic:'commission/kms-123/result',qos:0},{topic:'kms/+/rotate-operational/v1',qos:0}]});
    if (packet.cmd==='suback') resolve();
    if (packet.cmd==='publish' && packet.topic.endsWith('/readiness-request')) {
      const request=JSON.parse(packet.payload.toString());
      send({cmd:'publish',topic:'commission/kms-123/readiness-response',qos:0,
        payload:JSON.stringify({version:1,request_id:request.request_id,ready:reportReady})});
    }
    if (packet.cmd==='publish' && packet.topic.endsWith('/command')) commands++;
    if (packet.cmd==='publish' && packet.topic.endsWith('/result')) commissionResult=JSON.parse(packet.payload.toString());
    if (packet.cmd==='publish' && packet.topic.endsWith('/rotate-operational/v1')) {
      assert.equal(packet.topic, 'kms/kms-123/rotate-operational/v1');
      assert.equal(packet.retain, false);
      rotations++;
      const {request_id,service}=JSON.parse(packet.payload.toString());
      send({cmd:'publish',topic:'commission/kms-123/service-rotation-status',qos:0,
        payload: JSON.stringify({version:1,request_id,service,state:'completed',selection_confirmed:true,reloaded:true})});
    }
  }));
  send({cmd:'connect',protocolId:'MQTT',protocolVersion:4,clientId:'factory-test',clean:true,keepalive:30});
  await subscribed;
  const rotateHeaders={'Content-Type':'application/json','X-Service-Rotation-Key':rotationKey};
  const rotate=(service, id, headers=rotateHeaders, device='kms-123')=>fetch(`${base}/api/rotate/${device}`,{
    method:'POST',headers,body:JSON.stringify({service,request_id:id})});
  assert.equal((await rotate('tr069-client','denied',{'Content-Type':'application/json'})).status,403);
  assert.equal((await rotate('tr069-client','foreign',rotateHeaders,'kms-456')).status,202);
  for (const service of ['ldap-dmz','ldap-it','syslog','tr069-client']) {
    const response=await rotate(service,`fixture-${service}`);
    assert.ok([200,202].includes(response.status));
    const statusUrl=response.headers.get('location');
    let record;
    for (let n=0;n<30;n++) {
      record=await (await fetch(base+statusUrl,{headers:rotateHeaders})).json();
      if (record.state==='completed') break;
      await new Promise(resolve=>setTimeout(resolve,25));
    }
    assert.equal(record.state,'completed');
    assert.equal(record.service,service);
    assert.equal(record.reloaded,true);
    assert.equal((await rotate(service,`fixture-${service}`)).status,200);
  }
  assert.equal(rotations,4);
  assert.equal((await rotate('syslog','fixture-tr069-client')).status,409);
  const post=key=>fetch(`${base}/api/v1/devices/kms-123/commission-commands`,{method:'POST',
    headers:{'Content-Type':'application/json','X-Commission-Command-Key':'test-operator','Idempotency-Key':key},body:'{}'});
  reportReady=false;
  assert.equal((await post('not-ready')).status,409);
  assert.equal(commands,0);
  reportReady=true;
  assert.equal((await post('ready')).status,202);
  for (let n=0; n<20 && commands===0; n++) await new Promise(resolve=>setTimeout(resolve,25));
  assert.equal(commands,1);
  send({cmd:'publish',topic:'commission/kms-123/request',qos:0,payload:JSON.stringify({device_id:'kms-123'})});
  for (let n=0; n<100 && !commissionResult; n++) await new Promise(resolve=>setTimeout(resolve,25));
  assert.deepEqual(commissionResult,{role_id:'fixture-role',secret_id:'fixture-secret'});
  const operations=vaultCalls.filter(call=>call.path.includes('/auth/approle/'));
  assert.deepEqual(operations.map(call=>call.path),['/v1/auth/approle/role/my-app-role/role-id','/v1/auth/approle/role/my-app-role/secret-id']);
  assert.ok(operations.every(call=>call.token==='fixture-commission-token'));
  const publicKey='ssh-ed25519 '+Buffer.alloc(32,1).toString('base64');
  for (const [plane,role,expected] of [
    ['host','host-admin','HOST_ADMIN'],['host','auditor','AUDITOR'],
    ['dmzns','host-admin','HOST_ADMIN'],['dmzns','auditor','AUDITOR'],
    ['dmzns','ot-admin','OT_ADMIN'],['dmzns','ot-operator','OT_OPERATOR'],
    ['dmzns','dmz-admin','DMZ_ADMIN'],['otns','ot-admin','OT_ADMIN'],
    ['otns','ot-operator','OT_OPERATOR'],['itns','it-admin','IT_ADMIN']]) {
    const response=await fetch(`${base}/api/ssh-sign/${plane}`,{method:'POST',
      headers:{'Content-Type':'application/json','X-SSH-Sign-Key':'fixture-ssh-key'},
      body:JSON.stringify({public_key:publicKey,role,device_id:'kms-123',engineer_id:'test-user'})});
    assert.equal(response.status,200,`${plane}/${role}`);
    const used=vaultCalls.at(-1);
    assert.equal(used.path,`/v1/ssh_user_${plane}/sign/${role}-login`);
    assert.equal(used.token,`token-${expected}`);
    const account = 'operator02';
    const bound = await fetch(`${base}/api/v2/ssh-sign/${plane}`, { method:'POST',
      headers:{'Content-Type':'application/json','X-SSH-Sign-Key':'fixture-ssh-key'},
      body:JSON.stringify({public_key:publicKey,role,device_id:'kms-123',engineer_id:account,login_account:account}) });
    assert.equal(bound.status, 200, `v2 ${plane}/${role}`);
    const certificate = await bound.json();
    assert.equal(certificate.principal, `${role}:${account}@kms-123`);
    assert.equal(certificate.login_account, account);
    assert.equal(certificate.plane, plane);
    assert.equal(vaultCalls.at(-1).body.valid_principals, certificate.principal);
    const before = vaultCalls.length;
    const missing = await fetch(`${base}/api/v2/ssh-sign/${plane}`, { method:'POST',
      headers:{'Content-Type':'application/json','X-SSH-Sign-Key':'fixture-ssh-key'},
      body:JSON.stringify({public_key:publicKey,role,device_id:'kms-123',engineer_id:account}) });
    assert.equal(missing.status, 400);
    assert.equal(vaultCalls.length, before, 'missing account never reaches Vault');
  }
  async function brokerAccepts(prefix, port = mqttPort) {
    const basename = prefix === 'device' ? 'device' : `${prefix}-client`;
    const client=tls.connect({host:'127.0.0.1',port,rejectUnauthorized:false,
      key:fs.readFileSync(path.join(dir,`${basename}.key`)),
      cert:fs.readFileSync(path.join(dir,`${basename}.crt`))});
    return await new Promise(resolve => {
      let done=false;
      const finish=value=>{ if (!done) { done=true; clearTimeout(timer); client.destroy(); resolve(value); } };
      const timer=setTimeout(()=>finish(false),5000);
      const packets=mqtt.parser(); client.on('data', chunk=>packets.parse(chunk));
      packets.on('packet', packet=>{ if (packet.cmd==='connack') finish(packet.returnCode===0); });
      client.on('secureConnect',()=>client.write(mqtt.generate({cmd:'connect',protocolId:'MQTT',
        protocolVersion:4,clientId:`${prefix}-test`,clean:true,keepalive:30})));
      client.on('error',()=>finish(false)); client.on('close',()=>finish(false));
    });
  }
  assert.equal(await brokerAccepts('operational'), true, 'new operational client CA is trusted');
  assert.equal(await brokerAccepts('old'), false, 'old operational client CA is rejected');
  assert.equal(await brokerAccepts('mqtt'), true, 'MQTT service identity is accepted');
  assert.equal(await brokerAccepts('tr069'), false, 'same-root TR-069 identity is rejected');
  const generated = await fetch(base+'/api/rotate/kms-123', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({service:'fixture'})});
  assert.match((await generated.json()).delivered_payload.request_id,/^[0-9a-f-]{36}$/);
  const explicit = await fetch(base+'/api/rotate/kms-123', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({service:'fixture',request_id:'stable-operator-id'})});
  assert.equal((await explicit.json()).delivered_payload.request_id,'stable-operator-id');
  const strictHttpPort = await freePort(), strictMqttPort = await freePort();
  const strictChild = spawn(process.execPath, [path.join(dir, 'mqtt.js')], {
    cwd: dir, stdio: 'ignore', env: { PATH: process.env.PATH, HOME: dir, NODE_OPTIONS: `--require=${shim}`,
      TEST_HTTP_PORT: String(strictHttpPort), TEST_MQTT_PORT: String(strictMqttPort),
      MQTT_OPERATIONAL_CA_FILE: path.join(dir, 'certs', 'operational-ca.crt'),
      ...revocationEnv, NODE_EXTRA_CA_CERTS: path.join(dir, 'vault.crt'),
      MQTT_SERVICE_SAN_MODE: 'strict', IDEVID_CA_ISSUER_CN: 'Factory CA', IDEVID_SUBJECT_SUFFIX: 'factory.example' }
  });
  t.after(() => { if (strictChild.exitCode === null) strictChild.kill('SIGTERM'); });
  for (let n=0; n<100; n++) {
    if (strictChild.exitCode !== null) throw new Error(`strict server exited ${strictChild.exitCode}`);
    try { if ((await fetch(`http://127.0.0.1:${strictHttpPort}/version`)).ok) break; } catch (_) {}
    await new Promise(resolve => setTimeout(resolve, 100));
    if (n===99) throw new Error('strict server did not start');
  }
  assert.equal(await brokerAccepts('mqtt', strictMqttPort), true, 'strict mode accepts MQTT URI');
  assert.equal(await brokerAccepts('device', strictMqttPort), true, 'strict mode accepts factory IDevID');
  assert.equal(await brokerAccepts('operational', strictMqttPort), false, 'strict mode rejects legacy operational leaf');
  assert.equal(await brokerAccepts('tr069', strictMqttPort), false, 'strict mode rejects TR-069 URI');
  // The live combined broker accepts both identities. A separate operational
  // listener proves it can trust LDevID while rejecting a factory IDevID.
  const operationalOnly=tls.createServer({
    key:fs.readFileSync(path.join(dir,'certs/privkey.pem')),
    cert:fs.readFileSync(path.join(dir,'certs/fullchain.pem')),
    ca:fs.readFileSync(path.join(dir,'certs/operational-ca.crt')),
    requestCert:true,rejectUnauthorized:true
  }, peer=>peer.end('accepted'));
  await new Promise(resolve=>operationalOnly.listen(0,'127.0.0.1',resolve));
  t.after(()=>operationalOnly.close());
  async function operationalListenerAccepts(key,cert) {
    return await new Promise(resolve=>{
      const peer=tls.connect({host:'127.0.0.1',port:operationalOnly.address().port,rejectUnauthorized:false,
        key:fs.readFileSync(path.join(dir,key)),cert:fs.readFileSync(path.join(dir,cert))});
      let done=false;
      const finish=value=>{if(!done){done=true;clearTimeout(timer);peer.destroy();resolve(value);}};
      const timer=setTimeout(()=>finish(false),5000);
      peer.on('data',data=>finish(data.toString()==='accepted'));
      peer.on('error',()=>finish(false)); peer.on('close',()=>finish(false));
    });
  }
  assert.equal(await operationalListenerAccepts('operational-client.key','operational-client.crt'),true);
  assert.equal(await operationalListenerAccepts('device.key','device.crt'),false);
});
