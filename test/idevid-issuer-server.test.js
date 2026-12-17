'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');

test('real IDevID API uses file token and issuer-bounded TTL', { timeout: 30000 }, async t => {
  const src = path.resolve(__dirname, '..');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'idevid-api-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const name of ['mqtt.js','mqtt-client-trust.js','mqtt-service-policy.js', 'mqtt-revocation.js','service-rotation.js','service-certificate-policy.js',
    'tr069-client-policy-api.js','tr069-issuer-api.js','tr069-token-renewer.js','idevid-issuer.js','idevid-token-renewer.js', 'commission-token.js',
    'operational-client-ca.pem','log-tail.js','ssh-sign-policy.js','ssh-plane-policy.js', 'ssh-user-tokens.js','clamav-api.js','commission-readiness.js','package.json']) {
    fs.copyFileSync(path.join(src,name),path.join(dir,name));
  }
  fs.symlinkSync(path.join(src,'node_modules'),path.join(dir,'node_modules'),'dir');
  fs.mkdirSync(path.join(dir,'certs'));
  const run=args=>execFileSync('openssl',args,{cwd:dir,stdio:'ignore'});
  for (const name of ['issuer','operational']) run(['req','-x509','-newkey','rsa:2048','-nodes','-days','5',
    '-subj',`/CN=${name}`, '-addext','basicConstraints=critical,CA:TRUE',
    '-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',`${name}.key`,'-out',`${name}.crt`]);
  const read=name=>fs.readFileSync(path.join(dir,name));
  for (const name of ['privkey.pem']) fs.copyFileSync(path.join(dir,'issuer.key'),path.join(dir,'certs',name));
  for (const name of ['fullchain.pem','root-ca.crt','intermediate-ca.crt','idevid-ca.crt'])
    fs.copyFileSync(path.join(dir,'issuer.crt'),path.join(dir,'certs',name));
  const token=path.join(dir,'token'); fs.writeFileSync(token,'fixture-vault-token\n',{mode:0o600});
  let signed;
  const vault=https.createServer({key:read('issuer.key'),cert:read('issuer.crt')},(req,res)=>{
    let body=''; req.on('data',chunk=>body+=chunk); req.on('end',()=>{
      if (req.url==='/v1/pki_idevid/ca/pem') return res.end(read('issuer.crt'));
      if (req.url==='/v1/auth/token/renew-self') return res.end(JSON.stringify({auth:{renewable:true,lease_duration:2592000}}));
      if (req.url==='/v1/pki_idevid/sign/idevid') {
        signed={token:req.headers['x-vault-token'],body:JSON.parse(body)};
        return res.end(JSON.stringify({data:{certificate:'fixture-cert',ca_chain:[],serial_number:'01'}}));
      }
      res.writeHead(404).end();
    });
  });
  await new Promise(resolve=>vault.listen(0,'127.0.0.1',resolve));
  t.after(()=>new Promise(resolve=>vault.close(resolve)));
  const listener=net.createServer(); await new Promise(resolve=>listener.listen(0,'127.0.0.1',resolve));
  const httpPort=listener.address().port; await new Promise(resolve=>listener.close(resolve));
  const shim=path.join(dir,'listen.js');
  fs.writeFileSync(shim,`const net=require('node:net');const old=net.Server.prototype.listen;net.Server.prototype.listen=function(...a){if(typeof a[0]==='number'){a[0]=a[0]===3000?Number(process.env.TEST_HTTP_PORT):0;if(typeof a[1]==='function')a.splice(1,0,'127.0.0.1');else a[1]='127.0.0.1';}return old.apply(this,a)};\n`);
  const child=spawn(process.execPath,[path.join(dir,'mqtt.js')],{cwd:dir,stdio:'ignore',env:{PATH:process.env.PATH,HOME:dir,
    NODE_OPTIONS:`--require=${shim}`,NODE_EXTRA_CA_CERTS:path.join(dir,'issuer.crt'),TEST_HTTP_PORT:String(httpPort),
    MQTT_OPERATIONAL_CA_FILE:path.join(dir,'operational.crt'),VAULT_ADDR:`https://127.0.0.1:${vault.address().port}`,
    VAULT_IDEVID_PKI_TOKEN_FILE:token,VAULT_IDEVID_TTL:'87600h',IDEVID_ISSUE_API_KEY:'fixture-operator',
    IDEVID_SUBJECT_SUFFIX:'factory.example'}});
  t.after(()=>{if(child.exitCode===null)child.kill('SIGTERM');});
  const base=`http://127.0.0.1:${httpPort}`;
  for(let n=0;n<100;n++){
    if(child.exitCode!==null)throw new Error(`server exited ${child.exitCode}`);
    try { if((await fetch(base+'/version')).ok) break; } catch (_) {}
    if(n===99)throw new Error('server did not start');
    await new Promise(resolve=>setTimeout(resolve,100));
  }
  const response=await fetch(base+'/api/idevid-issue/kms-123',{method:'POST',
    headers:{'Content-Type':'application/json','X-IDevID-Issue-Key':'fixture-operator'},
    body:JSON.stringify({csr:'-----BEGIN CERTIFICATE REQUEST----- fixture'})});
  assert.equal(response.status,200);
  assert.equal((await response.json()).certificate,'fixture-cert');
  assert.equal(signed.token,'fixture-vault-token');
  assert.equal(signed.body.common_name,'kms-123.factory.example');
  const ttl=Number(signed.body.ttl.replace(/s$/,''));
  assert.ok(ttl>3*86400 && ttl<5*86400);
  child.kill('SIGTERM'); await new Promise(resolve=>child.once('exit',resolve));
});
