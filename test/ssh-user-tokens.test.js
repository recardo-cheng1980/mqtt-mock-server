'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { ROLES, userSigningToken, renewUserToken } = require('../ssh-user-tokens');
const { resolvePlaneUserSignRequest } = require('../ssh-plane-policy');

test('each SSH role uses a private token file, with explicit legacy compatibility', async t => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'ssh-user-token-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost',
    '-addext','subjectAltName=IP:127.0.0.1','-keyout','server.key','-out','server.crt'],{cwd:dir,stdio:'ignore'});
  const read=n=>fs.readFileSync(path.join(dir,n));
  const env={};
  for (const role of ROLES) {
    const name=`VAULT_SSH_USER_TOKEN_${role}`; const file=path.join(dir,role+'.token');
    fs.writeFileSync(file,`file-${role}\n`,{mode:0o600}); env[name]='old-'+role; env[name+'_FILE']=file;
    assert.equal(userSigningToken(env,name),'file-'+role);
    assert.equal(userSigningToken({[name]:'legacy'},name),'legacy');
  }
  const target='VAULT_SSH_USER_TOKEN_HOST_ADMIN', original=env[target+'_FILE'];
  env[target+'_FILE']=path.join(dir,'missing'); assert.throws(()=>userSigningToken(env,target));
  env[target+'_FILE']=original; fs.chmodSync(original,0o644); assert.throws(()=>userSigningToken(env,target));
  fs.chmodSync(original,0o600); const link=path.join(dir,'link'); fs.symlinkSync(original,link);
  env[target+'_FILE']=link; assert.throws(()=>userSigningToken(env,target)); env[target+'_FILE']=original;
  assert.throws(()=>userSigningToken({},'VAULT_SSH_USER_TOKEN_ROOT'));
  Object.assign(env,{VAULT_SSH_USER_MOUNT_HOST:'ssh_user_host',VAULT_SSH_USER_ROLE_HOST_ADMIN:'host-admin-login'});
  const body={public_key:'ssh-ed25519 '+Buffer.alloc(32,1).toString('base64'),role:'host-admin',device_id:'kms-123',engineer_id:'test'};
  assert.equal(resolvePlaneUserSignRequest('host',body,env).vaultToken,'file-HOST_ADMIN');
  env[target+'_FILE']=path.join(dir,'missing');
  assert.throws(()=>resolvePlaneUserSignRequest('host',body,env), e=>e.statusCode===503);
  env[target+'_FILE']=original;
  const seen=[]; let failRole='';
  const server=https.createServer({key:read('server.key'),cert:read('server.crt')},(req,res)=>{
    const token=req.headers['x-vault-token']; seen.push(token); req.resume();
    req.on('end',()=>res.writeHead(token==='file-'+failRole?403:200).end(JSON.stringify({auth:{renewable:true,lease_duration:2592000}})));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  env.VAULT_ADDR=`https://127.0.0.1:${server.address().port}`;
  const req=(url,options,callback)=>https.request(url,{...options,ca:read('server.crt')},callback);
  failRole='AUDITOR';
  for (const role of ROLES) assert.equal(await renewUserToken(env,role,req),role!==failRole);
  assert.deepEqual(seen,ROLES.map(role=>'file-'+role));
  assert.equal(await renewUserToken(env,'ROOT',req),false);
  assert.equal(await renewUserToken({VAULT_ADDR:env.VAULT_ADDR,VAULT_SSH_USER_TOKEN_HOST_ADMIN:'legacy'},'HOST_ADMIN',req),false);
});
