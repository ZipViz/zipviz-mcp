// Compile and structurally verify the real host without executing it.
// No codesign, security, notarytool, Keychain API, owner UI, enrollment or installation.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

if (process.platform !== 'darwin') throw new Error('Native host compilation requires macOS.');
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const scratch=mkdtempSync(join(realpathSync(tmpdir()),'zipviz-unsigned-host-'));
chmodSync(scratch,0o700);
const env={...process.env,CLANG_MODULE_CACHE_PATH:join(scratch,'clang-cache'),
  SWIFTPM_MODULECACHE_OVERRIDE:join(scratch,'module-cache')};
const run=(command,args)=>execFileSync(command,args,{cwd:root,env,encoding:'utf8',
  stdio:['ignore','pipe','pipe'],timeout:300000,maxBuffer:8*1024*1024});
try {
  const options=['--package-path',join(root,'native/SignerHost'),'--scratch-path',join(scratch,'build'),
    '--cache-path',join(scratch,'cache'),'--config-path',join(scratch,'config'),
    '--security-path',join(scratch,'security'),'--disable-keychain','--disable-netrc',
    '--configuration','release','--disable-get-task-allow-entitlement','--arch','arm64','--product','zipviz-signer',
    '-Xlinker','-no_adhoc_codesign'];
  run('/usr/bin/swift',['build',...options]);
  const bin=run('/usr/bin/swift',['build',...options,'--show-bin-path']).trim();
  const executable=join(scratch,'zipviz-signer');
  copyFileSync(realpathSync(join(bin,'zipviz-signer')),executable);
  chmodSync(executable,0o755);
  const bundle=join(scratch,'ZipVizSigner.app'),cli=join(root,'scripts/macos-signer/package.mjs');
  const built=JSON.parse(run(process.execPath,[cli,'build','--executable',executable,'--output',bundle,
    '--version','0.0.0','--team-id','ABCDE12345','--arch','arm64']));
  const verified=JSON.parse(run(process.execPath,[cli,'verify','--bundle',bundle]));
  for(const result of [built,verified]){
    assert.equal(result.mode,'unsigned');assert.equal(result.fixture,false);
    assert.equal(result.bundleIdentifier,'ai.zipviz.signer');
    assert.equal(result.signaturePresent,false);assert.deepEqual(result.architectures,['arm64']);
  }
  run('/usr/bin/plutil',['-lint',join(bundle,'Contents/Info.plist')]);
  assert.equal(run('/usr/bin/xcrun',['lipo','-archs',executable]).trim(),'arm64');
  assert.doesNotMatch(run('/usr/bin/xcrun',['otool','-l',executable]),/\bLC_CODE_SIGNATURE\b/);
  console.log(JSON.stringify({result:'passed',mode:'unsigned',productionSourceCompiled:true,
    architectures:['arm64'],executableSha256:createHash('sha256').update(readFileSync(executable)).digest('hex'),
    signaturePresent:false,hostExecuted:false,keychainAccessPerformed:false,signingPerformed:false,
    notarizationPerformed:false,installed:false}));
} finally { rmSync(scratch,{recursive:true,force:true}); }
