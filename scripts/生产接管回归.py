#!/usr/bin/env python3
"""Native production paths under the original unprivileged LuCI namespace.

Uses the actual staged scripts, fixed paths, UCI transaction and real pinned
LuCI/CSRF. No host installation, host service change or remote provider calls.
"""
import argparse,ast,base64,fcntl,hashlib,http.client,http.server,importlib.util,json,os,shutil,subprocess,sys,tempfile,threading,time,unittest
from ipaddress import IPv6Address
from pathlib import Path
from urllib.parse import urlencode
from project import ROOT
from production_runtime import payload,stage,stage_package,stage_installed
from ddns_wan_regressions import WANRecovery
spec=importlib.util.spec_from_file_location('production_web',ROOT/'scripts/工程网页回归.py')
web=importlib.util.module_from_spec(spec);spec.loader.exec_module(web)
rpc,luci,STATE=web.rpc,web.luci,web.STATE
BASE='/cgi-bin/luci/admin/services/homegate';PAGE=BASE+'/maintenance'
NGINX=ROOT/'build/nginx';FIXTURE=ROOT/'build/nginx-fixture';PROXY=False;INSTALLED=None
WOL=ROOT/'build/wol';WOL_FIXTURE=ROOT/'build/wol-fixture';ACTIONS=False
ACTION_GROUPS=('cli_actions','web_access_actions','web_maintenance_actions','daemon_proxy')
FIRMWARE_JOB_GROUPS=('migration','backup','rollback','recovery','cold_config_recovery','web_owner_refusal','cli_ddns','cli_ddns_unknown','cli_ddns_batch','daemon_ddns','daemon_proxy','daemon_maintenance','daemon_certificate_retry',
                     'cli_acme','cli_acme_unknown','cli_acme_legacy_account_preflight','cli_acme_legacy_account_import','daemon_acme','web_acme','web_unknown','web_certificate','web_certificate_environment')

def bundled_install():
    return INSTALLED is not None and (INSTALLED/'usr/libexec/homegate/components').is_dir()


def fixture_component(state, name):
    if bundled_install():
        return state/'libexec/homegate/components'/('wol-send' if name=='send' else name)
    return state/'libexec'/('homegate-wol' if name=='send' else 'homegate-nginx')/name


def setup_state(s, *, bin_ubus=False, switchable_setsid=False, cold_config=False, management_dns=False, account_import=False):
    web.setup_state(s)
    if account_import:
        shutil.copyfile(ROOT/'packaging/components/homegate-atomic/src/rename.c',s/'account-rename.c')
        subprocess.run(['cc','-O2','-std=c11','-Wall','-Wextra','-Werror','-o',str(s/'account-rename-real'),str(s/'account-rename.c')],
                       check=True,timeout=20)
    if management_dns:
        (s/'etc/hosts').write_text('127.0.0.1 localhost\n::1 localhost\n2001:db8::2 router.example.test router.example.test.\n')
    if cold_config:
        shutil.copyfile('/proc/sys/kernel/random/boot_id', s/'boot-id')
    if switchable_setsid:
        launcher=s/'fixture-setsid'
        launcher.write_text('#!/bin/sh\nexec /usr/sbin/busybox setsid "$@"\n')
        launcher.chmod(0o755)
        for name in ('tools/setsid','usr-bin/setsid'):
            (s/name).unlink(missing_ok=True)
            (s/name).symlink_to('/teststate/fixture-setsid')
    if bin_ubus:
        ubus=s/'tools/ubus'
        ubus.write_text('''#!/bin/sh
[ ! -e /teststate/ubus-refuse ] || exit 1
case "$*" in
    '-t 2 -S call service list {"name":"homegate"}') printf '{"homegate":{}}\\n';;
    '-t 2 -S call service list {"name":"homegate","verbose":true}') printf '{"homegate":{"triggers":[]}}\\n';;
    'call network.interface.wan6 status') printf '{}\\n';;
    *) exit 99;;
esac
''')
        ubus.rename(s/'usr-bin/ubus')
        sleep=s/'tools/sleep'
        sleep.unlink(missing_ok=True)
        sleep.write_text('''#!/bin/sh
case "$1" in ''|*[!0-9]*) exit 1;; esac
printf '%s\\n' "$1" >> /teststate/integer-sleep-calls
exec /usr/sbin/busybox sleep "$@"
''')
        sleep.chmod(0o755)
    # The guest's /bin points at the private /usr/bin. Expose the same pinned
    # BusyBox ash there for the native session launcher's fixed /bin/ash path.
    ash=s/'usr-bin/ash'
    if ash.is_symlink():
        ash.unlink()
    ash.symlink_to('/usr/sbin/ash')
    curl=s/'curl-fixture';raw=curl.read_text();anchor="p=Path(sys.argv[sys.argv.index('--config')+1]);raw=p.read_text()"
    injected="""if '/.homegate-' in sys.argv[-1] and sys.argv[-1].startswith('http://127.0.0.1:'):
 from urllib.request import urlopen
 for option in ('--connect-timeout','--max-time'):
  if float(sys.argv[sys.argv.index(option)+1])<=1:sys.exit(28)
 try:
  with urlopen(sys.argv[-1],timeout=.35) as response: sys.stdout.buffer.write(response.read(128))
 except OSError: sys.exit(1)
 sys.exit(0)
if '--config' not in sys.argv:
 u=sys.argv[-1];assert u in ['https://acme-v02.api.letsencrypt.org/directory','https://acme-staging-v02.api.letsencrypt.org/directory']
 host=u.rsplit('/',1)[0];bad=Path('/teststate/ca-bad').exists()
 print(json.dumps({'newNonce':('https://foreign.invalid' if bad else host)+'/nonce','newAccount':host+'/account','newOrder':host+'/order'}));sys.exit(0)
"""
    signed="""
if Path('/teststate/private-provider-fixture').exists():
 if 'alidns.aliyuncs.com' in raw:
  assert 'Signature' in raw
  if 'DescribeDomainRecords' in raw:
   assert 'DomainName=example.test' in raw and 'Type=AAAA' in raw
   rows=[{'RecordId':str(i),'RR':rr,'Type':'AAAA','DomainName':'example.test'} for i,rr in enumerate(['www','www','@','unmanaged','*'],1)]
   data={'TotalCount':len(rows),'DomainRecords':{'Record':rows}}
  else:
   assert 'DescribeDomains' in raw
   data={'TotalCount':1,'Domains':{'Domain':[{'DomainName':'example.test'}]}}
  print(json.dumps(dict(data,RequestId='fixture',PageNumber=1,PageSize=100)));print('HGHTTP:200');sys.exit(0)
 if 'dnspod.tencentcloudapi.com' in raw:
  assert 'DescribeDomainList' in raw and 'TC3-HMAC-SHA256' in raw
  print(json.dumps({'Response':{'RequestId':'fixture','DomainCountInfo':{'DomainTotal':1},'DomainList':[{'Name':'example.test'}]}}));print('HGHTTP:200');sys.exit(0)
 if 'myhuaweicloud.com' in raw:
  assert '/v2/zones' in raw and 'SDK-HMAC-SHA256' in raw
  print(json.dumps({'zones':[{'id':'zone_1','name':'example.test.','zone_type':'public'}],'metadata':{'total_count':1}}));print('HGHTTP:200');sys.exit(0)
if Path('/teststate/aliyun-delete-fixture').exists() and 'alidns.aliyuncs.com' in raw:
 assert 'Signature' in raw
 with Path('/teststate/provider-calls').open('a') as log: log.write('aliyun\\n')
 mode=Path('/teststate/aliyun-delete-fixture')
 state=mode.read_text()
 rec={'RecordId':'123','DomainName':'example.test','RR':'www','Type':'AAAA','Value':'2001:db8::2','TTL':600,'Line':'default','Locked':False,'Status':'Enable'}
 code=200
 if state=='denied': out={'Code':'InvalidAccessKeyId.NotFound'};code=403
 elif 'DescribeSubDomainRecords' in raw:
  out={'TotalCount':int(state=='present'),'PageNumber':1,'PageSize':100,'DomainRecords':{'Record':[rec] if state=='present' else []}}
 elif 'DescribeDomainRecordInfo' in raw:
  assert state=='present';out=rec
 elif 'DeleteDomainRecord' in raw:
  assert state=='present' and 'RecordId=123' in raw
  mode.write_text('absent');out={'RecordId':rec['RecordId']}
 else: sys.exit(99)
 print(json.dumps(dict(out,RequestId='fixture')));print('HGHTTP:'+str(code));sys.exit(0)
if Path('/teststate/aliyun-update-fixture').exists() and 'alidns.aliyuncs.com' in raw:
 from urllib.parse import unquote
 import re
 assert 'Signature' in raw
 with Path('/teststate/provider-calls').open('a') as log: log.write('aliyun\\n')
 update=Path('/teststate/aliyun-update-confirmed')
 rec={'RecordId':'123','DomainName':'example.test','RR':'www','Type':'AAAA','Value':update.read_text() if update.exists() else '2001:db8::2','TTL':600,'Line':'default','Locked':False,'Status':'Enable'}
 if 'DescribeSubDomainRecords' in raw: out={'TotalCount':1,'PageNumber':1,'PageSize':100,'DomainRecords':{'Record':[rec]}}
 elif 'DescribeDomainRecordInfo' in raw: out=rec
 elif 'UpdateDomainRecord' in raw:
  value=unquote(re.search(r'[?&]Value=([^&"\\s]+)',raw)[1])
  assert (rec['Value'],value) in (('2001:db8::2','2001:db8::3'),('2001:db8::3','2001:db8::4'))
  update.write_text(value);out={'RecordId':rec['RecordId']}
 else: sys.exit(99)
 print(json.dumps(dict(out,RequestId='fixture')));print('HGHTTP:200');sys.exit(0)
"""
    assert anchor in raw;curl.write_text(raw.replace(anchor,injected+anchor+signed))
    if ACTIONS or PROXY:
        # Reuse the existing fixed external APNIC/RIPE transport fixture.
        source=ast.parse((ROOT/'scripts/工程代理回归.py').read_text())
        function=next(n for n in source.body if isinstance(n,ast.FunctionDef) and n.name=='setup_state')
        snippet=next(n.value.value for n in ast.walk(function) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='injected' for t in n.targets))
        raw=curl.read_text();anchor="if '--config' not in sys.argv:\n";assert raw.count(anchor)==1;curl.write_text(raw.replace(anchor,snippet+anchor))
    if ACTIONS:
        for name in ['br-lan','eth1','eth2']:(s/'wol-sys-net'/name).mkdir(parents=True)
        (s/'wol-sys-net/br-lan/brif').mkdir()
        for name in ['eth1','eth2']:(s/'wol-sys-net/br-lan/brif'/name).touch()
    tree=s/'native-installed'
    if INSTALLED:
        receipt=stage_installed(ROOT,INSTALLED,tree)
        (s/'native-package-stage.json').write_text(json.dumps(receipt))
        shutil.copytree(tree/'usr/lib/lua/luci/i18n',s/'i18n')
        # The pinned host LuCI has no catalog directory. Compose an identical
        # private library tree with that mount point; never alter the runtime.
        shutil.copytree(luci.LUA/'prefix/lib/lua/luci',s/'luci-library')
        (s/'luci-library/i18n').mkdir(exist_ok=True)
    else:stage(ROOT,tree)
    old=s/'libexec/homegate'
    assert old.resolve().parent==(s/'libexec').resolve() and old.is_dir() and not old.is_symlink()
    shutil.rmtree(old)
    shutil.copytree(tree/'usr/libexec/homegate',s/'libexec/homegate')
    if ACTIONS:
        component=fixture_component(s,'send');component.parent.mkdir(parents=True,exist_ok=True)
        component.write_text('#!/usr/bin/python3\nimport os,sys\nfrom pathlib import Path\np=Path("/teststate/wol-mode")\nos.environ["HOMEGATE_WOL_FIXTURE_MODE"]=p.read_text() if p.exists() else "ok"\nos.environ["LD_PRELOAD"]='+repr(str(WOL_FIXTURE/'transport.so'))+'\nos.execv('+repr(str(WOL/'send'))+',["send",*sys.argv[1:]])\n')
        component.chmod(0o755)
    for part,origin in [('controllers','controller'),('models','model'),('view','view')]:
        shutil.copytree(tree/('usr/lib/lua/luci/'+origin),s/part,dirs_exist_ok=True)
    shutil.copytree(tree/'www',s/'www',dirs_exist_ok=True)
    for dest in [s/'usr-bin/homegate',s/'tools/homegate']:
        if dest.exists() or dest.is_symlink():dest.unlink()
        shutil.copyfile(tree/'usr/bin/homegate',dest);dest.chmod(0o755)
    (s/'etc/homegate').mkdir(mode=0o700)
    (s/'etc/rc.d').mkdir(exist_ok=True)
    (s/'var-log').mkdir(mode=0o700)
    (s/'view/footer.htm').write_text('<!-- fixture footer -->\n')
    (s/'etc/.homegate-transition').mkdir(mode=0o700)
    (s/'etc/config/homegate').write_bytes((ROOT/'packaging/engineering/files/homegate_engineering.config').read_bytes())
    (s/'etc/config/homegate').chmod(0o600)
    for name in ['etc/init.d/homegate','etc/hotplug.d/iface/95-homegate']:
        dest=s/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(tree/name,dest);dest.chmod(0o755)
    # Assert independence from the established engineering deployment.
    (s/'engineering-before').write_bytes((s/'etc/config/homegate_engineering').read_bytes())
    (s/'etc/rc.common').write_text('''#!/bin/sh
script=$1;shift
procd_open_instance(){ :; }
procd_set_param(){ printf '%s\\n' "$*" >> /teststate/procd-api; }
procd_close_instance(){
 if [ -f /var/run/homegate/native-service.lock ];then
  exec 8>>/var/run/homegate/native-service.lock
  if ! flock -n 8;then exec 8>&-;return 0;fi
  exec 8>&-
 fi
 /usr/bin/homegate daemon </dev/null >/teststate/procd-daemon-output 2>&1 &
}
procd_add_reload_trigger(){ :; }
start(){ start_service; }
. "$script"
case "${1:-}" in start) start_service;;stop) stop_service;;reload) reload_service;;enable) enable;;disable) disable;;enabled) enabled;;*) exit 2;;esac
''');(s/'etc/rc.common').chmod(0o775 if bin_ubus else 0o755)
    if PROXY:
        (s/'etc/passwd').write_text((s/'etc/passwd').read_text()+'root:x:0:0:fixture:/tmp:/bin/false\n')
        (s/'etc/group').write_text((s/'etc/group').read_text()+'root:x:0:\n')
        component=fixture_component(s,'nginx');component.parent.mkdir(parents=True,exist_ok=True)
        component.write_text('#!/usr/bin/python3\nimport os,sys\na=sys.argv[1:]\nif "-g" in a:a[a.index("-g")+1]="daemon off; master_process on;"\nos.environ["LD_PRELOAD"]='+repr(str(FIXTURE/'same-credentials.so'))+'\nos.execv('+repr(str(NGINX/'nginx'))+',["nginx",*a])\n');component.chmod(0o755)
        (s/'tools/ip6tables').write_text((ROOT/'scripts/firewall-kernel-fixture.py').read_text().replace('HG_ENG_','HG_NATIVE_'));(s/'tools/ip6tables').chmod(0o755)
        (s/'fw-kernel.json').write_text(json.dumps({'nat':{'PREROUTING':[['-j','HOMEGATE_NAT']],'HOMEGATE_NAT':[['-j','RETURN']]},'filter':{'INPUT':[['-j','HOMEGATE_INPUT']],'HOMEGATE_INPUT':[['-j','RETURN']]}}))

class Native(web.Web):
    HTTP_RESPONSE_LIMIT = 262144

    def tearDown(self):
        owner=getattr(self,'owner',None)
        if owner and owner.poll() is None:
            subprocess.run(['/usr/bin/homegate','service-stop','--confirm'],capture_output=True,timeout=20)
            owner.wait(timeout=25)
        if Path('/var/run/homegate/native-service.lock').exists():
            subprocess.run(['/usr/bin/homegate','service-stop','--confirm'],capture_output=True,timeout=20)
        super().tearDown()
    def cli(self,*args,ok=True):
        p=subprocess.run(['/usr/bin/homegate',*args],capture_output=True,timeout=75 if args and args[0] in ['cert-renew','access-update','access-refresh'] else 18)
        if ok and p.returncode and args and args[0] in ['firewall-apply','firewall-cleanup']:
            # Failure-only public state: no raw admission token/configuration.
            detail={'command':args[0],'exit':p.returncode}
            for name in ['desired.json','report.json','reply']:
                try:
                    with Path('/var/run/homegate/firewall',name).open('rb') as f:raw=f.read(32769)
                    d=json.loads(raw) if len(raw)<=32768 else {}
                    detail[name]={k:d[k] for k in ['ok','known','active','state','enabled','reconcile','failure','error_kind'] if k in d}
                except (OSError,ValueError,TypeError):detail[name]='unavailable'
            detail['locks']=Path('/proc/locks').read_text()[:4096]
            print('FIREWALL_FAILURE_STATE:'+json.dumps(detail),flush=True)
        self.assertEqual(p.returncode==0,ok,(args,p.returncode,p.stdout[:400]))
        d=json.loads(p.stdout);self.assertNotIn('SECRET_SENTINEL',p.stdout.decode())
        if INSTALLED:print('PACKAGE_CLI:'+json.dumps({'command':args[0],'arity':len(args)-1,'exit_code':p.returncode,'ok':d.get('ok'),'fields':sorted(d)}),flush=True)
        return d
    def api(self,area,action,session=None,fields=None,expected=200,verb=None):
        sid,token=session if session else (None,None);form=dict(fields or {})
        write=action not in ['service_status','backup_export','read','status','jobs','schedule_status','lifecycle_status','cert_status','acme_status','acme_status','acme_schedule_status']
        if write and token:form['token']=token
        path=BASE+'/'+area+'/'+action
        if not write and form:path+='?'+urlencode(form);form={}
        status,_,body=self.cgi(path,cookie=sid,verb=verb or ('POST' if write else 'GET'),fields=form)
        self.assertEqual(status,expected,(action,status,body[:400] if b'SECRET_SENTINEL' not in body else b'[redacted]'))
        self.assertNotIn(b'SECRET_SENTINEL',body)
        if expected!=200:return None
        d=json.loads(body);self.assertTrue(d['ok'],d);return d
    def verify_unchanged(self,allow_provider_calls=False):
        self.assertEqual(Path('/etc/config/homegate_engineering').read_bytes(),(STATE/'engineering-before').read_bytes())
        if not allow_provider_calls:self.assertFalse((STATE/'provider-calls').exists())
        self.assertEqual(list(Path('/tmp').glob('homegate-web-*')),[])
        for n,raw in payload(ROOT,bundled=bundled_install()).items():
            if n.startswith('usr/libexec/homegate/'):
                self.assertEqual(Path('/'+n).read_bytes(),raw,n)
        for key in ['CapEff','CapPrm','CapBnd']:
            line=next(x for x in Path('/proc/self/status').read_text().splitlines() if x.startswith(key+':'))
            self.assertEqual(int(line.split(':')[1].strip(),16),0)
    def backup(self,s):
        d=self.cfg('backup_export',s);self.assertFalse(d['secrets_included']);self.assertNotIn('SECRET_SENTINEL',d['backup']);return d['backup']
    def disable_fixture_setsid(self):
        (STATE/'fixture-setsid').unlink()
        probe=subprocess.run(['ash','-c','PATH=/usr/sbin:/usr/bin:/sbin:/bin; command -v setsid'],capture_output=True)
        self.assertNotEqual(probe.returncode,0,probe.stdout)
    def test_migration(self):
        self.disable_fixture_setsid()
        source,_=self.production_fixture();legacy=source.read_bytes();s=self.login()
        for retired in ('configuration','advanced_configuration'):
            code,headers,body=self.cgi(BASE+'/'+retired,cookie=s[0])
            self.assertEqual(code,302,body[:300])
            self.assertTrue(headers['location'].endswith('/maintenance'),headers)
        code,_,body=self.cgi(PAGE,cookie=s[0])
        self.assertEqual(code,200,body[:300])
        self.assertIn(b'id="hg-migrate-configuration" data-copied="0"',body)
        self.cfg('prepare',s)
        p=self.cfg('production_copy_preview',s)['report'];self.assertEqual(p['operation'],'migration-source')
        self.api('configuration_api','apply',s,{'confirmation':p['confirmation'],'consent':'1'},expected=503)
        source.write_bytes(legacy+b'\n')
        self.api('configuration_api','production_copy_commit',s,{'confirmation':p['confirmation'],'consent':'1'},expected=503)
        source.write_bytes(legacy)
        d=self.cfg('production_copy_commit',s,confirmation=p['confirmation'],consent='1')['report'];self.assertTrue(d['migration_copied'])
        self.assertEqual(source.read_bytes(),legacy)
        code,_,body=self.cgi(PAGE,cookie=s[0])
        self.assertEqual(code,200,body[:300])
        self.assertIn(b'id="hg-migrate-configuration" data-copied="1"',body)
        store=Path('/etc/homegate/transactions');generation=store/('gen-'+(store/'current').read_text().strip())
        self.assertEqual((generation/'legacy.conf').read_bytes(),legacy)
        self.assertEqual((generation/'credentials/cloudflare.dns_a.secret').read_bytes(),b'SECRET_SENTINEL')
        self.publish(s);self.assertNotIn(b'SECRET_SENTINEL',source.read_bytes())
        self.assertEqual(source.read_bytes(),self.backup(s).encode());self.assertFalse((store/'ddns-authority').exists())
        code,_,body=self.cgi(PAGE,cookie=s[0])
        self.assertEqual(code,200,body[:300])
        self.assertNotIn(b'id="hg-migrate-configuration"',body)
        for p in store.rglob('*'):self.assertEqual(p.stat().st_mode&0o777,0o700 if p.is_dir() else 0o600)
        self.assertEqual(self.cli('version')['version'],'1.3.0-r'+(ROOT/'RELEASE').read_text().strip())
        self.verify_unchanged()
    def configured(self):
        s=self.login();self.prepare_account(s)
        self.cfg('secret_put',s,id='dns_a',provider='cloudflare',slot='secret',value='SECRET_SENTINEL',consent='1')
        self.publish(s);return s
    def seed_unpublished_generation(self, revision):
        store=Path('/etc/homegate/transactions')
        original=store/('gen-'+(store/'current').read_text().strip())
        # Copy a sealed generation without changing the committed pointer or ancestry.
        shutil.copytree(original,store/f'gen-{revision}')
        return original
    def test_backup(self):
        self.disable_fixture_setsid()
        s=self.configured();original=self.backup(s);source=Path('/etc/config/homegate');before=source.read_bytes()
        revision=self.cli('config-status')['revision']
        preview=subprocess.run(['/usr/bin/homegate','config-preview'],input=original.encode(),capture_output=True,timeout=12)
        self.assertEqual(preview.returncode,0,(preview.stdout,preview.stderr))
        self.assertTrue(json.loads(preview.stdout)['confirmation'])
        self.cli('config-cancel')
        self.assertTrue(self.cli('activate-preview')['confirmation'])
        self.cli('config-cancel')
        self.assertEqual(self.cli('config-status')['revision'],revision)
        self.assertEqual(source.read_bytes(),before)
        large=original+('# '+('a'*64)+'\n')*1800
        self.assertGreater(len(large),102400)
        self.cfg('backup_preview',s,backup=large);self.cfg('cancel',s)
        candidate=original.replace('DNS account','<script>changed</script>')
        self.assertNotEqual(candidate,original)
        changed=original.replace('DNS account','Externally edited account').encode()
        self.assertNotEqual(changed,before)
        stale=self.cfg('backup_preview',s,backup=candidate)['report']
        source.write_bytes(changed)
        try:
            self.api('configuration_api','apply',s,{'confirmation':stale['confirmation'],'consent':'1'},expected=503)
            self.assertEqual(source.read_bytes(),changed)
            self.assertEqual(self.cli('config-status')['revision'],revision)
            self.assertFalse(Path('/etc/homegate/transactions/application').exists())
        finally:
            source.write_bytes(before)
        self.cfg('cancel',s)
        p=self.cfg('backup_preview',s,backup=candidate)['report'];self.assertEqual(source.read_bytes(),before)
        self.api('configuration_api','apply',s,{'confirmation':p['confirmation']},expected=503)
        self.cfg('apply',s,confirmation=p['confirmation'],consent='1')
        self.assertIn('<script>changed</script>',self.backup(s));self.assertNotIn(b'SECRET_SENTINEL',source.read_bytes())
        store=Path('/etc/homegate/transactions');self.assertEqual((store/('gen-'+(store/'current').read_text().strip())/'credentials/cloudflare.dns_a.secret').read_bytes(),b'SECRET_SENTINEL')
        self.api('configuration_api','apply',s,{'confirmation':p['confirmation'],'consent':'1'},expected=503)
        self.cfg('backup_preview',s,backup=original);self.cfg('cancel',s)
        self.assertIn('<script>changed</script>',self.backup(s))
        p=self.cfg('backup_preview',s,backup=original+"\nconfig dns_account 'dns_b'\n option name 'Missing credentials'\n option provider 'cloudflare'\n")
        self.cfg('apply',s,confirmation=p['report']['confirmation'],consent='1')
        generation=store/('gen-'+(store/'current').read_text().strip())
        self.assertFalse((generation/'credentials/cloudflare.dns_b.secret').exists())
        self.assertFalse((store/'ddns-authority').exists());self.verify_unchanged()
    def test_rollback(self):
        self.disable_fixture_setsid()
        s=self.configured();store=Path('/etc/homegate/transactions');ancestor=(store/'current').read_text().strip();original=self.backup(s)
        self.cfg('secret_put',s,id='dns_a',provider='cloudflare',slot='secret',value='SECOND_SECRET_SENTINEL',consent='1');self.publish(s)
        p=self.cfg('backup_preview',s,backup=original.replace('DNS account','Later account'))
        self.cfg('apply',s,confirmation=p['report']['confirmation'],consent='1')
        p=self.cfg('rollback_preview',s,generation=ancestor);self.cfg('apply',s,confirmation=p['report']['confirmation'],consent='1')
        self.assertEqual(self.backup(s),original)
        self.assertEqual((store/('gen-'+(store/'current').read_text().strip())/'credentials/cloudflare.dns_a.secret').read_bytes(),b'SECRET_SENTINEL')
        current=(store/'current').read_text().strip()
        self.api('configuration_api','rollback_preview',s,{'generation':current},expected=503)
        self.api('configuration_api','rollback_preview',s,{'generation':'32'},expected=503)
        self.cli('config-rollback-preview','../1',ok=False);self.verify_unchanged()
    def test_recovery(self):
        self.disable_fixture_setsid()
        s=self.configured();old=self.backup(s);source=Path('/etc/config/homegate')
        p=self.cfg('backup_preview',s,backup=old.replace('DNS account','Recover account'))
        tool=STATE/'tools/fsync';tool.unlink();tool.write_text('#!/usr/sbin/ash\ncase "$1" in /etc/config/.homegate-projection.*) exit 1;; esac\nexec /usr/sbin/busybox fsync "$@"\n');tool.chmod(0o755)
        status,_,body=self.cgi(BASE+'/configuration_api/apply',cookie=s[0],verb='POST',fields={'token':s[1],'confirmation':p['report']['confirmation'],'consent':'1'})
        self.assertEqual(status,503);d=json.loads(body);handle=d['report']['apply_handle'];self.assertTrue(d['report']['application_pending'])
        self.assertEqual(source.read_bytes(),old.encode());self.assertTrue(Path('/etc/homegate/transactions/application').exists())
        tool.unlink();tool.symlink_to('busybox')
        self.cfg('finish',s,confirmation=handle,consent='1');self.assertIn('Recover account',self.backup(s))
        published=source.read_bytes()
        p=self.cfg('backup_preview',s,backup=old)
        cat=STATE/'tools/cat'
        cat.write_text("""#!/usr/sbin/ash
case "$1" in
    /etc/homegate/transactions/gen-*/public.conf)
        output=$(/usr/bin/readlink "/proc/$$/fd/1") || exit 1
        case "$output" in
            /etc/config/.homegate-projection.*)
                /usr/sbin/busybox head -c 16 "$1" || exit 1
                exec /usr/sbin/busybox cat "$@" >/dev/full 2>/teststate/projection-write-error
                ;;
        esac
        ;;
esac
exec /usr/sbin/busybox cat "$@"
""")
        cat.chmod(0o755)
        store=Path('/etc/homegate/transactions')
        try:
            status,_,body=self.cgi(BASE+'/configuration_api/apply',cookie=s[0],verb='POST',fields={
                'token':s[1],'confirmation':p['report']['confirmation'],'consent':'1'})
            self.assertEqual(status,503)
            self.assertIn('No space left on device',(STATE/'projection-write-error').read_text())
            self.assertTrue(json.loads(body)['report']['application_pending'])
            self.assertEqual(source.read_bytes(),published)
            self.assertTrue((store/'application').is_file())
            self.assertEqual(list(source.parent.glob('.homegate-projection.*')),[])
        finally:
            cat.unlink()
        self.cfg('recover',s,consent='1')
        self.assertEqual(source.read_bytes(),published)
        self.assertEqual(self.backup(s).encode(),published)
        self.assertFalse((store/'application').exists())
        generation=store/('gen-'+(store/'current').read_text().strip())
        self.assertEqual((generation/'credentials/cloudflare.dns_a.secret').read_bytes(),b'SECRET_SENTINEL')
        retry=self.cfg('backup_preview',s,backup=old)['report']
        self.cfg('apply',s,confirmation=retry['confirmation'],consent='1')
        self.assertEqual(source.read_bytes(),old.encode())
        self.assertEqual(self.backup(s),old)
        self.verify_unchanged()
    def test_cold_config_recovery(self):
        self.disable_fixture_setsid()
        session = self.configured()
        source = Path('/etc/config/homegate')
        store = Path('/etc/homegate/transactions')
        journal = store/'application'
        before = source.read_bytes()
        baseline = (store/'current').read_bytes()
        candidate = before.decode().replace('DNS account', 'Interrupted import')
        preview = self.cfg('backup_preview', session, backup=candidate)['report']

        # The projection was renamed, but its durability has not been confirmed.
        sync = STATE/'tools/fsync'
        sync.unlink()
        sync.write_text("""#!/usr/sbin/ash
case "$1:$2" in /etc/config/homegate:/etc/config) exit 1;; esac
exec /usr/sbin/busybox fsync "$@"
""")
        sync.chmod(0o755)
        try:
            status, _, body = self.cgi(BASE+'/configuration_api/apply', cookie=session[0], verb='POST', fields={
                'token': session[1], 'confirmation': preview['confirmation'], 'consent': '1'})
            self.assertEqual(status, 503)
            report = json.loads(body)['report']
            self.assertTrue(report['application_pending'])
            self.assertEqual(source.read_bytes(), candidate.encode())
        finally:
            sync.unlink()
            sync.symlink_to('busybox')

        retained = journal.read_bytes()
        (STATE/'boot-id').write_text('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n')
        runtime = Path('/var/run/homegate')
        runtime.rename(runtime.with_name('homegate-before-reboot'))
        subprocess.run(['/etc/init.d/homegate', 'start'], check=True, timeout=20)
        self.assertTrue((runtime/'frontend.lock').is_file())
        self.assertFalse((STATE/'procd-api').exists())
        self.assertEqual(source.read_bytes(), candidate.encode())
        self.assertEqual(journal.read_bytes(), retained)
        self.api('configuration_api', 'finish', session,
                 {'confirmation': report['apply_handle'], 'consent': '1'}, expected=503)
        self.assertEqual(journal.read_bytes(), retained)

        foreign = candidate.replace('Interrupted import', 'Externally edited').encode()
        source.write_bytes(foreign)
        pointer = (store/'current').read_bytes()
        self.api('configuration_api', 'recover', session, {'consent': '1'}, expected=503)
        self.assertEqual(source.read_bytes(), foreign)
        self.assertEqual((store/'current').read_bytes(), pointer)
        self.assertEqual(journal.read_bytes(), retained)
        source.write_bytes(candidate.encode())

        anchor_meta = store/'application-anchor-meta'
        binding = anchor_meta.read_bytes()
        anchor_meta.write_bytes(binding.replace(b'HGRECOVERY1', b'HGRECOVERY2'))
        self.api('configuration_api', 'recover', session, {'consent': '1'}, expected=503)
        self.assertEqual((store/'current').read_bytes(), pointer)
        self.assertEqual(journal.read_bytes(), retained)
        anchor_meta.write_bytes(binding)

        # A disabled service may never run its init start entry after reboot.
        runtime.rename(runtime.with_name('homegate-after-refused-start'))
        code, _, body = self.cgi(BASE+'/maintenance',cookie=session[0])
        self.assertEqual(code,200);self.assertIn(b'id="hg-recover-application"',body)
        self.cfg('recover', session, consent='1')
        code, _, body = self.cgi(BASE+'/maintenance',cookie=session[0])
        self.assertEqual(code,200);self.assertNotIn(b'id="hg-recover-application"',body)
        self.assertEqual(source.read_bytes(), before)
        self.assertEqual((store/'current').read_bytes(), baseline)
        self.assertFalse(journal.exists())
        self.assertEqual((store/('gen-'+baseline.decode().strip())/'credentials/cloudflare.dns_a.secret').read_bytes(),
                         b'SECRET_SENTINEL')
        self.assertFalse((STATE/'procd-api').exists())
        self.assertFalse(Path('/etc/rc.d/S95homegate').exists())
        self.assertFalse(self.cli('config-status')['application_pending'])
        next_preview = self.cfg('backup_preview', session, backup=candidate)
        self.assertTrue(next_preview['report']['confirmation'])
        self.cfg('cancel', session)
        self.verify_unchanged()
    def test_security(self):
        s=self.configured();source=Path('/etc/config/homegate');before=source.read_bytes();old=self.backup(s)
        self.api('configuration_api','backup_preview',None,{'backup':old},expected=403)
        self.api('configuration_api','backup_preview',s,{'backup':old},expected=405,verb='GET')
        status,_,_=self.cgi(BASE+'/configuration_api/backup_preview',cookie=s[0],verb='POST',fields={'backup':old,'token':'bad'});self.assertEqual(status,403)
        for bad in [old.replace('# plugin: homegate','# plugin: other'),old+"\nconfig dns_account 'foreign'\n option secret 'SECRET_SENTINEL'\n",'x'*262145]:
            self.api('configuration_api','backup_preview',s,{'backup':bad},expected=503)
        for generation in ['0','01','-1','33','../1']:
            self.api('configuration_api','rollback_preview',s,{'generation':generation},expected=503)
        self.assertEqual(source.read_bytes(),before);self.verify_unchanged()
    def test_diagnostics(self):
        s=self.configured()
        self.assertEqual([entry['name'] for entry in self.cli('dns-provider-catalog')['providers']],
                         ['aliyun','cloudflare','dnspod'])
        self.assertTrue(self.cli('acme-ca-catalog')['cas'])
        status=self.cli('status');self.assertFalse(status['service']['running'])
        self.assertEqual(status['service']['healthy'],status['service']['configured'] and not status['service']['enabled'])
        p=subprocess.run(['/usr/bin/homegate','check'],capture_output=True,timeout=18)
        self.assertIn(p.returncode,[0,1]);self.assertEqual(p.returncode==0,json.loads(p.stdout)['ok'])
        for command in ['network-resolve','recovery-status','ddns-status','wol-status']:
            self.assertEqual(self.cli(command)['api_version'],1)
        self.verify_unchanged()
    def start_owner(self):
        self.owner=subprocess.Popen(['/usr/bin/homegate','daemon'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        return self.owner
    def proxy_port(self,domain):
        plan=json.loads(Path('/var/run/homegate/proxy/plan.json').read_text())
        return next(route['listen_port'] for route in plan['routes'] if route['domain']==domain)
    def with_custom_port(self,backup,rule,port=18080):
        section=f"config web_rule '{rule}'\n"
        self.assertEqual(backup.count(section),1)
        return backup.replace(section,section+f"\toption external_port '{port}'\n")
    def wait_service(self,predicate,seconds=15):
        deadline=time.monotonic()+seconds;last=None
        while time.monotonic()<deadline:
            p=Path('/var/run/homegate/native-service.json')
            if p.exists():
                try:last=json.loads(p.read_text())
                except ValueError:pass
                if last and predicate(last):return last
            if getattr(self,'owner',None) and self.owner.poll() is not None:break
            time.sleep(.1)
        probe=subprocess.run(['/usr/bin/homegate','schedule-status'],capture_output=True,timeout=8)
        try:
            d=json.loads(probe.stdout);ddns={k:d.get(k) for k in ['phase','status','reason','running','ticks','last_effect']}
        except ValueError:ddns={'unavailable':True}
        processes=[]
        for p in Path('/proc').glob('[0-9]*'):
            try:
                raw=(p/'cmdline').read_bytes().split(b'\0');names=[Path(x.decode()).name for x in raw[:3] if x]
                tail=(p/'stat').read_text().rsplit(') ',1)[1].split()
                if any(n.endswith('.sh') or n.endswith('.lua') for n in names) or names and names[0] in ['sleep','busybox','lua5.1']:
                    processes.append({'pid':p.name,'ppid':tail[1],'state':tail[0],'modules':[n for n in names if n.endswith(('.sh','.lua'))],'wait':(p/'wchan').read_text().strip()})
            except (OSError,ValueError,UnicodeError):pass
        self.fail({'service':last,'ddns':ddns,'provider_called':(STATE/'provider-calls').exists(),'processes':processes,'owner_rc':self.owner.poll() if getattr(self,'owner',None) else None,'firewall':{p.name:p.read_text()[:2000] for p in Path('/var/run/homegate/firewall').glob('*.json')},'kernel_calls':(STATE/'fw-calls').read_text()[-4000:] if (STATE/'fw-calls').exists() else None})
    def enable_owner(self):
        s=self.configured();self.cfg('lifecycle_enable',s,consent='1');return s
    def test_daemon(self):
        import fcntl

        s=self.enable_owner();self.cli('service-plan-set','-','-','-','open','--confirm')
        with Path('/etc/homegate/transactions/.supervisor.lock').open('r+b') as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.start_owner()
            time.sleep(.65)
            self.assertIsNone(self.owner.poll(), 'startup exited while a temporary business lock was held')
        d=self.wait_service(lambda d:d['state']=='running');self.assertTrue(d['healthy'])
        receipt=Path('/var/run/homegate/native-service.json')
        expected=receipt.read_bytes();before=receipt.stat()
        time.sleep(1.6)
        after=receipt.stat()
        self.assertEqual((after.st_ino,after.st_mtime_ns),(before.st_ino,before.st_mtime_ns))
        changed=expected.replace(b'"reason":"ready"',b'"reason":"oops"')
        self.assertNotEqual(changed,expected)
        receipt.write_bytes(changed)
        self.wait_service(lambda report:report.get('reason')=='ready')
        self.assertEqual(receipt.read_bytes(),expected)
        receipt.unlink()
        self.wait_service(lambda report:report.get('reason')=='ready')
        self.assertEqual(receipt.read_bytes(),expected)
        ubus=STATE/'tools/ubus'
        original_ubus=ubus.read_bytes()
        instance={'running':True,'pid':self.owner.pid,'command':['/usr/bin/homegate','daemon']}
        observer=['/usr/sbin/ash','-c','/usr/sbin/lua /usr/libexec/homegate/project/core/prototype/homegate-service-observer.lua 3>&1']
        try:
            for pid,boot,expected in ((self.owner.pid,0,0),(self.owner.pid,1,0),(os.getpid(),1,1)):
                subprocess.run(['/etc/init.d/homegate','enable' if boot else 'disable'],check=True,timeout=8)
                instance['pid']=pid
                response=json.dumps({'homegate':{'instances':{'instance1':instance}}})
                ubus.write_text("#!/bin/sh\nprintf '%s\\n' '"+response+"'\n")
                sample=subprocess.run(observer,capture_output=True,timeout=8)
                self.assertEqual(sample.returncode,expected,(sample.stdout,sample.stderr))
                if expected==0:
                    self.assertEqual(sample.stdout.splitlines()[:3],[b'HGSERVICE1',str(boot).encode(),b'1'])
        finally:
            ubus.write_bytes(original_ubus)
            subprocess.run(['/etc/init.d/homegate','disable'],check=True,timeout=8)
        status=self.cli('status');self.assertTrue(status['service']['running'],status);self.assertTrue(status['service']['enabled'],status);self.assertTrue(status['service']['healthy'],status)
        self.cli('service-quiescent',ok=False)
        # A second canonical foreground daemon must not acquire or replace it.
        duplicate=subprocess.run(['/usr/bin/homegate','daemon'],capture_output=True,timeout=10);self.assertEqual(duplicate.returncode,1)
        self.assertEqual(self.cli('status')['coordinator']['state'],'running')
        # Exercise the actual rc.common service body with external procd API capture.
        shell="""procd_open_instance(){ echo open; };procd_set_param(){ printf '%s\\n' "$*"; };procd_close_instance(){ echo close; };. /etc/init.d/homegate; "$1" """
        def init(action):
            p=subprocess.run(['/usr/sbin/ash','-c',shell,'ash',action],capture_output=True,timeout=30)
            self.assertEqual(p.returncode,0,(p.stdout,p.stderr));return p.stdout
        init('stop_service')
        self.owner.wait(timeout=20);self.assertEqual(self.owner.returncode,0);self.assertFalse(self.cli('status')['service']['running']);self.cli('service-quiescent')
        run=Path('/var/run/homegate')
        lock=run/'frontend.lock'
        lock.chmod(0o644)
        self.assertNotIn(b'command /usr/bin/homegate daemon',init('start_service'))
        self.assertEqual(lock.stat().st_mode&0o777,0o644)
        lock.chmod(0o600)
        store=Path('/etc/homegate/transactions')
        paths=[Path('/etc/config/homegate'),store/'current',store/'startup-active',Path('/etc/homegate/native-service-plan')]
        before=[p.read_bytes() for p in paths]
        run.rename(run.with_name('homegate-before-cold-start'))
        self.assertIn(b'command /usr/bin/homegate daemon',init('start_service'))
        self.assertEqual(lock.stat().st_mode&0o777,0o600)
        self.assertEqual([p.read_bytes() for p in paths],before)
        self.cli('lifecycle-disable','--confirm')
        run.rename(run.with_name('homegate-before-disabled-start'))
        self.assertNotIn(b'command /usr/bin/homegate daemon',init('start_service'))
        self.assertFalse(self.cli('lifecycle-status')['main_enabled'])
        self.verify_unchanged()
    def test_daemon_ddns(self):
        import socket
        s=self.enable_owner()
        account=self.cfg('preview_account',s,id='ali_a',name='AliDNS',provider='aliyun')['report']
        self.cfg('apply',s,confirmation=account['confirmation'],consent='1')
        for key,val in [('key_id','KEY_SENTINEL'),('secret','SECRET_SENTINEL')]:
            self.cfg('secret_put',s,id='ali_a',provider='aliyun',slot=key,value=val,consent='1')
        rule=self.cfg('preview_rule',s,id='ddns_a',account='ali_a',zone='example.test',host='www.example.test',source='auto',interface='')['report']
        self.cfg('apply',s,confirmation=rule['confirmation'],consent='1')
        self.save_public_rows({'ddns_id':'ddns_a','account_id':'ali_a','provider':'aliyun','zone':'example.test','host':'www','enabled':'1'})
        self.assertNotIn('aliyun_adopt',Path('/etc/config/homegate').read_text())
        # Applying a changed generation requires a new explicit source intent.
        self.cfg('lifecycle_enable',s,consent='1')
        p=self.cli('grant-preview','ddns_a');self.cli('grant-commit',p['confirmation'])
        self.cli('service-plan-set','ddns_a','-','-','open','--confirm')
        store=Path('/etc/homegate/transactions')
        grant=(store/'ddns-authority').read_bytes()
        self.assertFalse((store/'aliyun-managed').exists())
        revision=int((store/'current').read_text())
        old_pause={
            'schema':'HGDDNSSTATE1', 'rule':'ddns_a', 'provider':'aliyun',
            'revision':revision, 'identity':hashlib.sha256((store/'identity').read_bytes()).hexdigest(),
            'generation':hashlib.sha256((store/f'gen-{revision}'/'manifest').read_bytes()).hexdigest(),
            'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'interval':300,
            'updated':0, 'failures':1, 'delay':0,
            'outcome':'paused', 'error_kind':'record_conflict', 'last_effect':'none',
        }
        cache=Path('/var/run/homegate/ddns-state')
        cache.mkdir(mode=0o700,exist_ok=True)
        cached_rule=cache/'ddns_a'
        cached_rule.write_text(json.dumps(old_pause,sort_keys=True,separators=(',',':'))+'\n')
        cached_rule.chmod(0o600)
        status=json.loads(subprocess.check_output([
            'ash','/usr/libexec/homegate/project/core/prototype/homegate-ddns-state.sh','status','ddns_a',
        ],timeout=8))
        self.assertEqual((status['status'],status['last_result'],status['error_kind']),('stale','paused','record_conflict'))
        dns_tools=STATE/'local-dns-tools'
        dns_tools.mkdir()
        query=dns_tools/'nslookup'
        query.write_text('''#!/bin/sh
if [ "$1" = slow.example.test ]; then exec /usr/sbin/busybox sleep 30; fi
printf 'Name: %s\nAddress 1: 2001:db8::2\n' "$1"
exit 1
''')
        query.chmod(0o755)
        command=['/usr/sbin/lua','/usr/libexec/homegate/project/core/prototype/homegate-ddns-cache-command.lua','lookup']
        command_env={**os.environ,'PATH':str(dns_tools)}
        reply=subprocess.run([*command,'www.example.test','127.0.0.1'],env=command_env,capture_output=True,text=True,timeout=5)
        self.assertEqual((reply.returncode,reply.stdout),(1,'Name: www.example.test\nAddress 1: 2001:db8::2\n'))
        reply=subprocess.run([*command,'slow.example.test','127.0.0.1'],env=command_env,capture_output=True,timeout=5)
        self.assertEqual(reply.returncode,124)
        dns_cache=Path('/var/dnscache')
        dns_cache.mkdir(exist_ok=True)
        control=socket.socket(socket.AF_UNIX)
        self.addCleanup(control.close)
        control.bind(str(dns_cache/'pdnsd.status'))
        ash=STATE/'tools/ash'
        ash.unlink()
        ash.write_text('''#!/bin/sh
case "$1" in */homegate-ddns-local-cache.sh) cat > /teststate/local-cache-frame; exit 1;; esac
exec /usr/sbin/busybox ash "$@"
''')
        ash.chmod(0o755)
        (STATE/'aliyun-update-fixture').touch()
        self.disable_fixture_setsid()
        self.start_owner();self.wait_service(lambda d:d['state']=='running',seconds=30)
        proof=store/'dns-batch-results'
        deadline=time.monotonic()+45
        while time.monotonic()<deadline:
            report=self.cli('schedule-status')
            if report.get('status')=='waiting' and (store/'aliyun-managed').is_dir():break
            self.assertIsNone(self.owner.poll(),report);time.sleep(.25)
        else:self.fail(report)
        ownership,=(store/'aliyun-managed').iterdir()
        self.assertEqual(ownership.read_text(),f"123:{IPv6Address('2001:db8::2').exploded}\n")
        self.assertFalse((STATE/'aliyun-update-confirmed').exists());self.assertFalse((store/'dns-operation').exists());self.assertFalse((store/'dns-settled').exists())
        self.assertFalse(proof.exists())
        self.assertEqual((store/'ddns-authority').read_bytes(),grant)
        lua=STATE/'tools/lua';normal=lua.read_text()
        lua.write_text(normal.replace('#!/bin/sh\n',r'''#!/bin/sh
case "$1:$2" in
 */worker-process.lua:now)
  if [ -f /teststate/advance-ddns-clock ];then
   now=$(/usr/bin/lua5.1 /teststate/lua-runner.lua "$@") || exit 7
   advance=$(cat /teststate/advance-ddns-clock) || exit 7
   printf '%s\n' "$((now+advance))";exit 0
  fi;;
 */homegate-ddns-schedule.lua:status)
  if [ -f /teststate/fail-status-once ];then
   rm /teststate/fail-status-once;touch /teststate/status-failure-injected;exit 7
  fi;;
 */homegate-ddns-batch.lua:seal)
  if [ -f /teststate/fail-seal-once ];then
   cat >/dev/null
   rm /teststate/fail-seal-once;touch /teststate/seal-failure-injected;exit 7
  fi;;
 */homegate-ddns-schedule.lua:owner)
  if [ -f /teststate/fail-stop-once ];then
   parent=$(tr '\000' ' ' < "/proc/$PPID/cmdline")
   case "$parent" in *'homegate-ddns-schedule.sh stop --confirm ')
    rm /teststate/fail-stop-once;touch /teststate/stop-failure-injected;exit 7;; esac
  fi;;
esac
''',1))
        self.addCleanup(lua.write_text,normal)
        ip=STATE/'tools/ip'
        ip.write_text(ip.read_text().replace('2001:db8::2/64','2001:db8::3/64'))
        prior_state=json.loads(cached_rule.read_bytes())
        self.assertGreater(prior_state['updated']+prior_state['delay'],float(Path('/proc/uptime').read_text().split()[0]))
        event=subprocess.run(['/usr/sbin/ash','/etc/hotplug.d/iface/95-homegate'],
            env=os.environ|{'ACTION':'ifup','INTERFACE':'wan_6','DEVICE':'pppoe-wan'},
            capture_output=True,timeout=8)
        self.assertEqual(event.returncode,0,event)
        update=STATE/'aliyun-update-confirmed'
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            report=self.cli('schedule-status')
            if update.exists() and report.get('status')=='waiting':break
            self.assertIsNone(self.owner.poll(),report);time.sleep(.25)
        else:self.fail(report)
        self.assertEqual(update.read_text(),'2001:db8::3')
        self.assertEqual((STATE/'local-cache-frame').read_text(),f"changed www.example.test pppoe-wan {IPv6Address('2001:db8::3').exploded} 600\n")
        self.assertEqual(ownership.read_text(),f"123:{IPv6Address('2001:db8::3').exploded}\n")
        self.assertFalse((store/'dns-operation').exists());self.assertFalse((store/'dns-settled').exists())
        self.assertEqual(json.loads(proof.read_bytes().splitlines()[0])['rows'][0]['state'],'closed')
        # A repeated hotplug event for the same address may sample the network
        # again, but must not call the provider or replace successful history.
        previous_calls=(STATE/'provider-calls').read_bytes()
        previous_ticks=report['ticks']
        self.cli('schedule-event','ifupdate','wan6','pppoe-wan')
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            status=subprocess.run(['/usr/bin/homegate','schedule-status'],capture_output=True,timeout=8)
            report=json.loads(status.stdout)
            if status.returncode==0 and report['ticks']>previous_ticks and report['status']=='waiting':break
            self.assertIsNone(self.owner.poll(),report);time.sleep(.25)
        else:self.fail(report)
        self.assertEqual((STATE/'provider-calls').read_bytes(),previous_calls)
        self.assertEqual(json.loads(cached_rule.read_bytes())['outcome'],'updated')

        # A regular check can sample the gap between PPPoE down and IPv6 up.
        # There should be no provider call when it cannot obtain a WAN address.
        connected=ip.read_text()
        ip.write_text(connected.replace('2001:db8::3/64','fe80::3/64'))
        (STATE/'advance-ddns-clock').write_text('1200')
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            cached=json.loads(cached_rule.read_bytes())
            if cached['outcome']=='retry_wait':break
            self.assertIsNone(self.owner.poll(),cached);time.sleep(.25)
        else:self.fail(cached)
        self.assertEqual(cached['error_kind'],'network_unavailable')
        self.assertTrue(cached['wan_unavailable'])
        self.assertNotIn('wan_sample',cached)
        self.assertEqual((STATE/'provider-calls').read_bytes(),previous_calls)

        # Reconnect while this is the only rule in retry_wait, before its due time.
        ip.write_text(connected.replace('2001:db8::3/64','2001:db8::4/64'))
        reply=self.cli('schedule-event','ifup','wan_6','pppoe-wan')
        self.assertTrue(reply['matched'])
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            restored=json.loads(cached_rule.read_bytes())
            if restored['outcome']=='updated':break
            self.assertIsNone(self.owner.poll(),restored);time.sleep(.25)
        else:self.fail(restored)
        self.assertLess(restored['updated'],cached['updated']+cached['delay'])
        self.assertEqual(update.read_text(),'2001:db8::4')
        self.assertNotIn('wan_unavailable',restored)

        (STATE/'fail-status-once').touch()
        deadline=time.monotonic()+8
        while time.monotonic()<deadline and not (STATE/'status-failure-injected').exists():time.sleep(.05)
        self.assertTrue((STATE/'status-failure-injected').exists())
        time.sleep(1.5)
        self.assertIsNone(self.owner.poll());self.assertTrue(self.cli('schedule-status')['running'])
        (STATE/'fail-seal-once').touch()
        after_duplicate=self.cli('schedule-status')['ticks']
        (STATE/'advance-ddns-clock').write_text('2400')
        self.cli('schedule-event','ifupdate','wan6','pppoe-wan')
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            snapshot=subprocess.run(['/usr/bin/homegate','schedule-status'],capture_output=True,timeout=8)
            report=json.loads(snapshot.stdout)
            if report.get('ticks',0)>=after_duplicate+2 and report.get('status')=='waiting':break
            self.assertIsNone(self.owner.poll(),report);time.sleep(.25)
        else:self.fail(report)
        self.assertTrue((STATE/'seal-failure-injected').exists())
        self.assertFalse(list(Path('/var/run/homegate').glob('.ddns-plan-*')))
        batch=json.loads(Path('/var/run/homegate/ddns-schedule/batch').read_text())
        self.assertEqual(batch['rules'][0]['status'],'unchanged')
        self.cli('schedule-event','ifupdate','wan6','pppoe-wan')
        (STATE/'fail-stop-once').touch()
        self.owner.terminate();self.owner.wait(timeout=23)
        self.assertTrue((STATE/'stop-failure-injected').exists())
        self.assertEqual(self.owner.returncode,0);self.cli('service-quiescent')
        calls=(STATE/'provider-calls').read_bytes();time.sleep(.3);self.assertEqual((STATE/'provider-calls').read_bytes(),calls)
        # Durable configuration/authorization survive a new coordinator instance.
        self.start_owner();self.wait_service(lambda d:d['state']=='running');self.cli('service-stop','--confirm');self.owner.wait(timeout=20)
        self.assertEqual(Path('/etc/homegate/transactions/ddns-authority').read_bytes(),grant)
    def test_daemon_source(self):
        import fcntl

        s=self.enable_owner();self.cli('service-plan-set','-','-','-','open','--confirm');self.start_owner();self.wait_service(lambda d:d['state']=='running')
        receipt=lambda:subprocess.run(['/usr/sbin/ash','/usr/libexec/homegate/native-service.sh','receipt',Path('/etc/homegate/transactions/current').read_text().strip()],capture_output=True,timeout=8)
        self.assertEqual(receipt().returncode,0)
        front=Path('/var/run/homegate/frontend.lock')
        supervisor=Path('/etc/homegate/transactions/.supervisor.lock')
        retries=STATE/'status-lock-retries'
        sleeper=STATE/'tools/sleep'
        self.assertFalse(sleeper.exists() or sleeper.is_symlink())
        sleeper.write_text(r'''#!/bin/sh
case "$(tr '\000' ' ' < /proc/$PPID/cmdline)" in
    *'/native-service.sh status '|*'/native-service.sh check ') printf '%s\n' "$1" >> /teststate/status-lock-retries;;
esac
exec /fixture-host-bin/sleep "$@"
''')
        sleeper.chmod(0o755)
        self.addCleanup(sleeper.unlink, missing_ok=True)

        def retry_count():
            return len(retries.read_text().splitlines()) if retries.exists() else 0

        def assert_busy(report):
            self.assertEqual((report['ok'],report['state_unknown'],report['failure_step'],report['retryable']),
                             (False,True,'status-configuration-busy',True),report)
            self.assertFalse(report['service']['healthy'])
            self.assertEqual(report['runtime_observation'], {
                'known':True,'state':'running','running':True,'healthy':True,'pid':self.owner.pid,
            })

        before=retry_count()
        with supervisor.open('rb') as held:
            fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with subprocess.Popen(['/usr/bin/homegate','status'],stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as request:
                deadline=time.monotonic()+8
                while retry_count()==before and request.poll() is None and time.monotonic()<deadline:
                    time.sleep(.02)
                self.assertEqual(retry_count(),before+1)
                # A failed second lock must release the first before sleeping.
                with front.open('rb') as available:
                    fcntl.flock(available,fcntl.LOCK_EX|fcntl.LOCK_NB)
                fcntl.flock(held,fcntl.LOCK_UN)
                stdout,stderr=request.communicate(timeout=8)
                self.assertEqual((request.returncode,stderr),(0,b''),stdout)
                report=json.loads(stdout)
                self.assertTrue(report['ok'],report)
                self.assertTrue(report['service']['healthy'],report)

        for lock,action in ((front,'status'),(supervisor,'check')):
            with lock.open('rb') as held:
                fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                before=retry_count()
                assert_busy(self.cli(action,ok=action=='status'))
                self.assertEqual(retry_count(),before+2)
                self.assertEqual(receipt().returncode,0)

        front.chmod(0o644)
        try:
            before=retry_count()
            invalid=self.cli('status')
            self.assertEqual(invalid['failure_step'],'status-configuration',invalid)
            self.assertTrue(invalid['state_unknown'],invalid)
            self.assertNotIn('retryable',invalid)
            self.assertNotIn('runtime_observation',invalid)
            self.assertEqual(retry_count(),before)
        finally:
            front.chmod(0o600)
        held_report=subprocess.run(['/usr/sbin/ash','/usr/libexec/homegate/project/core/prototype/homegate-health-read.sh',
                                    'configuration-report-held'],capture_output=True,timeout=8)
        self.assertEqual(held_report.returncode,4,held_report)
        self.assertTrue(self.cli('status')['ok'])
        checked=self.cli('check')
        self.assertTrue(checked['ok'])
        self.assertNotIn('runtime_observation',checked)
        public=Path('/etc/config/homegate');before=public.read_bytes();public.write_bytes(before+b'\n')
        self.assertNotEqual(receipt().returncode,0)
        d=self.wait_service(lambda d:d['state']=='restart_required');self.owner.wait(timeout=20);self.assertEqual(self.owner.returncode,1)
        self.assertEqual(d['reason'],'source_changed');self.assertFalse((STATE/'provider-calls').exists())
        public.write_bytes(before)
        self.cli('service-plan-set','../x','-','-','open','--confirm',ok=False);self.verify_unchanged()
    def test_daemon_component_failure(self):
        import signal
        def wait_healthy_status():
            deadline=time.monotonic()+15;last=None
            while time.monotonic()<deadline:
                status=self.cli('status')
                if status['service']['healthy']:
                    self.assertTrue(status['ok']);self.assertTrue(status['service']['running'])
                    return
                self.assertEqual((status.get('ok'),status.get('state_unknown'),status.get('effect')),
                                 (False,True,'none'),status)
                last=status
                self.assertIsNone(self.owner.poll(),status)
                time.sleep(.1)
            self.fail(('Live coordinator never returned healthy CLI status',last))
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body=b'NATIVE_COMPONENT_RECOVERY';self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            def log_message(self,*a):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        canary=subprocess.Popen(['/usr/sbin/busybox','sleep','85'],start_new_session=True)
        def stop_canary():
            if canary.poll() is None:canary.terminate()
            canary.wait(timeout=3)
        self.addCleanup(stop_canary)
        session=self.configured();p=self.cfg('preview_web_rule',session,id='plain',domain='example.test',https='0',certificate='')
        self.cfg('apply',session,confirmation=p['report']['confirmation'],consent='1');self.cfg('web_target_put',session,id='plain',value='http://127.0.0.1:'+str(server.server_port),consent='1')
        public=self.backup(session);lines=public.splitlines()
        for n,line in enumerate(lines):
            if line.strip().startswith("option 'http_port'") or line.strip().startswith('option http_port'):lines[n]="\toption http_port '18080'"
        candidate=self.with_custom_port('\n'.join(lines)+'\n','plain')
        p=self.cfg('backup_preview',session,backup=candidate);self.cfg('apply',session,confirmation=p['report']['confirmation'],consent='1');self.publish(session);self.cfg('lifecycle_enable',session,consent='1')
        self.cli('service-plan-set','-','-','plain','open','--confirm')
        store=Path('/etc/homegate/transactions');before={str(p.relative_to(store)):p.read_bytes() for p in store.rglob('*') if p.is_file()}
        source=Path('/etc/config/homegate').read_bytes();plan=Path('/etc/homegate/native-service-plan').read_bytes()
        self.start_owner();first=self.wait_service(lambda d:d['state']=='running',seconds=30)
        wait_healthy_status()
        self.assertTrue(self.cli('firewall-status')['active'])
        def request():
            conn=http.client.HTTPConnection('127.0.0.1',self.proxy_port('example.test'),timeout=5);conn.request('GET','/',headers={'Host':'example.test'});response=conn.getresponse();self.assertEqual(response.status,200);self.assertEqual(response.read(),b'NATIVE_COMPONENT_RECOVERY');conn.close()
        request();proxy=Path('/var/run/homegate/proxy');owner,birth=(proxy/'owner').read_text().strip().split(':');pid=(proxy/'nginx.pid').read_text().strip()
        def info(pid):
            p=subprocess.run(['/usr/sbin/lua','/usr/libexec/homegate/project/core/prototype/worker-process.lua','info',str(pid),'none'],capture_output=True,timeout=5);self.assertEqual(p.returncode,0);return p.stdout.decode().strip().split(':')
        parent=info(owner);master=info(pid);self.assertEqual(parent[4],birth);self.assertEqual(master[1:4],[owner,owner,owner]);self.assertNotEqual(int(pid),canary.pid)
        os.kill(int(pid),signal.SIGKILL)
        failed=self.wait_service(lambda d:d['state']=='failed',seconds=25);self.owner.wait(timeout=20);self.assertEqual(self.owner.returncode,1);self.assertEqual(failed['reason'],'proxy_stopped')
        receipt=['/usr/sbin/ash','/usr/libexec/homegate/native-service.sh','receipt',str(failed['configuration_revision'])]
        owner_key=f"{failed['pid']}:{failed['process_start_ticks']}"
        fresh=subprocess.run(receipt+['none'],capture_output=True,timeout=8)
        self.assertEqual(fresh.returncode,1,fresh);self.assertEqual(json.loads(fresh.stdout)['reason'],'proxy_stopped')
        stale=subprocess.run(receipt+[owner_key],capture_output=True,timeout=8)
        self.assertEqual(stale.returncode,3,stale);self.assertFalse(stale.stdout)
        status=self.cli('status');self.assertFalse(status['service']['running']);self.assertFalse(status['service']['healthy']);self.assertTrue(status['service']['enabled']);self.cli('service-quiescent')
        kernel=json.loads((STATE/'fw-kernel.json').read_text());self.assertNotIn('HG_NATIVE_NAT',kernel['nat']);self.assertNotIn('HG_NATIVE_INPUT',kernel['filter']);self.assertEqual(kernel['nat']['HOMEGATE_NAT'],[['-j','RETURN']]);self.assertFalse(Path('/etc/homegate/firewall-owned').exists());self.assertIsNone(canary.poll())
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),source);self.assertEqual(Path('/etc/homegate/native-service-plan').read_bytes(),plan);self.assertEqual({str(p.relative_to(store)):p.read_bytes() for p in store.rglob('*') if p.is_file()},before)
        self.action_result('component-crash-contained',master_identity_verified=True,coordinator_failed=True,managed_rules_removed=True,legacy_rules_and_canary_preserved=True,configuration_and_credentials_retained=True)
        self.start_owner();recovered=self.wait_service(lambda d:d['state']=='running',seconds=30);self.assertNotEqual(recovered['pid'],first['pid']);self.assertNotEqual((proxy/'owner').read_text().strip().split(':')[0],owner)
        request();wait_healthy_status();self.assertTrue(self.cli('firewall-status')['active']);self.assertIsNone(canary.poll())
        self.cli('service-stop','--confirm');self.owner.wait(timeout=20);self.assertEqual(self.owner.returncode,0);self.cli('service-quiescent')
        self.assertFalse((STATE/'provider-calls').exists());self.assertFalse((STATE/'acme-fixture.json').exists());self.assertEqual(Path('/etc/config/homegate').read_bytes(),source);self.assertEqual(Path('/etc/homegate/native-service-plan').read_bytes(),plan)
        self.assertEqual({str(p.relative_to(store)):p.read_bytes() for p in store.rglob('*') if p.is_file()},before)
        self.action_result('component-explicit-recovery',fresh_owner_and_listener=True,healthy_after_restart=True,normal_stop_after_recovery=True,no_DNS_or_ACME_replay=True,real_procd_and_device_verified=False);self.verify_unchanged()
    def test_daemon_security(self):
        s=self.configured();self.cli('daemon',ok=False);self.assertFalse(Path('/var/run/homegate/native-service.lock').exists())
        self.cfg('lifecycle_enable',s,consent='1');self.cli('service-plan-set','-','-','-','open','--confirm')
        target=STATE/'keep-service';target.write_text('KEEP');Path('/var/run/homegate/native-service.lock').symlink_to(target)
        self.cli('daemon',ok=False);self.assertEqual(target.read_text(),'KEEP');self.assertFalse((STATE/'provider-calls').exists())
        Path('/var/run/homegate/native-service.lock').unlink()
        plan=Path('/etc/homegate/native-service-plan');body=plan.read_text();data=json.loads(body);data['source_binding']='changed';plan.write_text(json.dumps(data))
        self.cli('daemon',ok=False);self.assertFalse((STATE/'provider-calls').exists());plan.write_text(body)
        marker=Path('/etc/homegate/package-state');marker.write_text('HGPKG1\nstopping\n0\n0\n');marker.chmod(0o600)
        self.cli('service-plan-set','-','-','-','open','--confirm',ok=False)
        self.api('configuration_api','preview_account',s,{'id':'dns_b','name':'Blocked','provider':'cloudflare'},expected=503)
        self.assertEqual(plan.read_text(),body);self.assertFalse(Path('/etc/homegate/transactions/ddns-authority').exists())
        marker.unlink();self.verify_unchanged()
    def test_daemon_web(self):
        s=self.enable_owner()
        fields={'service_ddns':'-','service_certs':'-','service_web':'-','policy':'open','consent':'1'}
        self.api('configuration_api','service_plan_set',None,fields,expected=403)
        self.api('configuration_api','service_plan_set',s,fields,expected=405,verb='GET')
        self.cfg('service_plan_set',s,**fields);self.assertFalse(Path('/etc/homegate/transactions/ddns-authority').exists())
        self.cfg('service_start',s,consent='1');self.wait_service(lambda d:d['state']=='running')
        self.assertTrue(self.cfg('service_status',s)['report']['service']['healthy'])
        self.cfg('service_start',s,consent='1');self.assertTrue(self.cfg('service_status',s)['report']['service']['running'])
        self.cfg('service_stop',s,consent='1');self.wait_service(lambda d:d['state']=='stopped');self.cli('service-quiescent');self.verify_unchanged()
    def test_daemon_acme(self):
        s=self.acme_setup();self.cfg('lifecycle_enable',s,consent='1')
        self.cli('service-plan-set','-','cert_a','-','open','--confirm');self.disable_fixture_setsid()
        mode=STATE/'acme-mode';mode.write_text('rate-limited');self.start_owner()
        self.wait_service(lambda d:d['state']=='running' and d['reason']=='certificate_rate_limited',seconds=40)
        fixture=STATE/'acme-fixture.json';before=fixture.read_bytes()
        self.assertFalse(json.loads(before)['orders']);self.assertFalse(json.loads(before)['records'])
        self.cli('service-stop','--confirm');self.owner.wait(timeout=20);self.cli('service-quiescent')
        self.start_owner()
        self.wait_service(lambda d:d['state']=='running' and d['reason']=='certificate_rate_limited',seconds=20)
        self.assertEqual(fixture.read_bytes(),before)
        self.cli('service-stop','--confirm');self.owner.wait(timeout=20);self.cli('service-quiescent')
        raw,=Path('/etc/homegate/acme/jobs').glob('*/http.response')
        expired=time.time()-1300;os.utime(raw,(expired,expired));mode.unlink()
        self.start_owner()
        self.wait_service(lambda d:d['state']=='running',seconds=65)
        status=self.cfg('cert_status',s,id='cert_a')['report'];self.assertTrue(status['valid'])
        self.assertTrue(self.cli('cert-status')['certificates'][0]['valid'])
        db=json.loads((STATE/'acme-fixture.json').read_text());self.assertEqual(len(db['orders']),1);self.assertEqual(db['records'],[])
        self.cli('service-stop','--confirm');self.owner.wait(timeout=20);self.cli('service-quiescent');self.verify_unchanged()
    def test_daemon_acme_unknown(self):
        s=self.acme_setup();(STATE/'acme-mode').write_text('dns-unknown');self.cfg('lifecycle_enable',s,consent='1')
        self.cli('service-plan-set','-','cert_a','-','open','--confirm');self.start_owner()
        self.wait_service(lambda d:d['state']=='failed',seconds=30);self.owner.wait(timeout=25);self.assertNotEqual(self.owner.returncode,0)
        db=json.loads((STATE/'acme-fixture.json').read_text());self.assertTrue(db['records']);self.cli('daemon',ok=False)
        self.assertEqual(json.loads((STATE/'acme-fixture.json').read_text()),db);self.cli('service-quiescent',ok=False)
    def test_daemon_certificate_retry(self):
        s=self.acme_setup()
        self.save_public_rows({'zone':'example.test','host':'@','account_id':'dns_a','provider':'cloudflare',
                               'cert_id':'cert_a','cert_environment':'staging','enabled':'1','https':'1',
                               'target':'http://127.0.0.1:18080','external_port':'18443'})
        self.cli('lifecycle-enable','--confirm')
        row=self.web_request('public')['data']['services'][0]
        self.cli('service-plan-set','-','cert_a',row['web_id'],'open','--confirm')
        acme_mode=STATE/'acme-mode';acme_mode.write_text('ca-reject')
        self.disable_fixture_setsid();self.start_owner()
        retry=self.wait_service(lambda d:d['state']=='running' and d['reason']=='certificate_retry',seconds=65)
        self.assertEqual(retry['certificate_retry_id'],'cert_a')
        observed=json.loads(self.web_request('api/certs')['body'])['certificates'][0]
        self.assertTrue(observed['retrying'],observed)
        self.assertFalse(observed['exists'] or observed['pending'],observed)
        receipt,=Path('/etc/homegate/acme/jobs').glob('*/result')
        original=receipt.read_bytes()
        pending=json.loads(original)
        pending['cleanup_required']=True
        receipt.write_text(json.dumps(pending,sort_keys=True,separators=(',',':'))+'\n')
        try:
            version_file=Path('/etc/homegate/transactions/current')
            revision=version_file.read_bytes()
            form={'enabled':'1','mode':'apply'}
            result=self.web_wait(self.web_request('basic_apply',form,True)['job'])
            self.assertFalse(result['ok'],result)
            self.assertEqual(result['failure_stage'],'acme-cleanup-pending',result)
            self.assertEqual(version_file.read_bytes(),revision)
            self.assertEqual(self.cli('proxy-status')['state'],'running')
            self.assertIsNone(self.owner.poll())
            self.assertFalse(Path('/var/run/homegate/native-service.stop').exists())
        finally:
            receipt.write_bytes(original)
        self.cli('service-stop','--confirm');self.owner.wait(timeout=25);self.cli('service-quiescent')
        observed=json.loads(self.web_request('api/certs')['body'])['certificates'][0]
        self.assertFalse(observed.get('retrying',False),observed)
        self.verify_unchanged(allow_provider_calls=True)
    def test_daemon_maintenance(self):
        import fcntl, socket, ssl
        s=self.acme_setup()
        self.rule(s)
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200);self.end_headers();self.wfile.write(b'HOMEGATE_MAINTENANCE')
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        p=self.cfg('preview_web_rule',s,id='public_tls',domain='example.test',https='1',certificate='cert_a')
        self.cfg('apply',s,confirmation=p['report']['confirmation'],consent='1')
        self.cfg('web_target_put',s,id='public_tls',value='http://127.0.0.1:'+str(server.server_port),consent='1')
        self.publish(s)
        self.save_public_rows(
            {'ddns_id':'ddns_a','account_id':'dns_a','provider':'cloudflare','zone':'example.test','host':'www','enabled':'1'},
            {'web_id':'public_tls','cert_id':'cert_a','cert_environment':'staging','domain':'example.test','enabled':'1','https':'1',
             'target':'http://127.0.0.1:'+str(server.server_port),'external_port':'18443'})
        self.cli('lifecycle-enable','--confirm')
        grant=self.cli('grant-preview','ddns_a');self.cli('grant-commit',grant['confirmation'])
        self.cli('service-plan-set','ddns_a','cert_a','public_tls','open','--confirm')
        self.disable_fixture_setsid();self.start_owner()
        initial=self.wait_service(lambda d:d['state']=='running',seconds=65)
        run=Path('/var/run/homegate');schedule=run/'ddns-schedule';cert_reads=STATE/'maintenance-cert-reads'
        def wait_for(probe,seconds=18):
            deadline=time.monotonic()+seconds
            while time.monotonic()<deadline:
                if self.owner.poll() is not None:
                    self.fail(json.loads((run/'native-service.json').read_text()))
                result=probe()
                if result:return result
                time.sleep(.15)
            report=schedule/'report'
            detail=report.read_text().splitlines()[0] if report.is_file() else 'no DDNS scheduler report'
            self.fail(('Maintenance observation timed out',json.loads((run/'native-service.json').read_text()),detail))
        def waiting():
            try:status=json.loads((schedule/'report').read_text().splitlines()[0])
            except (OSError,ValueError,IndexError):return False
            return status['status']=='waiting' and status['ticks']>=1
        def request():
            context=ssl._create_unverified_context()
            with socket.create_connection(('127.0.0.1',self.proxy_port('example.test')),timeout=4) as plain:
                with context.wrap_socket(plain,server_hostname='example.test') as tls:
                    fingerprint=tls.getpeercert(binary_form=True)
                    tls.sendall(b'GET / HTTP/1.0\r\nHost: example.test\r\n\r\n')
                    with tls.makefile('rb') as response:self.assertIn(b'HOMEGATE_MAINTENANCE',response.read())
                    return fingerprint
        def firewall_active():
            status=self.cli('firewall-status')
            # The status read can overlap the watcher holding firewall.lock.
            # Retry the unavailable reply, but fail on a known inactive state.
            if (status.get('known') is False and status.get('state') is None and
                    status.get('error')=='Firewall state unavailable; inspect retained admission'):
                return False
            self.assertTrue(status['ok'] and status['known'] and status['active'],status)
            return True
        def schedule_event(event):
            # The watcher can briefly hold the control lock while leaving the
            # same live lease in place. Observe a successful signal under the
            # held configuration lock, with bounded retries for that contention.
            def signal():
                self.assertEqual((schedule/'lease').read_bytes(),lease)
                p=subprocess.run(['/usr/bin/homegate','schedule-event',event,'wan6','pppoe-wan'],
                                 capture_output=True,timeout=8)
                if p.returncode==4:return False
                self.assertEqual(p.returncode,0,p)
                self.assertTrue(json.loads(p.stdout)['matched'],p)
                return True
            wait_for(signal,seconds=5)
        wait_for(waiting,seconds=55)
        wait_for(lambda:self.cli('proxy-status')['generation']>=2,seconds=40)
        lease=(schedule/'lease').read_bytes();original_certificate=request()
        wait_for(firewall_active,seconds=8)
        def configured_certificate():
            rows=self.cli('cert-status')['certificates']
            return next((row for row in rows if row.get('certificate')=='cert_a'),None)
        certificate=wait_for(configured_certificate,seconds=8)
        self.assertTrue(certificate['valid'],certificate)
        self.assertFalse(certificate['renew'],certificate)
        with (run/'frontend.lock').open('ab') as held:
            fcntl.flock(held,fcntl.LOCK_EX)
            zones=json.loads(self.web_request('api/dns_zones',{'account':'dns_a'})['body'])
            self.assertEqual(zones.get('error_kind'),'busy',zones)
            submitted=self.web_request('public_action',{'op':'ddns_sync','id':'ddns_a'},True)
            self.assertTrue(submitted['ok'],submitted)
            time.sleep(1)
            status=self.cli('web-job-status',submitted['job'])
            self.assertTrue(status['pending'],status)
        synced=self.web_wait(submitted['job'],seconds=35)
        self.assertTrue(synced['ok'],synced);self.assertIn('notice=',synced['redirect'])
        self.assertEqual((schedule/'lease').read_bytes(),lease);request()
        jobs=Path('/etc/homegate/acme/jobs')
        busy_job='b'*32
        with (run/'ddns-schedule.control.lock').open('ab') as held:
            fcntl.flock(held,fcntl.LOCK_EX)
            refused=subprocess.run(['/usr/sbin/ash','/usr/libexec/homegate/project/core/prototype/homegate-acme-job.sh',
                'issue-live','cert_a',busy_job,'--confirm'],capture_output=True,timeout=10)
            self.assertEqual(refused.returncode,8,refused.stdout)
            self.assertEqual(json.loads(refused.stdout)['effect'],'none')
            self.assertFalse((jobs/busy_job).exists())
        submitted=self.web_request('public_action',{'op':'cert_renew','id':'cert_a'},True)
        renewed=self.web_wait(submitted['job'],seconds=65)
        self.assertTrue(renewed['ok'],renewed);self.assertEqual(renewed['native_job'],submitted['job'])
        wait_for(lambda:request()!=original_certificate)
        self.assertEqual((schedule/'lease').read_bytes(),lease)
        lua=STATE/'tools/lua';normal=lua.read_text()
        lua.write_text(normal.replace('#!/bin/sh\n',r'''#!/bin/sh
case "$1:$2" in
 */worker-process.lua:now)
  if [ -f /teststate/maintenance-clock ];then
   parent=$(tr '\000' ' ' < "/proc/$PPID/cmdline")
   case "$parent" in *'native-service.sh serve ')
    now=$(/usr/bin/lua5.1 /teststate/lua-runner.lua "$@") || exit 7
    touch /teststate/maintenance-clock-used
    printf '%s\n' "$((now+$(cat /teststate/maintenance-clock)))";exit 0;;
   esac
  fi;;
 */homegate-certificate.lua:status)
  if [ -f /teststate/maintenance-clock ];then printf 'status\n' >> /teststate/maintenance-cert-reads;fi;;
esac
''',1))
        self.addCleanup(lua.write_text,normal)
        tool=STATE/'tools/flock'
        target=os.readlink(tool) if tool.is_symlink() else None
        if target is not None:tool.unlink()
        else:self.assertFalse(tool.exists())
        tool.write_text(r'''#!/bin/sh
if [ "$1:${2:-}" = "-n:6" ] && [ -f /teststate/maintenance-cert-reads ];then
 parent=$(tr '\000' ' ' < "/proc/$PPID/cmdline")
 case "$parent" in *'homegate-ddns-authority.sh check ')
  if [ ! -e /var/run/homegate/ddns-schedule ] && mkdir /teststate/resume-lock-injected 2>/dev/null;then
   (exec 6>&- 9>&-;exec 3>>/var/run/homegate/frontend.lock;/usr/sbin/busybox flock 3 || exit 1
    touch /teststate/resume-lock-ready;/usr/sbin/busybox sleep 2) </dev/null >/dev/null 2>&1 &
   until [ -f /teststate/resume-lock-ready ];do /usr/sbin/busybox sleep .05;done
  fi;;
 esac
fi
exec /usr/sbin/busybox flock "$@"
''');tool.chmod(0o755)
        def restore_flock():
            tool.unlink()
            if target is not None:tool.symlink_to(target)
        self.addCleanup(restore_flock)
        clock=STATE/'maintenance-clock';clock.write_text('61')
        wait_for(cert_reads.exists)
        wait_for(lambda:(STATE/'resume-lock-ready').exists() or (schedule/'lease').exists())
        time.sleep(3)
        if self.owner.poll() is not None:self.fail(json.loads((run/'native-service.json').read_text()))
        self.assertEqual((schedule/'lease').read_bytes(),lease)
        reads=len(cert_reads.read_text().splitlines())
        (STATE/'maintenance-clock-used').unlink()
        with (run/'frontend.lock').open('ab') as held:
            fcntl.flock(held,fcntl.LOCK_EX)
            clock.write_text('122')
            wait_for((STATE/'maintenance-clock-used').exists)
            schedule_event('ifupdate')
            time.sleep(2)
            self.assertIsNone(self.owner.poll());request()
        wait_for(lambda:len(cert_reads.read_text().splitlines())>reads)
        self.assertEqual((schedule/'lease').read_bytes(),lease)
        for event in ('ifdown','ifup'):
            schedule_event(event)
            self.assertFalse((schedule/'stop').exists())
            wait_for(waiting)
            self.assertEqual((schedule/'lease').read_bytes(),lease)
            request()
        self.assertEqual(self.wait_service(lambda d:d['state']=='running')['pid'],initial['pid'])
        wait_for(firewall_active,seconds=8);request()
        self.assertEqual(len(json.loads((STATE/'acme-fixture.json').read_text())['orders']),2)
        self.cli('service-stop','--confirm');self.owner.wait(timeout=25);self.cli('service-quiescent')
        self.verify_unchanged(allow_provider_calls=True)
    def test_web_certificate_environment(self):
        import socket, ssl

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200);self.end_headers();self.wfile.write(b'HOMEGATE_TLS')
            def log_message(self,*args):pass

        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        target='http://127.0.0.1:'+str(server.server_port)
        s=self.acme_setup()
        self.rule(s)
        preview=self.cfg('preview_web_rule',s,id='public_plain',domain='www.example.test',https='0',certificate='')
        self.cfg('apply',s,confirmation=preview['report']['confirmation'],consent='1')
        self.cfg('web_target_put',s,id='public_plain',value=target+'/plain',consent='1')
        preview=self.cfg('preview_web_rule',s,id='public_tls',domain='example.test',https='1',certificate='cert_a')
        self.cfg('apply',s,confirmation=preview['report']['confirmation'],consent='1')
        self.cfg('web_target_put',s,id='public_tls',value=target,consent='1')
        self.publish(s)
        dns={'web_id':'public_plain','ddns_id':'ddns_a','account_id':'dns_a','provider':'cloudflare','zone':'example.test','host':'www','enabled':'1','https':'0','target':target+'/plain','external_port':'18080'}
        proxy={'web_id':'public_tls','cert_id':'cert_a','domain':'example.test','enabled':'1','https':'1','target':target,'external_port':'18443'}
        self.save_public_rows(dns,{**proxy,'cert_environment':'staging'})
        self.cli('lifecycle-enable','--confirm')
        grant=self.cli('grant-preview','ddns_a');self.cli('grant-commit',grant['confirmation'])
        self.cli('service-plan-set','ddns_a','cert_a','public_plain,public_tls','open','--confirm')
        self.disable_fixture_setsid();self.start_owner()
        pending=self.wait_service(lambda d:d['state']=='running',seconds=65)
        self.assertEqual(pending['reason'],'certificate')
        with self.assertRaises(ssl.SSLError):
            with socket.create_connection(('127.0.0.1',self.proxy_port('example.test')),timeout=4) as raw:
                with ssl._create_unverified_context().wrap_socket(raw,server_hostname='example.test'):
                    pass
        plain=http.client.HTTPConnection('127.0.0.1',self.proxy_port('www.example.test'),timeout=4)
        try:
            plain.request('GET','/',headers={'Host':'www.example.test'})
            response=plain.getresponse()
            self.assertEqual((response.status,response.read()),(200,b'HOMEGATE_TLS'))
        finally:
            plain.close()
        self.wait_service(lambda d:d['state']=='running' and d['reason']=='ready',seconds=65)

        def request():
            with socket.create_connection(('127.0.0.1',self.proxy_port('example.test')),timeout=4) as plain:
                with ssl._create_unverified_context().wrap_socket(plain,server_hostname='example.test') as tls:
                    certificate=tls.getpeercert(binary_form=True)
                    tls.sendall(b'GET / HTTP/1.0\r\nHost: example.test\r\n\r\n')
                    with tls.makefile('rb') as response:self.assertIn(b'HOMEGATE_TLS',response.read())
                    return certificate

        def wait_generation():
            deadline=time.monotonic()+35
            while True:
                proxy=self.cli('proxy-status')
                if proxy['generation']>=2:return
                self.assertLess(time.monotonic(),deadline,proxy)
                time.sleep(.2)

        wait_generation()
        staging=request()
        self.cli('service-stop','--confirm');self.owner.wait(timeout=25);self.cli('service-quiescent')
        self.owner=None
        enabled=self.web_wait(self.web_request('basic_apply',{'enabled':'1','auto_firewall':'1','mode':'save'},True)['job'])
        self.assertTrue(enabled['ok'],enabled)
        nginx=fixture_component(STATE,'nginx')
        wrapper=nginx.read_text()
        nginx.write_text(wrapper.replace('a=sys.argv[1:]','''from pathlib import Path
a=sys.argv[1:]
marker=Path('/teststate/fail-proxy-launch')
if '-c' in a and '-t' not in a and marker.exists():
    marker.unlink()
    sys.exit(7)
''',1))
        self.addCleanup(nginx.write_text,wrapper)
        marker=STATE/'fail-proxy-launch'
        marker.touch()
        production={**proxy,'cert_environment':'production','zone':'example.test',
                    'host':'@','account_id':'dns_a','provider':'cloudflare'}
        added={'domain':'new.example.test','enabled':'1','https':'0','target':target+'/new','external_port':'18081'}
        form={'mode':'apply','public_service_count':'3'}
        for i,row in enumerate((dns,production,added),1):
            form.update({f'public_service_{i}_{key}':value for key,value in row.items()})
        result=self.web_wait(self.web_request('public_apply',form,True)['job'],seconds=78)
        self.assertTrue(result['ok'] and result.get('runtime_applied'),result)
        self.assertFalse(marker.exists())
        plain=http.client.HTTPConnection('127.0.0.1',self.proxy_port('new.example.test'),timeout=4)
        try:
            plain.request('GET','/',headers={'Host':'new.example.test'})
            response=plain.getresponse()
            self.assertEqual((response.status,response.read()),(200,b'HOMEGATE_TLS'))
        finally:
            plain.close()
        self.wait_service(lambda d:d['state']=='running' and d['reason']=='ready',seconds=65)
        wait_generation()
        self.assertNotEqual(request(),staging)
        certificates=json.loads(self.web_request('api/certs')['body'])['certificates']
        status=next(c for c in certificates if c['id']=='cert_a')
        self.assertEqual(status['environment'],'production')
        self.assertTrue(status['valid'])
        self.assertEqual(len(json.loads((STATE/'acme-fixture.json').read_text())['orders']),2)
        self.cli('service-stop','--confirm')
        self.wait_service(lambda d:d['state']=='stopped')
        self.cli('service-quiescent')
        self.verify_unchanged(allow_provider_calls=True)
    def test_daemon_proxy(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body=b'NATIVE_COORDINATOR_PROXY';self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            def log_message(self,*a):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        s=self.configured();p=self.cfg('preview_web_rule',s,id='plain',domain='example.test',https='0',certificate='')
        self.cfg('apply',s,confirmation=p['report']['confirmation'],consent='1')
        self.cfg('web_target_put',s,id='plain',value='http://127.0.0.1:'+str(server.server_port),consent='1')
        long_domain='.'.join(('a'*63,'b'*63,'c'*63,'d'*56,'test'))
        self.assertEqual(len(long_domain),253)
        p=self.cfg('preview_web_rule',s,id='long',domain=long_domain,https='0',certificate='')
        self.cfg('apply',s,confirmation=p['report']['confirmation'],consent='1')
        self.cfg('web_target_put',s,id='long',value='http://127.0.0.1:'+str(server.server_port),consent='1')
        public=self.backup(s);lines=public.splitlines()
        for i,line in enumerate(lines):
            if line.strip().startswith("option 'http_port'") or line.strip().startswith('option http_port'):lines[i]="\toption http_port '18080'"
        candidate=self.with_custom_port(self.with_custom_port('\n'.join(lines)+'\n','plain'),'long')
        self.assertNotEqual(candidate,public)
        preview=self.cfg('backup_preview',s,backup=candidate);self.cfg('apply',s,confirmation=preview['report']['confirmation'],consent='1')
        preview=self.cfg('preview_wol_host',s,id='wake_a',name='Wake host',mac='c8-7f-54-53-6b-80')
        self.cfg('apply',s,confirmation=preview['report']['confirmation'],consent='1')
        self.publish(s);self.cfg('lifecycle_enable',s,consent='1')
        self.cli('service-plan-set','-','-','plain,long','open','--confirm');self.disable_fixture_setsid()
        self.start_owner();self.wait_service(lambda d:d['state']=='running',seconds=30)
        public_status=self.cli('proxy-status')
        if not public_status['http_listening']:
            root=Path('/var/run/homegate/proxy');pid=(root/'nginx.pid').read_text().strip();owner=(root/'owner').read_text().strip().split(':')[0]
            print('LISTENER_PROOF_DIAGNOSTIC:'+json.dumps({'pid_mode':oct((root/'nginx.pid').stat().st_mode&0o777),'owner':owner,'pid':pid,'stat':Path('/proc',pid,'stat').read_text(),'owner_stat':Path('/proc',owner,'stat').read_text(),'cmdline':Path('/proc',pid,'cmdline').read_bytes().replace(b'\0',b'|').decode(errors='replace'),'fds':[os.readlink(p) for p in Path('/proc',pid,'fd').iterdir()],'tcp':Path('/proc/net/tcp').read_text(),'tcp6':Path('/proc/net/tcp6').read_text()},sort_keys=True),flush=True)
        self.assertTrue(public_status['http_listening'],public_status);self.assertFalse(public_status['https_listening']);self.assertEqual(public_status['http_port'],10080)
        pidfile=Path('/var/run/homegate/proxy/nginx.pid');saved_pid=pidfile.read_bytes();pidfile.write_text(str(os.getpid())+'\n')
        self.assertFalse(self.cli('proxy-status')['http_listening']);pidfile.write_bytes(saved_pid);self.assertTrue(self.cli('proxy-status')['http_listening'])
        result=self.web_wait(self.web_request('wol_action',{'op':'wake','id':'wake_a'},True)['job'])
        self.assertTrue(result['ok'],result)
        self.verify_wake_capture({'raw_sent':9,'udp_sent':6,'device_wake_verified':False})
        self.assertEqual(pidfile.read_bytes(),saved_pid)
        self.assertTrue(self.cli('proxy-status')['http_listening'])
        proxy_port=self.proxy_port('example.test')
        conn=http.client.HTTPConnection('127.0.0.1',proxy_port,timeout=5);conn.request('GET','/?private=ACCESS_QUERY_SENTINEL',headers={'Host':'example.test'})
        response=conn.getresponse();self.assertEqual(response.status,200);self.assertEqual(response.read(),b'NATIVE_COORDINATOR_PROXY');conn.close()
        conn=http.client.HTTPConnection('127.0.0.1',proxy_port,timeout=5,source_address=('127.0.0.2',0));conn.request('GET','/',headers={'Host':'example.test'});response=conn.getresponse();self.assertEqual(response.status,200);response.read();conn.close()
        def audit(predicate):
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                rows=self.cli('access-recent')['entries']
                if predicate(rows):return rows
                time.sleep(.1)
            self.fail(('Audit observation timeout',rows))
        audit(lambda rows:len(rows)==2)
        log=Path('/var/log/homegate.log')
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            events=log.read_text() if log.exists() else ''
            if '127.0.0.1 → http://example.test:18080，已放行' in events:break
            time.sleep(.1)
        else:self.fail('Public access with validated external port missing from log')
        self.assertNotIn('ACCESS_QUERY_SENTINEL',events)
        message='127.0.0.1 → http://example.test:18080，已放行'
        time.sleep(2.1)
        conn=http.client.HTTPConnection('127.0.0.1',proxy_port,timeout=5)
        conn.request('GET','/another',headers={'Host':'example.test'})
        response=conn.getresponse();self.assertEqual(response.status,200);response.read();conn.close()
        audit(lambda rows:any(row['ip']=='127.0.0.1' and row['count']>=2 for row in rows))
        time.sleep(2.1)
        self.assertEqual(log.read_text().count(message),1)
        self.assertEqual(len(self.cli('access-clear-entry','127.0.0.1','EXAMPLE.TEST.')['entries']),1)
        rows=audit(lambda rows:len(rows)==1);self.assertEqual(rows[0]['ip'],'127.0.0.2')
        conn=http.client.HTTPConnection('::1',proxy_port,timeout=5);conn.request('GET','/',headers={'Host':'example.test'});response=conn.getresponse();self.assertEqual(response.status,200);response.read();conn.close()
        audit(lambda rows:len(rows)==2)
        rows=self.cli('access-clear-entry','0:0:0:0:0:0:0:1','example.test')['entries'];self.assertEqual(len(rows),1);self.assertEqual(rows[0]['ip'],'127.0.0.2')
        self.assertEqual(self.cli('access-clear-denied')['entries'],rows)
        self.assertEqual(self.cli('access-clear-all')['entries'],[])
        conn=http.client.HTTPConnection('127.0.0.1',proxy_port,timeout=5)
        conn.request('GET','/',headers={'Host':long_domain})
        response=conn.getresponse()
        self.assertEqual(response.status,200)
        self.assertEqual(response.read(),b'NATIVE_COORDINATOR_PROXY')
        conn.close()
        rules=json.loads((STATE/'fw-kernel.json').read_text());self.assertIn('HG_NATIVE_NAT',rules['nat']);self.assertEqual(rules['nat']['HOMEGATE_NAT'],[['-j','RETURN']])
        self.cli('service-stop','--confirm');self.owner.wait(timeout=20);self.cli('service-quiescent')
        rules=json.loads((STATE/'fw-kernel.json').read_text());self.assertNotIn('HG_NATIVE_NAT',rules['nat']);self.assertEqual(rules['nat']['HOMEGATE_NAT'],[['-j','RETURN']]);self.verify_unchanged()
    def test_daemon_idle_firewall(self):
        s=self.configured()
        p=self.cfg('preview_web_rule',s,id='plain',domain='example.test',https='0',certificate='')
        self.cfg('apply',s,confirmation=p['report']['confirmation'],consent='1')
        self.cfg('web_target_put',s,id='plain',value='http://127.0.0.1:9',consent='1')
        self.publish(s);self.cfg('lifecycle_enable',s,consent='1')
        self.cli('service-plan-set','-','-','-','open','--confirm')
        (STATE/'tools/ubus').write_text("""#!/bin/sh
case "$*" in
 'call network.interface.lan status') printf '{"up":true,"l3_device":"br-lan"}\\n';;
 *) printf '{}\\n';;
esac
""")
        path=STATE/'fw-kernel.json'
        baseline=json.loads(path.read_text())
        self.start_owner();self.wait_service(lambda d:d['state']=='running',seconds=25)
        def expected(final,reset=True):
            return [['-d',f'2001:0db8:0000:0000:0000:0000:0000:{final}/128','-i',source,
                     '-p','tcp','--dport',port]+(['-j','REJECT','--reject-with','tcp-reset']
                     if reset else ['-j','DROP'])
                    for source in ('pppoe-wan','br-lan') for port in ('80','443')]
        active=json.loads(path.read_text())
        self.assertEqual(active['nat']['HG_NATIVE_NAT'],[])
        self.assertEqual(active['filter']['HG_NATIVE_INPUT'],expected('0002'))
        self.assertFalse(Path('/var/run/homegate/proxy').exists())
        self.assertTrue(Path('/etc/homegate/firewall-owned').is_file())

        ip=STATE/'tools/ip'
        ip.write_text(ip.read_text().replace('2001:db8::2/64','2001:db8::9/64'))
        path.write_text(json.dumps(baseline))
        deadline=time.monotonic()+22
        while True:
            rules=json.loads(path.read_text())
            if rules['filter'].get('HG_NATIVE_INPUT')==expected('0009'):break
            self.assertLess(time.monotonic(),deadline,rules);time.sleep(.2)
        self.assertEqual(rules['nat']['HG_NATIVE_NAT'],[])
        self.cli('service-stop','--confirm');self.owner.wait(timeout=20);self.cli('service-quiescent')
        self.assertEqual(json.loads(path.read_text()),baseline)
        self.assertFalse(Path('/etc/homegate/firewall-owned').exists())
        fault=STATE/'fw-fault';fault.write_text('no-tcp-reset')
        self.start_owner();self.wait_service(lambda d:d['state']=='running',seconds=25)
        self.assertEqual(json.loads(path.read_text())['filter']['HG_NATIVE_INPUT'],expected('0009',reset=False))
        self.assertTrue(self.cli('firewall-status')['active'])
        receipt=json.loads(Path('/var/run/homegate/firewall/desired.json').read_text())
        self.assertEqual(receipt['wan_drop_ports'],{'80':True,'443':True})
        self.cli('service-stop','--confirm');self.owner.wait(timeout=20);self.cli('service-quiescent')
        self.assertEqual(json.loads(path.read_text()),baseline)
        fault.unlink()
        self.verify_unchanged()

    def test_daemon_management(self):
        import socket, ssl
        class LuCI(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'LOCAL-LUCI')
            def log_message(self,*args):pass

        upstream=http.server.ThreadingHTTPServer(('127.0.0.1',0),LuCI)
        thread=threading.Thread(target=upstream.serve_forever,daemon=True)
        thread.start();self.addCleanup(upstream.server_close);self.addCleanup(upstream.shutdown)
        local_port=str(upstream.server_port)
        uci=STATE/'tools/uci';uci.unlink(missing_ok=True)
        uci.write_text(f"""#!/bin/sh
[ "$*" = '-q get uhttpd.main.listen_http' ] || exit 1
echo '127.0.0.1:{local_port}'
""");uci.chmod(0o755)
        (STATE/'tools/ubus').write_text("""#!/bin/sh
case "$*" in
 'call network.interface.lan status') printf '{"up":true,"l3_device":"br-lan"}\\n';;
 *) printf '{}\\n';;
esac
""")
        session=self.configured()
        domain='router.example.test'
        def management_domains():
            return json.loads(self.web_request('api/management_domains')['body'])
        self.assertFalse(management_domains()['domains'])
        pair=self.certificate_pair('management-local',domains='DNS:'+domain,date_case='current')
        fields={'mode':'save','public_service_count':'1',
                'public_service_1_domain':domain,'public_service_1_target':'http://192.168.2.2:'+local_port,
                'public_service_1_external_port':'56813','public_service_1_enabled':'0','public_service_1_https':'1',
                'public_service_1_cert_mode':'local','public_service_1_local_cert_pem':pair[0],
                'public_service_1_local_key_pem':pair[1]}
        def save(fields):
            return self.web_wait(self.web_request('public_apply',fields,True)['job'],seconds=40)
        invalid={**fields,'public_service_1_target':'http://127.0.0.1:'+local_port}
        self.assertEqual(save(invalid)['error'],'当前应用条目禁填本机路由器内网网址。获取正式证书后开启「路由管理页面」。')
        for port in ('','80','443'):
            attempt=save({**fields,'public_service_1_external_port':port})
            self.assertFalse(attempt['ok'],attempt)
            self.assertIn('自定义公网端口',attempt['error'])
        manager={'management_domain':domain,'management_wan':'1'}
        before=self.cli('config-status')['revision']
        rejected=save({**fields,**manager})
        self.assertFalse(rejected['ok'],rejected);self.assertIn('暂时没有可用的正式证书',rejected['error'])
        self.assertEqual(self.cli('config-status')['revision'],before)
        self.assertFalse(self.web_request('public')['data']['certificates'])
        result=save(fields);self.assertTrue(result['ok'],result)
        self.assertEqual(management_domains(),{'ok':True,'domains':[domain]})
        row=self.web_request('public')['data']['services'][0]
        certificate=row['cert_id']
        kept={k:v for k,v in fields.items() if not k.endswith(('_cert_pem','_key_pem'))}
        kept.update(public_service_1_web_id=row['web_id'],public_service_1_cert_id=certificate)
        result=save({**kept,**manager});self.assertTrue(result['ok'],result)
        settings=self.web_request('public')['data']['main']
        self.assertEqual((settings['management_domain'],settings['management_wan']),(domain,'1'))
        self.assertEqual(settings['management_certificate'],certificate)
        self.assertTrue(self.cli('certificate-status',certificate)['valid'])
        kernel=STATE/'fw-kernel.json'
        baseline=json.loads(kernel.read_text())

        def start():
            self.cfg('lifecycle_enable',session,consent='1')
            self.start_owner();self.wait_service(lambda d:d['state']=='running',seconds=40)
            rules=json.loads(kernel.read_text())
            mapping=[(r[r.index('-i')+1],r[r.index('--dport')+1]) for r in rules['nat']['HG_NATIVE_NAT']]
            self.assertEqual(mapping,[('pppoe-wan','80'),('pppoe-wan','443'),('br-lan','80'),('br-lan','443')])
            permits=[r for r in rules['filter']['HG_NATIVE_INPUT'] if r[-1]=='ACCEPT']
            self.assertTrue(all('--ctorigdstport' in r and 'DNAT' in r for r in permits))
            self.assertEqual(len(permits),len(mapping))
            with socket.create_connection(('::1',10443),timeout=3) as peer:
                with ssl._create_unverified_context().wrap_socket(peer,server_hostname=domain) as tls:
                    tls.sendall(f'GET /cgi-bin/luci/ HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n'.encode())
                    with tls.makefile('rb') as reader:
                        self.assertIn(b'LOCAL-LUCI',reader.read())
            with socket.create_connection(('::1',10443),timeout=3) as peer:
                with ssl._create_unverified_context().wrap_socket(peer,server_hostname=domain) as tls:
                    tls.sendall(f'GET /unrelated HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n'.encode())
                    with tls.makefile('rb') as reader:
                        self.assertIn(b'404',reader.readline())
            with socket.create_connection(('::1',10443),timeout=3) as peer:
                with ssl._create_unverified_context().wrap_socket(peer,server_hostname=domain) as tls:
                    tls.sendall(b'GET / HTTP/1.1\r\nHost: other.example.test\r\nConnection: close\r\n\r\n')
                    with tls.makefile('rb') as reader:
                        self.assertIn(reader.readline().split()[1],(b'404',b'421'))
                        self.assertNotIn(b'LOCAL-LUCI',reader.read())
            with socket.create_connection(('::1',10080),timeout=3) as peer:
                peer.sendall(f'GET /path?q=1 HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n'.encode())
                with peer.makefile('rb') as reader:
                    self.assertIn(f'Location: https://{domain}/path?q=1'.encode(),reader.read())
            self.cli('service-stop','--confirm');self.owner.wait(timeout=22);self.cli('service-quiescent')
            self.assertEqual(json.loads(kernel.read_text()),baseline)

        start()
        missing=save({'mode':'apply','public_service_count':'0',**manager})
        self.assertIn('开启 HTTPS',missing['error'])
        companion={k.replace('_1_','_2_'):v for k,v in kept.items() if k.startswith('public_service_1_')}
        companion.update(public_service_2_web_id='',public_service_2_external_port='56814',public_service_2_https='0',
                         public_service_2_target='http://192.168.2.3:'+local_port)
        result=save({**kept,**companion,**manager,'public_service_count':'2'});self.assertTrue(result['ok'],result)
        self.assertEqual(self.web_request('public')['data']['main']['management_domain'],domain)
        rows=self.web_request('public')['data']['services']
        http_row=next(row for row in rows if row['external_port']=='56814')
        http_fields={key.replace('_2_','_1_'):value for key,value in companion.items()}
        http_fields.update(public_service_1_web_id=http_row['web_id'],public_service_1_cert_id='')
        result=save({**http_fields,**manager,'mode':'apply','public_service_count':'1'})
        self.assertFalse(result['ok'],result)
        self.assertIn('开启 HTTPS',result['error'])
        result=save({**http_fields,'management_domain':'','management_wan':'0','mode':'apply','public_service_count':'1'})
        self.assertTrue(result['ok'],result)
        public=self.web_request('public')['data']
        self.assertEqual([row['https'] for row in public['services']],['0'])
        self.assertEqual(public['main']['management_domain'],'')
        result=save({'mode':'apply','public_service_count':'0','management_domain':'','management_wan':'0'})
        self.assertTrue(result['ok'],result)
        self.assertEqual(self.web_request('public')['data']['main']['management_domain'],'')
        self.cfg('lifecycle_enable',session,consent='1')
        self.cli('service-plan-set','-','-','-','open','--confirm')
        self.start_owner();self.wait_service(lambda d:d['state']=='running',seconds=40)
        rules=json.loads(kernel.read_text())
        self.assertEqual(rules['nat']['HG_NATIVE_NAT'],[])
        filters=rules['filter']['HG_NATIVE_INPUT']
        for device,verdict in (('pppoe-wan','REJECT'),('br-lan','REJECT')):
            for port in ('80','443'):
                self.assertTrue(any(device in rule and port in rule and verdict in rule for rule in filters),filters)
        direct=http.client.HTTPConnection('127.0.0.1',upstream.server_port,timeout=3)
        try:
            direct.request('GET','/cgi-bin/luci/');self.assertIn(b'LOCAL-LUCI',direct.getresponse().read())
        finally:direct.close()
        self.cli('service-stop','--confirm');self.owner.wait(timeout=22);self.cli('service-quiescent')

        self.assertTrue(self.cli('certificate-status',certificate)['valid'])
        self.assertEqual(len(self.web_request('public')['data']['public_history']),2)
        new_domain='newrouter.example.test'
        plain={**manager,'management_domain':new_domain,'mode':'save','public_service_count':'1','public_service_1_account_id':'dns_a',
               'public_service_1_zone':'example.test','public_service_1_host':'newrouter',
               'public_service_1_provider':'cloudflare','public_service_1_external_port':'56813',
               'public_service_1_enabled':'0','public_service_1_https':'0',
               'public_service_1_target':'http://192.168.2.2:'+local_port}
        before=self.cli('config-status')['revision']
        missing_https=save(plain);self.assertFalse(missing_https['ok'],missing_https)
        self.assertIn('开启 HTTPS',missing_https['error'])
        self.assertEqual(self.cli('config-status')['revision'],before)
        self.assertEqual([row['id'] for row in self.web_request('public')['data']['certificates']],[certificate])
        pending={**plain,'public_service_1_https':'1'}
        result=save({**pending,'management_domain':'','management_wan':'0'});self.assertTrue(result['ok'],result)
        public=self.web_request('public')['data']
        self.assertEqual(len(public['certificates']),2)
        row=public['services'][0]
        self.assertFalse(self.cli('certificate-status',row['cert_id'])['valid'])
        before=self.cli('config-status')['revision']
        result=save({**pending,'public_service_1_web_id':row['web_id'],'public_service_1_cert_id':row['cert_id']})
        self.assertFalse(result['ok'],result);self.assertIn('暂时没有可用的正式证书',result['error'])
        self.assertEqual(self.cli('config-status')['revision'],before)
        self.verify_unchanged()

    def test_cli_firewall(self):
        import fcntl
        session=self.configured();kernel=STATE/'fw-kernel.json';baseline=json.loads(kernel.read_text())
        self.cli('firewall-apply',ok=False);self.assertEqual(json.loads(kernel.read_text()),baseline)
        idle=self.cli('firewall-cleanup');self.assertTrue(idle['known']);self.assertFalse(idle['active'])
        p=self.cfg('preview_web_rule',session,id='plain',domain='example.test',https='0',certificate='')
        self.cfg('apply',session,confirmation=p['report']['confirmation'],consent='1');self.cfg('web_target_put',session,id='plain',value='http://127.0.0.1:9',consent='1')
        public=self.backup(session);lines=public.splitlines()
        for n,line in enumerate(lines):
            if line.strip().startswith("option 'http_port'") or line.strip().startswith('option http_port'):lines[n]="\toption http_port '18080'"
        candidate=self.with_custom_port('\n'.join(lines)+'\n','plain');self.assertNotEqual(candidate,public)
        p=self.cfg('backup_preview',session,backup=candidate);self.cfg('apply',session,confirmation=p['report']['confirmation'],consent='1');self.publish(session);self.cfg('lifecycle_enable',session,consent='1')
        self.cli('proxy-start','plain','open','--confirm');deadline=time.monotonic()+12
        while self.cli('proxy-status')['state']!='running':self.assertLess(time.monotonic(),deadline);time.sleep(.1)
        applied=self.cli('firewall-apply');self.assertTrue(applied['known']);self.assertTrue(applied['active']);self.assertEqual(applied['wan_device'],'pppoe-wan')
        private_port=str(self.proxy_port('example.test'))
        active=json.loads(kernel.read_text());self.assertEqual(active['nat']['HG_NATIVE_NAT'],[['-i','pppoe-wan','-p','tcp','--dport','18080','-j','REDIRECT','--to-ports',private_port]])
        wan_guard=[['-d','2001:0db8:0000:0000:0000:0000:0000:0002/128','-i','pppoe-wan',
                    '-p','tcp','--dport',port,'-j','REJECT','--reject-with','tcp-reset'] for port in ('80','443')]
        self.assertEqual(active['filter']['HG_NATIVE_INPUT'],wan_guard+[['-i','pppoe-wan','-p','tcp','--dport',private_port,'-j','ACCEPT']])
        self.cli('firewall-apply');self.assertEqual(json.loads(kernel.read_text()),active)
        (STATE/'tools/ubus').write_text('''#!/bin/sh
case "$*" in
 'call network.interface.lan status') printf '{"up":true,"l3_device":"br-lan"}\\n';;
 *) printf '{}\\n';;
esac
''')
        self.cli('firewall-apply')
        lan_rule=['-d','2001:0db8:0000:0000:0000:0000:0000:0002/128','-i','br-lan','-p','tcp',
                  '--dport','18080','-j','REDIRECT','--to-ports',private_port]
        with_lan=json.loads(kernel.read_text())
        self.assertEqual(with_lan['nat']['HG_NATIVE_NAT'],active['nat']['HG_NATIVE_NAT']+[lan_rule])
        expected_filter=active['filter']
        expected_filter['HG_NATIVE_INPUT']=wan_guard+[
            ['-d',lan_rule[1],'-i','br-lan','-p','tcp','--dport',port,'-j','REJECT','--reject-with','tcp-reset'] for port in ('80','443')
        ]+expected_filter['HG_NATIVE_INPUT'][len(wan_guard):]
        self.assertEqual(with_lan['filter'],expected_filter)
        self.assertEqual(self.cli('firewall-status')['state'],'active')
        report=Path('/var/run/homegate/firewall/report.json')
        def wait_for_report(predicate):
            deadline=time.monotonic()+18
            while True:
                observed=json.loads(report.read_text())
                if predicate(observed):return observed
                self.assertLess(time.monotonic(),deadline,observed);time.sleep(.2)
        ip=STATE/'tools/ip';original_ip=ip.read_text()
        ip.write_text(original_ip.replace('2001:db8::2/64','fe80::2/64'))
        try:
            offline=wait_for_report(lambda r:r['known'] and r.get('error_kind')=='wan_unavailable')
            self.assertTrue(offline['automatic_reconcile'],offline)
            self.assertFalse(offline['active'],offline)
        finally:
            ip.write_text(original_ip)
        wait_for_report(lambda r:r['active'] and not r.get('error_kind'))
        self.assertEqual(json.loads(kernel.read_text()),with_lan)
        marker=Path('/etc/homegate/firewall-owned');self.assertTrue(marker.is_file())
        for table,parent,chain,extra in [('nat','PREROUTING','HG_NATIVE_NAT',['-i','br-lan','-j','HG_NATIVE_NAT']),('filter','INPUT','HG_NATIVE_INPUT',['-i','br-lan','-j','HG_NATIVE_INPUT']),('nat','PREROUTING','HG_NATIVE_NAT',['-g','HG_NATIVE_NAT']),('filter','THIRD_PARTY_FILTER','HG_NATIVE_INPUT',['-j','HG_NATIVE_INPUT'])]:
            before=json.loads(kernel.read_text());new_parent=parent not in before[table];before[table].setdefault(parent,[]).append(extra);kernel.write_text(json.dumps(before))
            # The live WAN watcher also takes firewall.lock. Require the foreign
            # reference refusal after any brief unavailable replies with no writes.
            deadline=time.monotonic()+5
            while True:
                refused=self.cli('firewall-cleanup',ok=False)
                self.assertFalse(refused['known'],refused)
                self.assertEqual(json.loads(kernel.read_text()),before)
                self.assertTrue(marker.is_file())
                if refused.get('error_kind')=='foreign_reference':break
                self.assertIsNone(refused.get('error_kind'),refused)
                self.assertEqual(refused.get('error'),'Firewall state unavailable; inspect retained admission',refused)
                self.assertLess(time.monotonic(),deadline,refused)
                time.sleep(.15)
            before[table][parent].remove(extra)
            if new_parent:del before[table][parent]
            kernel.write_text(json.dumps(before))
        self.action_result('firewall-foreign-reference',both_tables_refused=True,goto_and_other_chain_refused=True,entire_kernel_model_retained=True,owner_marker_retained=True)
        with Path('/var/run/homegate/firewall.lock').open('ab') as held:
            fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB);before=kernel.read_bytes();calls=(STATE/'fw-calls').read_bytes()
            unavailable=self.cli('firewall-status')
            self.assertIs(unavailable['known'],False,unavailable)
            self.assertIs(unavailable['active'],False,unavailable)
            self.assertNotIn('state',unavailable)
            self.assertEqual(unavailable['error'],'Firewall state unavailable; inspect retained admission')
            self.cli('firewall-apply',ok=False);self.cli('firewall-cleanup',ok=False);self.assertEqual(kernel.read_bytes(),before);self.assertEqual((STATE/'fw-calls').read_bytes(),calls)
        saved=marker.with_name('.saved-firewall-owner');self.assertFalse(saved.exists());marker.rename(saved);marker.symlink_to(saved)
        before=kernel.read_bytes();self.cli('firewall-cleanup',ok=False);self.assertEqual(kernel.read_bytes(),before);marker.unlink();saved.rename(marker)
        # Duplicate exact owned jumps may be removed; legacy chains remain.
        duplicate=json.loads(kernel.read_text());duplicate['nat']['PREROUTING'].append(['-j','HG_NATIVE_NAT']);kernel.write_text(json.dumps(duplicate))
        self.cli('firewall-cleanup');self.assertEqual(json.loads(kernel.read_text()),baseline);self.assertFalse(marker.exists())
        self.cli('firewall-cleanup');self.assertEqual(json.loads(kernel.read_text()),baseline)
        self.action_result('firewall-direct-success-and-ownership',exact_rules=True,idempotent_apply_and_cleanup=True,duplicate_owned_jumps_removed=True,legacy_chains_preserved=True,concurrent_owner_refused=True,unsafe_marker_refused=True)
        fault=STATE/'fw-fault';fault.write_text('fail-once');failed=self.cli('firewall-apply',ok=False)
        self.assertTrue(failed['known']);self.assertFalse(failed['active']);self.assertEqual(failed['state'],'apply_failed_clean');self.assertEqual(json.loads(kernel.read_text()),baseline);self.assertTrue(marker.exists())
        self.cli('firewall-cleanup');self.cli('firewall-apply');before=json.loads(kernel.read_text());fault.write_text('cleanup-fail')
        failed=self.cli('firewall-cleanup',ok=False);self.assertFalse(failed['known']);self.assertEqual(json.loads(kernel.read_text()),before);self.assertTrue(marker.exists());fault.unlink()
        self.cli('firewall-cleanup');self.assertEqual(json.loads(kernel.read_text()),baseline);self.assertFalse(marker.exists())
        fault.write_text('permission');unknown=self.cli('firewall-status');self.assertFalse(unknown['known']);self.assertFalse(unknown['ok']);self.assertEqual(json.loads(kernel.read_text()),baseline);fault.unlink()
        self.action_result('firewall-direct-failure',partial_apply_cleaned=True,failed_cleanup_retained=True,explicit_recovery_succeeded=True,backend_denial_unknown=True,real_kernel_verified=False)
        self.cli('proxy-stop','--confirm');deadline=time.monotonic()+12
        while True:
            report=self.cli('proxy-status')
            # Only after accepted stop: a query may return the exact unknown
            # response while the owner exits between its lock/identity reads.
            # Unknown never proves stopped; retain the original12s deadline.
            unknown=all(report.get(k)==v for k,v in {'api_version':1,'native':True,'ok':False,'phase':'proxy','effect':'none','write_ready':False,'error':'Proxy unavailable; inspect retained session'}.items())
            if not unknown:
                self.assertIs(report.get('ok'),True,report);self.assertIsInstance(report.get('running'),bool,report)
                if report.get('state')=='stopped' and report['running'] is False:break
            self.assertLess(time.monotonic(),deadline);time.sleep(.1)
        self.cli('proxy-reap','--confirm');self.verify_unchanged()
    def test_cli_selftest(self):
        s=self.configured();before=self.backup(s);store=Path('/etc/homegate/transactions')
        snapshot={str(p.relative_to(store)):p.read_bytes() for p in store.rglob('*') if p.is_file()}
        report=self.cli('selftest');self.assertTrue(report['ok'],report)
        self.assertEqual(report['cases'],sorted(report['cases'],key=lambda x:x['name']))
        cases={x['name']:x for x in report['cases']}
        for name in ['basic/save','basic/reject-invalid','basic/commit-failure','request/unknown-route','request/invalid-field','request/nul-field','request/oversize']:
            self.assertEqual(cases[name]['status'],'PASS',report)
        self.assertEqual(cases['live-DNS-ACME-proxy-firewall-WOL']['status'],'SKIP')
        self.assertTrue(all(x['scope']=='isolated-fake-host' for x in report['cases'] if x['status']!='SKIP'))
        self.assertFalse(report['target_ABI_verified']);self.assertGreaterEqual(report['duration_ms'],0)
        # Fault only this interpreter's controller loader. Installed code stays
        # under the original read-only mount and no privilege is added.
        fault=STATE/'offline-fault.lua';fault.write_text("""local original=loadfile
function loadfile(path)
 if path=='/usr/libexec/homegate/legacy-controller.lua' then
  local f=assert(io.open(path,'rb'));local raw=f:read('*a');f:close()
  local n;raw,n=raw:gsub('function action_basic_apply%(%)',\"function action_basic_apply() error('injected offline failure')\",1);assert(n==1)
  return loadstring(raw,'@'..path)
 end
 return original(path)
end
arg[0]='/usr/libexec/homegate/native-cli.lua';arg[1]='selftest'
assert(original(arg[0]))()
""")
        p=subprocess.run(['/usr/sbin/lua',str(fault)],capture_output=True,timeout=18)
        self.assertEqual(p.returncode,1,p.stderr);bad=json.loads(p.stdout);self.assertFalse(bad['ok'])
        self.assertEqual(next(x['status'] for x in bad['cases'] if x['name']=='basic/save'),'FAIL')
        self.assertEqual(self.backup(s),before)
        self.assertEqual({str(p.relative_to(store)):p.read_bytes() for p in store.rglob('*') if p.is_file()},snapshot)
        self.assertFalse(Path('/tmp/homegate-frontend-jobs').exists());self.verify_unchanged()
    def test_cli_ddns(self):
        import datetime
        s=self.configured();self.rule(s);self.cfg('lifecycle_enable',s,consent='1')
        before=self.cli('ddns-status')['results'][0];self.assertTrue(before['at_unknown']);self.assertEqual(before['at'],'')
        grant=self.cli('grant-preview','ddns_a');self.cli('grant-commit',grant['confirmation'])
        self.disable_fixture_setsid()
        authority=STATE/'libexec/homegate/project/core/prototype/homegate-ddns-authority.sh'
        original=authority.read_bytes()
        header,body=original.split(b'\n',1)
        delayed=STATE/'ddns-snapshot-delayed'
        authority.write_bytes(header+b'''
if [ "${1:-}" = snapshot-rule ] && [ ! -e /teststate/ddns-snapshot-delayed ]; then
    : > /teststate/ddns-snapshot-delayed
    sleep 6
fi
'''+body)
        try:
            started=time.time()
            d=self.cli('ddns-sync','ddns_a')
        finally:
            authority.write_bytes(original)
        self.assertTrue(delayed.exists())
        self.assertTrue(d['ok'],d)
        self.assertEqual(d['phase'],'ddns');row=d['results'][0]
        self.assertEqual((row['rule'],row['domain'],row['status']),('ddns_a','www.example.test','unchanged'))
        self.assertGreaterEqual(datetime.datetime.fromisoformat(row['at'].replace('Z','+00:00')).timestamp(),int(started))
        status=self.cli('ddns-status')['results'][0];self.assertFalse(status['at_unknown']);self.assertEqual(status['status'],'unchanged')
        observed=status['at'];calls=(STATE/'provider-calls').read_bytes()
        d=self.cli('ddns-sync','ddns_a',ok=False);self.assertFalse(d['ok']);self.assertEqual(d['results'][0]['native_status'],'waiting')
        d=self.cli('ddns-sync',ok=False);self.assertFalse(d['ok']);self.assertEqual(d['results'][0]['native_status'],'waiting')
        self.assertEqual(self.cli('ddns-status')['results'][0]['at'],observed)
        self.assertEqual((STATE/'provider-calls').read_bytes(),calls)
        d=self.cli('ddns-sync','missing',ok=False);self.assertFalse(d['ok']);self.assertEqual(d['results'],[])
        (STATE/'provider-mode').write_text('delete-present')
        d=self.cli('ddns-delete','ddns_a');self.assertTrue(d['ok']);self.assertEqual(d['results'][0]['status'],'deleted')
        self.assertEqual(d['results'][0]['domain'],'www.example.test')
        self.assertEqual(self.cli('ddns-status')['results'][0]['at'],observed)
        self.verify_unchanged(allow_provider_calls=True)
    def test_cli_ddns_unknown(self):
        s=self.configured();self.rule(s);self.seed_unpublished_generation(63)
        saved=self.web_wait(self.web_request('maintenance_apply',{'mode':'save','log_max_lines':'1100'},True)['job'])
        self.assertTrue(saved['ok'],saved)
        self.assertEqual(self.cli('config-status')['revision'],65)
        self.cfg('lifecycle_enable',s,consent='1')
        grant=self.cli('grant-preview','ddns_a');self.cli('grant-commit',grant['confirmation'])
        self.disable_fixture_setsid()
        (STATE/'provider-mode').write_text('unknown')
        d=self.cli('ddns-sync','ddns_a',ok=False);self.assertFalse(d['ok']);self.assertEqual(d['results'][0]['status'],'error')
        self.assertTrue(d['results'][0]['reconciliation_required']);self.assertEqual(d['results'][0]['native_effect'],'unknown')
        status=self.cli('ddns-status');self.assertFalse(status['ok']);self.assertEqual(status['results'][0]['status'],'error');self.assertFalse(status['results'][0]['at_unknown'])
        calls=(STATE/'provider-calls').read_bytes();store=Path('/etc/homegate/transactions')
        retained={str(p.relative_to(store)):p.read_bytes() for p in store.rglob('*') if p.is_file()}
        self.cli('ddns-sync','ddns_a',ok=False);self.cli('ddns-sync',ok=False)
        self.assertEqual((STATE/'provider-calls').read_bytes(),calls)
        self.assertEqual({str(p.relative_to(store)):p.read_bytes() for p in store.rglob('*') if p.is_file()},retained)
        self.verify_unchanged(allow_provider_calls=True)
    def test_cli_ddns_batch(self):
        s=self.configured();self.rule(s);self.cfg('lifecycle_enable',s,consent='1')
        grant=self.cli('grant-preview','ddns_a');self.cli('grant-commit',grant['confirmation'])
        self.disable_fixture_setsid()
        d=self.cli('ddns-sync');self.assertTrue(d['ok']);self.assertEqual(d['native_phase'],'ddns-batch')
        self.assertEqual(len(d['results']),1);self.assertEqual(d['results'][0]['status'],'unchanged')
        self.assertEqual(d['results'][0]['domain'],'www.example.test');self.assertEqual(d['results'][0]['at_scope'],'request-start')
        status=self.cli('ddns-status');self.assertEqual(status['results'][0]['at'],status['updated_at']);self.assertFalse(status['results'][0]['at_unknown'])
        self.verify_unchanged(allow_provider_calls=True)
    def test_cli_queue(self):
        s=self.configured();before=Path('/etc/config/homegate').read_bytes()
        request=STATE/'request';request.write_text('{"route":"config_export","form":{},"write":true}');request.chmod(0o600)
        root=Path('/tmp/homegate-frontend-jobs');root.mkdir(mode=0o700)
        for n in range(8):(root/('%032x'%n)).mkdir(mode=0o700)
        d=self.cli('web-submit',str(request));self.assertFalse(d['ok']);self.assertTrue(d['queue_unavailable']);self.assertEqual(d['error'],'Unable to queue action')
        request.write_text('{"route":"unknown","form":{}}')
        p=subprocess.run(['/usr/bin/homegate','web-submit',str(request)],capture_output=True,timeout=8);self.assertEqual(p.returncode,1);self.assertEqual(json.loads(p.stdout)['error'],'Invalid request file')
        request.write_text('{"route":"config_export","form":{},"write":true}')
        hold=Path('/etc/homegate/package-state');hold.write_text('HGPKG1\nready\n');hold.chmod(0o600)
        d=self.cli('web-submit',str(request));self.assertFalse(d['ok']);self.assertTrue(d['queue_unavailable'])
        hold.unlink();self.assertEqual(Path('/etc/config/homegate').read_bytes(),before);self.verify_unchanged()
    def test_cli_reports(self):
        import fcntl
        s=self.configured();current=Path('/etc/homegate/transactions/current').read_bytes()
        shapes=json.loads((ROOT / 'docs/核心CLI合同.json').read_text(encoding='utf-8'))['report_fields']
        field_types={'array':list,'boolean':bool,'integer':int,'string':str}
        def fields(report,name):
            for key,annotation in shapes[name].items():
                if annotation.endswith('?') and key not in report:
                    continue
                self.assertIn(key,report,(name,key,report))
                kind=annotation.removesuffix('?')
                value=report[key]
                if kind in field_types:
                    self.assertIs(type(value),field_types[kind],(name,key,value))
                elif kind!='any':
                    self.assertIsInstance(value,dict,(name,key,value))
                    fields(value,kind)
        def schema(d):
            if isinstance(d,dict):return {k:schema(v) for k,v in d.items()}
            if isinstance(d,list):return [schema(d[0])] if d else []
            return type(d).__name__
        for args in [('version',),('selftest',),('status',),('recovery-status',),('network-resolve',),('dns-provider-catalog',),('acme-ca-catalog',),('dns-provider-status','dns_a'),('dns-zones','dns_a'),('ddns-status',),('cert-status',),('proxy-status',),('access-status',),('access-recent',),('firewall-status',),('wol-status',),('log-events',),('web-job-status','bad')]:
            p=subprocess.run(['/usr/bin/homegate',*args],capture_output=True,timeout=18)
            d=json.loads(p.stdout);self.assertNotIn(b'SECRET_SENTINEL',p.stdout)
            if args[0]=='version':self.assertEqual(p.returncode,0);self.assertIsInstance(d['arch'],str)
            else:fields(d,args[0]);self.assertEqual(p.returncode,1 if args[0]=='selftest' and not d['ok'] else 0,(args,d))
            print('CLI_REPORT:'+json.dumps({'command':args[0],'code':p.returncode,'schema':schema(d)},sort_keys=True),flush=True)
        self.assertEqual(Path('/etc/homegate/transactions/current').read_bytes(),current)
        with Path('/var/run/homegate/frontend.lock').open('ab') as lease:
            fcntl.flock(lease,fcntl.LOCK_EX)
            p=subprocess.run(['/usr/bin/homegate','status'],capture_output=True,timeout=8);d=json.loads(p.stdout);self.assertEqual(p.returncode,0);self.assertFalse(d['ok']);self.assertFalse(d['service']['healthy']);self.assertTrue(d['state_unknown'])
            self.assertEqual(d['runtime_observation'],{'known':True,'state':'stopped','running':False})
            p=subprocess.run(['/usr/bin/homegate','check'],capture_output=True,timeout=8);self.assertEqual(p.returncode,1);self.assertFalse(json.loads(p.stdout)['ok'])
            stop=Path('/var/run/homegate/native-service.stop')
            stop.touch(mode=0o600)
            try:
                self.assertEqual(self.cli('status')['runtime_observation'],{'known':False})
            finally:
                stop.unlink()
        lock=Path('/var/run/homegate/native-service.lock')
        lock.touch(mode=0o600)
        with lock.open('rb') as lease:
            fcntl.flock(lease,fcntl.LOCK_EX)
            # An owner lock alone cannot prove that the service is running.
            p=subprocess.run(['/usr/bin/homegate','status'],capture_output=True,timeout=8)
            d=json.loads(p.stdout)
            fields(d,'status')
            self.assertEqual(p.returncode,0)
            self.assertFalse(d['ok'])
            self.assertTrue(d['state_unknown'])
            self.assertEqual(d['failure_step'],'status-observation')
            p=subprocess.run(['/usr/bin/homegate','check'],capture_output=True,timeout=8)
            self.assertEqual(p.returncode,1)
            self.assertTrue(json.loads(p.stdout)['state_unknown'])
            with Path('/var/run/homegate/frontend.lock').open('rb') as busy:
                fcntl.flock(busy,fcntl.LOCK_EX|fcntl.LOCK_NB)
                report=self.cli('status')
                self.assertEqual(report['failure_step'],'status-configuration-busy',report)
                self.assertEqual(report['runtime_observation'],{'known':False},report)
        for value in ['+00001024','00000000000000000000000000000000000001','20000']:
            self.assertEqual(self.cli('log-events',value)['events'],[])
        for value in ['0','20001','1e2','1.0','+','-1','0000','0x10',' 1']:
            p=subprocess.run(['/usr/bin/homegate','log-events',value],capture_output=True,timeout=3);self.assertEqual(p.returncode,2,value)
        init=STATE/'untrusted-init.lua';init.write_text("assert(io.open('/teststate/untrusted-init-ran','w')):close()")
        p=subprocess.run(['/usr/bin/homegate','log-events','+0001'],capture_output=True,timeout=8,env={**os.environ,'LUA_INIT':'@'+str(init),'LUA_PATH':'/teststate/?.lua','LUA_CPATH':'/teststate/?.so','HOMEGATE_CONFIG_PROTO_STORE':'/teststate/foreign-store'})
        self.assertEqual(p.returncode,0,p.stdout);self.assertFalse((STATE/'untrusted-init-ran').exists());self.assertFalse((STATE/'foreign-store').exists())
        self.rule(s);d=self.cli('ddns-status');fields(d,'ddns-status');self.assertEqual(len(d['results']),1);fields(d['results'][0],'ddns-result')
        api=self.web_request('api/ddns');fields(json.loads(api['body']),'ddns-status')
        self.certificate_config(s);d=self.cli('cert-status');self.assertEqual(len(d['certificates']),1);fields(d['certificates'][0],'certificate-status-entry');self.assertFalse(d['certificates'][0]['exists'])
        p=subprocess.run(['/usr/bin/homegate','dns-provider-status','missing'],capture_output=True,timeout=8);self.assertEqual(p.returncode,1);fields(json.loads(p.stdout),'dns-provider-status')
        if (STATE/'provider-calls').exists():(STATE/'provider-calls').unlink()
        self.verify_unchanged()
    def test_cli_compat(self):
        s=self.configured();before=self.backup(s);store=Path('/etc/homegate/transactions');current=(store/'current').read_bytes()
        # Prepare representative stored credentials before switching to the
        # router's firmware profile for the actual read-only calls.
        self.disable_fixture_setsid()
        guest_path='PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH; '
        self.assertIn('network',self.cli('network-resolve'))
        self.assertEqual(list(Path('/var/run/homegate').glob('.network-read-*')),[])
        for args in [('observe-network','a'*32,'1','2','../br-lan'),
                     ('observe-dns','a'*32,'1','2','--cloudflare-check','dns_a','records'),
                     ('observe-dns','a'*32,'1','2','--foreign-check','dns_a','zones')]:
            rejected=subprocess.run(['ash','-c',guest_path+'exec lua "$@"','ash',
                                     '/usr/libexec/homegate/native-web-session.lua',*args],capture_output=True,timeout=3)
            self.assertEqual(rejected.returncode,126,args)
        self.assertTrue(self.cli('dns-provider-status','dns_a')['credentials_valid'])
        self.assertTrue(self.cli('dns-zones','dns_a')['ok'])
        private=STATE/'private-dns';private.write_text('cloudflare\n\nSECRET_SENTINEL\n\n\n');private.chmod(0o600)
        d=self.cli('dns-check-private',str(private));self.assertTrue(d['ok']);self.assertEqual(d['provider'],'cloudflare');self.assertGreaterEqual(d['zone_count'],0)
        (STATE/'private-provider-fixture').touch()
        for provider in ['aliyun','dnspod']:
            form={'provider':provider,'key_id':'KEY_SENTINEL','secret':'SECRET_SENTINEL'}
            private.write_text(json.dumps({'route':'','write':False,'form':form}))
            d=self.cli('dns-check-private',str(private));self.assertTrue(d['ok']);self.assertEqual(d['provider'],provider);self.assertEqual(d['zone_count'],1)
        calls=(STATE/'provider-calls').read_bytes()
        private.write_text(json.dumps({'form':{**form,'provider':'huaweicloud'}}))
        self.cli('dns-check-private',str(private),ok=False)
        self.assertEqual((STATE/'provider-calls').read_bytes(),calls)
        self.assertEqual((store/'current').read_bytes(),current);self.assertEqual(self.backup(s),before);self.assertFalse((store/'ddns-authority').exists())
        unsafe=STATE/'private-link';unsafe.symlink_to(private);self.cli('dns-check-private',str(unsafe),ok=False)
        private.chmod(0o644);self.cli('dns-check-private',str(private),ok=False);private.chmod(0o600)
        allow=STATE/'allow';allow.write_text('192.0.2.123/24, 192.0.2.0/24; 2001:db8::abcd/64\n127.0.0.1\n');allow.chmod(0o600)
        d=self.cli('access-validate-file',str(allow));self.assertEqual(d['normalized'],'127.0.0.1, 192.0.2.0/24, 2001:db8::/64');self.assertEqual(d['count'],3)
        self.assertEqual(self.cli('cert-renew')['results'],[])
        self.assertEqual(self.cli('log-events')['events'],[])
        for command in [('dns-provider-status',),('dns-zones','../bad'),('cert-renew','a','b'),('dns-check-private',),('acme-ca-status','unknown')]:
            self.cli(*command,ok=False)
        self.assertEqual(list(Path('/var/run/homegate').glob('.dns-check-*')),[])
        # Provider fixture calls are expected in this read-only scenario.
        (STATE/'provider-calls').unlink();self.verify_unchanged()
    def action_result(self,name,**fields):
        print('ACTION_RESULT:'+json.dumps({'case':name,**fields},sort_keys=True),flush=True)
    def verify_wake_capture(self,report):
        path=STATE/'wol-wire.bin';raw=path.read_bytes() if path.exists() else b'';frames=[]
        while raw:
            self.assertGreaterEqual(len(raw),12);self.assertEqual(raw[:4],b'WOL1')
            kind,index,size=raw[4],raw[5],int.from_bytes(raw[6:8],'big');self.assertGreaterEqual(len(raw),12+size)
            dst,packet=raw[8:12],raw[12:12+size];raw=raw[12+size:];frames.append((kind,index,dst,packet))
        self.assertEqual(sum(k==1 for k,_,_,_ in frames),report['raw_sent']);self.assertEqual(sum(k==2 for k,_,_,_ in frames),report['udp_sent'])
        payload=b'\xff'*6+bytes.fromhex('C87F54536B80')*16
        for kind,index,dst,packet in frames:
            if kind==1:
                self.assertEqual(packet[:6],b'\xff'*6);self.assertEqual(packet[6:12],bytes([0,17,34,51,68,index]));self.assertEqual(packet[12:14],b'\x08\x42');self.assertEqual(packet[14:],payload)
            else:self.assertIn(dst,[bytes([192,0,2,255]),b'\xff'*4]);self.assertEqual(packet,payload)
        self.assertFalse(report['device_wake_verified']);path.unlink(missing_ok=True)
        self.action_result('wol-packet-capture',raw_sent=report['raw_sent'],udp_sent=report['udp_sent'],real_network=False)
    def test_cli_actions(self):
        s=self.configured()
        self.disable_fixture_setsid()
        sleep=STATE/'tools/sleep';sleep.unlink(missing_ok=True)
        sleep.write_text('#!/bin/sh\ncase "$1" in ""|*[!0-9]*) exit 1;; esac\nprintf "%s\\n" "$1" >> /teststate/integer-sleep-calls\nexec /usr/sbin/busybox sleep "$@"\n');sleep.chmod(0o755)
        (STATE/'access-mode').write_text('delayed')
        first=self.cli('access-update',' cn ');self.assertTrue(first['ok']);self.assertEqual((first['phase'],first['region'],first['native_state']),('access','CN','published'));self.assertGreater(first['ipv4'],0);self.assertGreater(first['ipv6'],0)
        self.assertIn('1',(STATE/'integer-sleep-calls').read_text().splitlines())
        calls=(STATE/'access-calls').read_bytes();cached=self.cli('access-update','CN');self.assertEqual(cached['source'],'cache');self.assertEqual((STATE/'access-calls').read_bytes(),calls)
        fresh=self.cli('access-refresh','CN');self.assertEqual(fresh['native_state'],'cached');self.assertGreater(len((STATE/'access-calls').read_bytes()),len(calls))
        cache=Path('/etc/homegate/access/CN.cidr');before=cache.read_bytes();(STATE/'access-mode').write_text('truncated')
        failed=self.cli('access-refresh','CN',ok=False);self.assertTrue(failed['ok']);self.assertEqual(failed['source'],'stale-cache');self.assertTrue(failed['warning']);self.assertEqual(cache.read_bytes(),before)
        self.assertFalse(self.cli('access-update','US',ok=False)['ok']);self.assertEqual(cache.read_bytes(),before)
        self.action_result('CN-update-refresh',published=True,cached_without_download=True,failed_refresh_exit_1=True,validated_cache_retained=True,no_setsid=True,integer_sleep=True)
        (STATE/'access-mode').write_text('ok')
        done=self.web_wait(self.web_request('access_update',{'region':'CN'},True)['job']);self.assertTrue(done['ok'],{'result':done,'access':self.cli('access-status')});cache=Path('/etc/homegate/access/CN.cidr');before=cache.read_bytes()
        (STATE/'access-mode').write_text('truncated');done=self.web_wait(self.web_request('access_update',{'region':'CN'},True)['job']);self.assertFalse(done['ok']);self.assertEqual(cache.read_bytes(),before)
        self.assertEqual(done['failure_stage'],'access-region-invalid_data',done)
        self.assertTrue(done['access_region_retained'])
        self.action_result('access-route-refresh',success=True,failed_download_not_reported_as_updated=True,cache_retained=True)
        entered=STATE/'access-entered';entered.unlink()
        (STATE/'access-mode').write_text('hold')
        with subprocess.Popen(['/usr/bin/homegate','access-refresh','CN'],stdout=subprocess.PIPE,stderr=subprocess.PIPE) as refresh:
            deadline=time.monotonic()+10
            while not entered.exists():
                self.assertLess(time.monotonic(),deadline)
                time.sleep(.1)
            stop=subprocess.run(['/usr/sbin/ash','/usr/libexec/homegate/ddns-control.sh','access-stop','--confirm'],capture_output=True,timeout=8)
            self.assertEqual(stop.returncode,0,stop.stdout)
            output,err=refresh.communicate(timeout=12)
        self.assertEqual(refresh.returncode,1,(output,err))
        self.assertEqual(json.loads(output)['native_state'],'stopped')
        self.assertEqual(cache.read_bytes(),before)
        reap=subprocess.run(['/usr/sbin/ash','/usr/libexec/homegate/ddns-control.sh','access-reap','--confirm'],capture_output=True,timeout=8)
        self.assertEqual(reap.returncode,0,reap.stdout)
        self.action_result('access-refresh-stop',session_reaped=True,cache_retained=True)
        import fcntl
        audit=Path('/var/run/homegate/access.json');lock=Path('/var/run/homegate/proxy.lock')
        audit.write_text(json.dumps({'entries':[{'ip':ip,'host':'example.test','allowed':allow,'reason':'ip' if allow else 'denied','region':'','time':'2026-10-30T00:00:00Z','count':1} for ip,allow in [('192.0.2.1',True),('192.0.2.2',False),('192.0.2.3',True)]]}));audit.chmod(0o600)
        lock.touch(mode=0o600,exist_ok=True);before_audit=audit.read_bytes()
        with lock.open('ab') as held:
            fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB);self.cli('access-clear-all',ok=False);self.assertEqual(audit.read_bytes(),before_audit)
        self.cli('access-clear-entry','192.0.2.1','example.test');self.assertEqual([e['ip'] for e in self.cli('access-recent')['entries']],['192.0.2.2','192.0.2.3'])
        self.cli('access-clear-denied');self.assertEqual([e['ip'] for e in self.cli('access-recent')['entries']],['192.0.2.3'])
        self.cli('access-clear-all');self.assertEqual(self.cli('access-recent')['entries'],[])
        self.action_result('access-clear-idle',entry_and_denied_and_all=True,concurrent_owner_refused=True,old_records_retained_on_refusal=True)
        self.certificate_config(s);pair=self.certificate_pair('direct-import',date_case='current')
        cert,key=STATE/'import-cert.pem',STATE/'import-key.pem';cert.write_text(pair[0]);key.write_text(pair[1]);cert.chmod(0o600);key.chmod(0o600)
        imported=self.cli('cert-import','cert_a',str(cert),str(key));self.assertTrue(imported['ok']);self.assertTrue(self.cli('cert-status')['certificates'][0]['exists'])
        material=Path('/etc/homegate/certs/cert_a/current').read_bytes();key.chmod(0o644);self.cli('cert-import','cert_a',str(cert),str(key),ok=False)
        self.assertEqual(Path('/etc/homegate/certs/cert_a/current').read_bytes(),material);key.chmod(0o600)
        self.action_result('certificate-file-import',success=True,unsafe_key_mode_refused=True,old_material_retained=True)
        for action,fields in [('preview_wol_host',{'id':'wake_a','name':'Wake host','mac':'c8-7f-54-53-6b-80'}),('preview_wol_settings',{'interface':'br-lan','selected_host':'wake_a'})]:
            preview=self.cfg(action,s,**fields);self.cfg('apply',s,confirmation=preview['report']['confirmation'],consent='1')
        report=self.cli('wol','wake_a');self.assertEqual((report['raw_sent'],report['udp_sent']),(9,6));self.verify_wake_capture(report)
        report=self.cli('wol','br-lan','C8:7F:54:53:6B:80');self.assertEqual((report['raw_sent'],report['udp_sent']),(9,6));self.verify_wake_capture(report)
        (STATE/'wol-mode').write_text('all-fail');report=self.cli('wol','wake_a',ok=False);self.assertEqual((report['raw_sent'],report['udp_sent']),(0,0));self.verify_wake_capture(report)
        (STATE/'wol-mode').write_text('ok');self.cli('wol','eth1;id','C8:7F:54:53:6B:80',ok=False);self.assertFalse((STATE/'wol-wire.bin').exists())
        source=Path('/etc/config/homegate').read_bytes()
        revision=self.cli('config-status')['revision']
        done=self.web_wait(self.web_request('wol_action',{'op':'wake','id':'wake_a'},True)['job']);self.assertTrue(done['ok'],done)
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),source)
        self.assertEqual(self.cli('config-status')['revision'],revision)
        events=Path('/var/log/homegate.log').read_text()
        self.assertIn('Wake host (C8:7F:54:53:6B:80)',events)
        self.verify_wake_capture({'raw_sent':9,'udp_sent':6,'device_wake_verified':False})
        self.action_result('wol-cli-and-route',saved_host=True,all_fail_refused=True,injection_refused=True,device_wake_verified=False);self.verify_unchanged()
    def test_web_access_actions(self):
        self.configured();base={'mode':'save','public_service_count':'0','access_enabled':'0','access_allow':'192.0.2.1','access_deny':'198.51.100.2','access_region':''}
        self.assertTrue(self.web_wait(self.web_request('basic_apply',{'mode':'save'},True)['job'])['ok'])
        self.assertTrue(self.web_wait(self.web_request('public_apply',base,True)['job'])['ok'])
        for route,form in [('access_clear_entry',{'ip':'192.0.2.1','host':'example.test'}),('access_clear_denied',{}),('access_clear_all',{}),('access_delete_entry',{'ip':'192.0.2.1','host':'example.test'})]:
            done=self.web_wait(self.web_request(route,form,True)['job']);self.assertTrue(done['ok'],(route,done))
            self.action_result(route,completed=True)
        main=self.web_request('public')['data']['main'];self.assertNotIn('192.0.2.1',main['access_allow']);self.assertIn('198.51.100.2',main['access_deny'])
        # Data rule_token and transport CSRF token must remain independent.
        sid,token=self.login();fields={'kind':'deny','rule_token':'198.51.100.2'}
        code,_,_=self.cgi(BASE+'/access_delete_rule',cookie=sid,verb='POST',fields={**fields,'token':'bad'});self.assertNotEqual(code,200)
        self.assertIn('198.51.100.2',self.web_request('public')['data']['main']['access_deny'])
        code,_,raw=self.exchange(path=BASE+'/access_delete_rule',verb='POST',headers={'Cookie':'sysauth='+sid,'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},raw=urlencode({**fields,'token':token}).encode())
        self.assertEqual(code,200,raw[:300]);done=self.web_wait(json.loads(raw)['job']);self.assertTrue(done['ok'],done)
        self.assertNotIn('198.51.100.2',self.web_request('public')['data']['main']['access_deny'])
        self.action_result('access_delete_rule-real-HTTP',valid_CSRF_and_rule_data_succeeded=True,bad_CSRF_refused=True)
        added=self.web_wait(self.web_request('access_save_rule',{'kind':'allow','rule_token':'2001:db8::1'},True)['job'])
        self.assertTrue(added['ok'],added)
        self.assertEqual((added['access_rules']['allow'],added['access_rules']['deny']),('2001:db8::1',''))
        self.assertEqual(list(added['access_rules']['origins'].values()),['custom'])
        edit={'kind':'deny','rule_token':'2001:db8::2/128','old_kind':'allow','old_rule_token':'2001:db8::1'}
        edited=self.web_wait(self.web_request('access_save_rule',edit,True)['job'])
        self.assertTrue(edited['ok'],edited)
        self.assertEqual((edited['access_rules']['allow'],edited['access_rules']['deny']),('','2001:db8::2'))
        saved=self.web_wait(self.web_request('public_apply',{'mode':'save','public_service_count':'0'},True)['job'])
        self.assertTrue(saved['ok'],saved)
        self.assertEqual(self.web_request('public')['data']['main']['access_deny'],'2001:db8::2')
        stale=self.web_wait(self.web_request('access_save_rule',edit,True)['job'])
        self.assertFalse(stale['ok'],stale);self.assertEqual(stale['access_rules'],edited['access_rules'])
        invalid=self.web_wait(self.web_request('access_save_rule',{'kind':'allow','rule_token':'999.0.0.1'},True)['job'])
        self.assertFalse(invalid['ok'],invalid);self.assertEqual(invalid['access_rules'],edited['access_rules'])
        done=self.web_wait(self.web_request('access_delete_rule',{'kind':'unknown','rule_token':'192.0.2.1'},True)['job']);self.assertFalse(done['ok'])
        observed={'kind':'deny','rule_token':'2001:db8::3','rule_origin':'observed'}
        def save_rule(form):
            return self.web_wait(self.web_request('access_save_rule',form,True)['job'])
        result=save_rule(observed)
        self.assertTrue(result['ok'],result)
        self.assertIn('observed',result['access_rules']['origins'].values())
        toggle={**observed,'kind':'allow','old_kind':'deny','old_rule_token':'2001:db8::3'}
        refused=save_rule({**toggle,'rule_token':'2001:db8::4'})
        self.assertFalse(refused['ok'],refused)
        self.assertEqual(self.web_request('public')['data']['main']['access_deny'],'2001:db8::2, 2001:db8::3')
        result=save_rule(toggle)
        self.assertTrue(result['ok'],result)
        self.assertEqual((result['access_rules']['allow'],result['access_rules']['deny']),('2001:db8::3','2001:db8::2'))
        revision=self.cli('config-status')['revision']
        self.assertTrue(self.web_wait(self.web_request('public_apply',{'mode':'save','public_service_count':'0','access_scope':'__MANUAL__'},True)['job'])['ok'])
        self.assertGreater(self.cli('config-status')['revision'],revision)
        self.assertIn('0003',self.web_request('public')['data']['main']['.access_observed'])
        done=self.web_wait(self.web_request('access_delete_all',{},True)['job']);self.assertTrue(done['ok'],done)
        self.assertEqual((done['access_rules']['allow'],done['access_rules']['deny']),('',''))
        self.assertFalse(done['access_rules']['origins'])
        revision=self.cli('config-status')['revision']
        done=self.web_wait(self.web_request('access_delete_all',{},True)['job'])
        self.assertTrue(done['ok'],done);self.assertTrue(done['access_records_cleared'])
        self.assertNotIn('configuration_saved',done);self.assertEqual(self.cli('config-status')['revision'],revision)
        self.assertEqual(self.web_request('public')['data']['main']['access_allow'],'');self.assertEqual(self.web_request('public')['data']['main']['access_deny'],'')
        cache=Path('/etc/homegate/access/CN.cidr')
        select_cn={**base,'access_scope':'CN','access_allow':'','access_deny':''}
        saved=self.web_wait(self.web_request('public_apply',select_cn,True)['job'])
        self.assertTrue(saved['ok'],saved);self.assertFalse(cache.exists())
        applied=self.web_wait(self.web_request('public_apply',{**select_cn,'mode':'apply'},True)['job'])
        self.assertTrue(applied['ok'],applied);self.assertTrue(cache.is_file())
        self.verify_unchanged()
    def run_update_schedule(self, day, hour=2, minute=0):
        from datetime import datetime, timedelta, timezone
        sample = int(datetime(2026, 11, day, hour, minute,
                              tzinfo=timezone(timedelta(hours=8))).timestamp())
        script = STATE/'update-schedule-runner.lua'
        script.write_text(r'''
local nx, fs = require('nixio'), require('nixio.fs')
local date, readfile = os.date, fs.readfile
local sample = assert(tonumber(arg[1]))
fs.readfile = function(path, ...)
    if path == '/etc/TZ' then return 'CST-8\n' end
    return readfile(path, ...)
end
os.date = function(format) return date(format, sample) end
nx.nanosleep = function(seconds) assert(seconds == 15); os.exit(0) end
arg = {[0]='/usr/libexec/homegate/native-update.lua', 'schedule'}
assert(loadfile(arg[0]))()
''')
        subprocess.run(['/usr/sbin/lua',str(script),str(sample)], env={**os.environ,'TZ':'UTC0'}, check=True, timeout=15)

    def test_web_maintenance_actions(self):
        self.assertTrue(os.access('/bin/ubus',os.X_OK));self.assertFalse(os.path.lexists('/sbin/ubus'))
        helper=Path('/etc/rc.common').stat()
        self.assertEqual((helper.st_uid,helper.st_gid,helper.st_mode&0o777,helper.st_nlink),(0,0,0o775,1))
        s=self.configured();source=Path('/etc/config/homegate');before=source.read_bytes()
        self.assertEqual(self.web_request('maintenance')['data']['plugin_update_url'],'')
        url='https://updates.example.test/homegate?token=UPDATE_URL_SENTINEL'
        save=self.maintenance_job('maintenance_apply',s,**self.update_url_fields(url,mode='save'))
        self.assertNotIn('plugin_update_url',save)
        self.assertEqual(self.web_request('maintenance')['data']['plugin_update_url'],'')
        self.assertFalse(Path('/etc/homegate/plugin-update-url').exists())
        update=self.maintenance_job('maintenance_apply',s,**self.update_url_fields(url))
        self.assertTrue(update['ok'],update)
        self.assertEqual(self.web_request('maintenance')['data']['plugin_update_url'],url)
        update_file=Path('/etc/homegate/plugin-update-url')
        self.assertEqual(update_file.stat().st_mode&0o777,0o600)
        fixture=STATE/'curl-fixture'
        raw=fixture.read_text()
        marker="if '--config' not in sys.argv:\n"
        self.assertEqual(raw.count(marker),1)
        fixture.write_text(raw.replace(marker,'''if '--user-agent' in sys.argv and sys.argv[sys.argv.index('--user-agent')+1]=='HomeGate-Update':
    assert sys.argv[sys.argv.index('--config')+1]=='-'
    endpoint=json.loads(sys.stdin.read().split('=',1)[1])
    assert sys.argv[1]=='--disable' and '--location' not in sys.argv
    with Path('/teststate/update-endpoints').open('a') as records: records.write(endpoint+'\\n')
    fixture=Path('/teststate/update-metadata').read_text()
    if fixture=='timeout': sys.exit(28)
    status='404' if endpoint=='https://api.github.com/repos/frostcypress/HomeGate/releases/latest' else '200'
    sys.stdout.write(fixture+'\\nHGHTTP:'+status+'\\n')
    sys.exit(0)
'''+marker))
        metadata=STATE/'update-metadata'
        endpoints=STATE/'update-endpoints'
        from project import identity
        installed=identity()
        current=installed['normalized']
        next_version=installed['version']+'-r'+str(int(installed['release'])+1)
        notes='<img src=x onerror=alert(1)>\n修复说明'
        metadata.write_text(json.dumps(dict(tag_name='v'+next_version,body=notes,draft=False,prerelease=False)))
        cache=Path('/tmp/homegate-update-check/result.json')
        self.assertFalse(cache.exists())
        read_update=lambda: json.loads(self.web_request('api/overview_update')['body'])
        self.assertEqual(read_update()['state'],'scheduled')
        self.run_update_schedule(23,1,59)
        self.run_update_schedule(23,2,1)
        self.assertFalse(endpoints.exists())
        self.run_update_schedule(23)
        self.run_update_schedule(23)
        self.assertEqual(endpoints.read_text().splitlines(),[url])
        status=read_update()
        self.assertEqual(status['state'],'available',status)
        self.assertEqual((status['state'],status['current'],status['latest'],status['notes']),('available',current,next_version,notes))
        self.assertNotIn('UPDATE_URL_SENTINEL',json.dumps(status))
        metadata.write_text('timeout')
        self.assertEqual(read_update(),status)
        self.assertEqual(endpoints.read_text().splitlines(),[url])
        saved=json.loads(cache.read_text())
        saved['checked_at']-=86400
        cache.write_text(json.dumps(saved))
        self.assertEqual(read_update()['state'],'scheduled')
        self.assertEqual(endpoints.read_text().splitlines(),[url])
        self.run_update_schedule(24)
        self.assertEqual(read_update()['reason'],'timeout')
        saved_error=json.loads(cache.read_text())
        saved_error['checked_at']-=900
        cache.write_text(json.dumps(saved_error))
        self.run_update_schedule(24)
        self.assertEqual(read_update()['reason'],'timeout')
        self.assertEqual(endpoints.read_text().splitlines(),[url,url])
        second='https://updates.example.test/alternate'
        changed=self.web_wait(self.web_request('maintenance_apply',self.update_url_fields(second),True)['job'])
        self.assertTrue(changed['ok'],changed)
        self.maintenance_job('maintenance_apply',s,**self.update_url_fields(url,plugin_update_url_base=url))
        self.assertEqual(update_file.read_text(),second+'\n')
        stale=self.web_wait(self.web_request('maintenance_apply',
                            self.update_url_fields('https://stale.example.test',plugin_update_url_base=url),True)['job'])
        self.assertFalse(stale['ok'],stale)
        self.assertEqual(update_file.read_text(),second+'\n')
        metadata.write_text(json.dumps(dict(tag_name='v'+current,body='',draft=False,prerelease=False)))
        self.assertEqual(read_update()['state'],'scheduled')
        self.run_update_schedule(24)
        self.assertEqual(endpoints.read_text().splitlines(),[url,url])
        self.run_update_schedule(25)
        self.assertEqual(read_update()['state'],'latest')
        self.assertEqual(endpoints.read_text().splitlines(),[url,url,second])
        self.assertTrue(self.web_wait(self.web_request('maintenance_apply',self.update_url_fields(url),True)['job'])['ok'])
        metadata.write_text('{"tag_name":"v'+current+'","tag_name":"v'+next_version+'","draft":false,"prerelease":false}')
        self.run_update_schedule(26)
        self.assertEqual(read_update()['reason'],'metadata')
        refused=self.web_wait(self.web_request('maintenance_apply',self.update_url_fields('https://user:password@example.test'),True)['job'])
        self.assertFalse(refused['ok'],refused)
        failed_apply=self.web_wait(self.web_request('maintenance_apply',self.update_url_fields(second,log_max_lines='1'),True)['job'])
        self.assertFalse(failed_apply['ok'],failed_apply)
        self.assertEqual(update_file.read_text(),url+'\n')
        self.assertNotIn('UPDATE_URL_SENTINEL',self.web_request('api/logs')['body'])
        cleared=self.web_wait(self.web_request('maintenance_apply',self.update_url_fields(''),True)['job'])
        self.assertTrue(cleared['ok'],cleared)
        self.assertEqual(self.web_request('maintenance')['data']['plugin_update_url'],'')
        self.run_update_schedule(27)
        self.assertEqual(read_update()['state'],'unpublished')
        self.assertEqual(endpoints.read_text().splitlines()[-1],'https://api.github.com/repos/frostcypress/HomeGate/releases/latest')
        checked=endpoints.read_text()
        cache.unlink()
        self.run_update_schedule(27)
        self.assertEqual(read_update()['state'],'scheduled')
        self.assertEqual(endpoints.read_text(),checked)
        self.assertEqual(source.read_bytes(),before)
        log=Path('/var/log/homegate.log')
        log.write_text('2026-10-30 00:00:00 [INFO] fixture maintenance\n'
                       '2026-10-30 00:01:00 [ERROR] token=SECRET_SENTINEL\n')
        log.chmod(0o600)
        job=Path('/tmp/homegate-frontend-jobs')/('a'*32)
        job.parent.mkdir(mode=0o700,exist_ok=True)
        job.mkdir(mode=0o700)
        receipt=job/'result'
        receipt.write_text(json.dumps({'api_version':1,'ok':False,'uncertain':True,
            'failure_stage':'runtime-start','receipt_exit':3,'body':'PRIVATE_RECEIPT_SENTINEL'}))
        receipt.chmod(0o600)
        region=Path('/var/run/homegate/access-update')
        region.mkdir(mode=0o700)
        evidence={'report':'{"state":"failed","error_kind":"transport"}','transport':'23\n','http':'200'}
        for name,value in evidence.items():
            path=region/name;path.write_text(value);path.chmod(0o600)
        try:
            done=self.web_wait(self.web_request('diagnostic_download',{},True)['job'])
            self.assertTrue(done['ok'],done)
            report=done['body']
            for text in ('HomeGate diagnostic report','[packages]','[configuration transaction]',
                         '[service receipt]','[proxy receipt]','[ddns scheduler]','[region update]',
                         '[retained web tasks]','"transport_exit":23','"http_status":200',
                         '"failure_stage":"runtime-start"','"receipt_exit":3','token=<redacted>'):
                self.assertIn(text,report)
            for text in ('SECRET_SENTINEL','PRIVATE_RECEIPT_SENTINEL',job.name):
                self.assertNotIn(text,report)
            self.assertLess(report.index('[ERROR] token='),report.index('[INFO] fixture maintenance'))
            self.assertEqual(source.read_bytes(),before)
        finally:
            receipt.unlink();job.rmdir()
            for name in evidence:(region/name).unlink()
            region.rmdir()
        done=self.web_wait(self.web_request('log_clear',{},True)['job']);self.assertTrue(done['ok'],done);self.assertEqual(log.read_bytes(),b'');self.assertEqual(source.read_bytes(),before)
        done=self.web_wait(self.web_request('config_import',{'config_payload':self.backup(s)},True)['job']);self.assertTrue(done['ok'],done);self.assertTrue(json.loads(done['body'])['can_commit']);self.assertEqual(source.read_bytes(),before)
        done=self.web_wait(self.web_request('certificate_apply',{'name':'ACME certificate','zone':'example.test','domains':'example.test','renew_days':'30','account_id':'dns_a','certificate_ca':'letsencrypt','certificate_environment':'production'},True)['job']);self.assertTrue(done['ok'],done)
        self.action_result('maintenance-read-log-preview-certificate',diagnostic_redacted=True,log_cleared=True,import_preview_only=True,legacy_certificate_metadata_saved=True)
        acme=Path('/etc/homegate/acme');acme.mkdir(mode=0o700,exist_ok=True)
        credentials=acme/'zerossl-eab.json'
        credentials.write_text(json.dumps({'kid':'reset-fixture-id','hmac':'reset-fixture-hmac-1234567'}));credentials.chmod(0o600)
        scratch=acme/('.eab-'+'c'*32);scratch.write_text('fixture temp');scratch.chmod(0o600)
        accounts=acme/'accounts';accounts.mkdir(mode=0o700)
        zero_accounts=[accounts/'zerossl-production',accounts/('zerossl-production-'+'a'*32)]
        le=accounts/'letsencrypt-production'
        for account in [*zero_accounts,le]:
            account.mkdir(mode=0o700);nested=account/'ca';nested.mkdir(mode=0o700)
            secret=nested/'account.key';secret.write_text('fixture account');secret.chmod(0o600)
        self.assertEqual(self.web_request('public')['data']['zerossl_eab_key_id'],'reset-fixture-id')
        before=source.read_bytes()
        revision=self.cli('config-status')['revision']
        refusal=STATE/'ubus-refuse'
        refusal.touch()
        done=self.web_wait(self.web_request('config_reset',{},True)['job'],seconds=50)
        self.assertFalse(done['ok'],done)
        retained=self.cli('config-status')
        self.assertTrue(retained['preview_present'])
        self.assertFalse(retained['application_pending'])
        self.assertEqual(retained['revision'],revision)
        self.assertEqual(source.read_bytes(),before)
        self.assertTrue(all(path.exists() for path in [credentials,scratch,*zero_accounts,le]))
        refusal.unlink()
        # Explicitly exercise the whole-second fallback when neither the
        # shell nor nixio provides a short pause to the service observer.
        lua=STATE/'tools/lua';original_lua=lua.read_text()
        sleep_calls=STATE/'integer-sleep-calls'
        sleep_calls.unlink(missing_ok=True)
        lua.write_text(original_lua.replace('#!/bin/sh\n', '''#!/bin/sh
case "${1##*/}:$2:${3:-}" in worker-process.lua:pause:10) exit 1;; esac
''',1))
        try:
            done=self.web_wait(self.web_request('config_reset',{},True)['job'],seconds=50);self.assertTrue(done['ok'],done)
        finally:
            lua.write_text(original_lua)
        self.assertEqual(self.web_request('overview')['data']['main']['enabled'],'0');self.assertFalse(self.cli('status')['service']['running'])
        self.assertIn('1',sleep_calls.read_text().splitlines())
        self.assertFalse(any(path.exists() for path in [credentials,scratch,*zero_accounts]))
        self.assertTrue((le/'ca/account.key').is_file())
        self.assertFalse(self.web_request('public')['data'].get('zerossl_eab_key_id'))
        self.assertTrue(self.web_wait(self.web_request('config_reset',{},True)['job'],seconds=50)['ok'])
        self.action_result('config-reset',completed=True,bin_ubus_only=True,root_group_rc_common_775=True,integer_sleep_only=True,failed_observation_retained_preview=True,default_switch_restored=True,empty_coordinator_running=False);self.verify_unchanged()
    def test_web_reset_running(self):
        session=self.configured()
        self.save_public_rows({'enabled':'1','https':'0','account_id':'dns_a','provider':'cloudflare',
                               'zone':'example.test','host':'www','target':'http://127.0.0.1:18080','external_port':'18081'})
        rules=self.web_wait(self.web_request('access_save_rule',{'kind':'deny','rule_token':'192.0.2.55'},True)['job'])
        self.assertTrue(rules['ok'],rules)
        cache=Path('/etc/homegate/access/CN.cidr');cache.parent.mkdir(mode=0o700,exist_ok=True)
        cache.write_text(f'HGREGION1|{int(time.time())}|1|1\n10.1.0.0/16\n2001:0db8:0000:0000:0000:0000:0000:0000/32\n');cache.chmod(0o600)
        audit=Path('/var/run/homegate/access.json')
        audit.write_text(json.dumps({'entries':[{'ip':'192.0.2.55','host':'www.example.test','allowed':True,
            'reason':'disabled','time':'2026-11-17T12:00:00Z','count':1}]}));audit.chmod(0o600)
        started=self.web_wait(self.web_request('basic_apply',{'mode':'apply','enabled':'1'},True)['job'],seconds=65)
        self.assertTrue(started['ok'] and started['runtime_applied'],started)
        self.assertTrue(Path('/etc/homegate/transactions/ddns-authority').is_file())
        receipt=Path('/var/run/homegate/native-service.json')
        self.assertTrue(json.loads(receipt.read_text())['running'])
        self.assertTrue(self.cli('access-recent')['entries'])
        provider_mode=STATE/'provider-mode'
        source=Path('/etc/config/homegate')
        before=source.read_bytes()
        provider_mode.write_text('delete-denied')
        failed=self.web_wait(self.web_request('config_reset',{},True)['job'],seconds=65)
        self.assertFalse(failed['ok'],failed)
        self.assertEqual(failed['failure_stage'],'reset-dns-cleanup')
        self.assertEqual(source.read_bytes(),before)
        self.assertTrue(self.web_request('public')['data']['dns_accounts'])
        provider_mode.write_text('delete-present')
        lock=STATE/'tools/flock';original=os.readlink(lock) if lock.is_symlink() else None
        lock.unlink(missing_ok=True)
        lock.write_text('''#!/bin/sh
if [ "$*" = '-n 6' ] && [ ! -e /teststate/reset-writer-held ];then
 parent=$(tr '\\000' ' ' < "/proc/$PPID/cmdline")
 case "$parent" in *homegate-lifecycle-prepare.sh*' record-switch disabled --confirm '*)
  (exec 3>>/var/run/homegate/frontend.lock; /usr/sbin/busybox flock 3 || exit 1
   touch /teststate/reset-writer-held; /usr/sbin/busybox sleep 1) </dev/null >/dev/null 2>&1 &
  tries=0;while [ ! -e /teststate/reset-writer-held ];do
   tries=$((tries+1));[ "$tries" -lt 100 ] || exit 1;/usr/sbin/busybox sleep .01
  done;;
 esac
fi
exec /usr/sbin/busybox flock "$@"
''');lock.chmod(0o755)
        try:
            result=self.maintenance_job('config_reset',session)
        finally:
            lock.unlink()
            if original is not None:lock.symlink_to(original)
        self.assertTrue((STATE/'reset-writer-held').is_file())
        self.assertTrue(result['ok'],result)
        self.assertEqual(provider_mode.read_text(),'delete-absent')
        public=self.web_request('public')['data']
        self.assertEqual(public['services'],[])
        self.assertEqual(public['dns_accounts'],[])
        self.assertEqual(public['main']['enabled'],'0')
        for name in ('access_allow','access_deny','access_region'):
            self.assertFalse(public['main'].get(name))
        self.assertFalse(Path('/etc/homegate/access-rules.json').exists())
        self.assertFalse(cache.exists())
        self.assertFalse(self.cli('access-recent')['entries'])
        self.assertFalse(self.cli('status')['service']['running'])
        self.assertIn('已恢复默认配置并清理本地证书和私钥',Path('/var/log/homegate.log').read_text())
        self.assertNotEqual(subprocess.run(['/etc/init.d/homegate','enabled'],timeout=5).returncode,0)
        self.verify_unchanged(allow_provider_calls=True)
    def test_web_reset_aliyun(self):
        session=self.login()
        self.cfg('prepare',session)
        account=self.cfg('preview_account',session,id='ali_a',name='AliDNS',provider='aliyun')['report']
        self.cfg('apply',session,confirmation=account['confirmation'],consent='1')
        for slot,value in [('key_id','KEY_SENTINEL'),('secret','SECRET_SENTINEL')]:
            self.cfg('secret_put',session,id='ali_a',provider='aliyun',slot=slot,value=value,consent='1')
        self.publish(session)
        (STATE/'private-provider-fixture').touch()
        response=self.web_request('api/dns_zones',{'account':'ali_a','zone':'example.test'})
        result=json.loads(response['body'])
        self.assertTrue(result['ok'],result)
        self.assertEqual(result['hosts'],['@','unmanaged','www'])
        (STATE/'private-provider-fixture').unlink()
        self.save_public_rows({'enabled':'0','https':'0','account_id':'ali_a','provider':'aliyun',
                               'zone':'example.test','host':'www','target':'http://127.0.0.1:18080','external_port':'18081'},
                              {'enabled':'0','https':'0','account_id':'ali_a','provider':'aliyun',
                               'zone':'example.test','host':'unmanaged','target':'http://127.0.0.1:18082','external_port':'18082','external_dns':'1'})
        source=Path('/etc/config/homegate')
        mode=STATE/'aliyun-delete-fixture'
        mode.write_text('present')
        removed=self.web_wait(self.web_request('public_apply',{'mode':'apply','public_service_count':'0'},True)['job'],seconds=35)
        self.assertTrue(removed['ok'],removed)
        self.assertEqual(mode.read_text(),'present')
        self.assertFalse((STATE/'provider-calls').exists())
        rendered=self.web_request('public')['data']
        self.assertEqual(rendered['services'],[])
        self.assertEqual({row['domain'] for row in rendered['public_history']},{'www.example.test','unmanaged.example.test'})
        self.assertEqual(len(rendered['dns_accounts']),1)
        before=source.read_bytes()
        mode.write_text('denied')
        failed=self.web_wait(self.web_request('config_reset',{},True)['job'],seconds=35)
        self.assertEqual(failed.get('failure_stage'),'reset-dns-cleanup',failed)
        self.assertFalse(failed['ok'])
        self.assertIn('aliyun',(STATE/'provider-calls').read_text().splitlines())
        self.assertEqual(source.read_bytes(),before)
        mode.write_text('present')
        self.maintenance_job('config_reset',session)
        self.assertEqual(mode.read_text(),'absent')
        self.assertEqual(self.web_request('public')['data']['dns_accounts'],[])
        self.verify_unchanged(allow_provider_calls=True)
    def test_web_reset_diagnostic(self):
        self.disable_fixture_setsid()
        session=self.configured()
        self.fill_config_history()
        self.cli('lifecycle-enable','--confirm')
        subprocess.run(['/etc/init.d/homegate','enable'],check=True,timeout=7)
        self.cli('service-quiescent')
        runtime=Path('/var/run/homegate')
        self.assertEqual(self.cli('config-status')['history_remaining'],0)
        self.assertIn('[recovery]',self.maintenance_job('diagnostic_download',session)['body'])
        self.assertFalse(list(runtime.glob('.recovery-read-*')), 'A diagnosis left its observation directory')
        self.assertIn('modules',self.cli('recovery-status'))

        def old_observation(pid,result):
            folder=runtime/f'.recovery-read-{pid}'
            folder.mkdir(mode=0o700)
            for name,value in [('public',b''),('result',result)]:
                path=folder/name;path.write_bytes(value);path.chmod(0o600)
            return folder
        scratch=old_observation(999999991,b'')
        retained=old_observation(999999992,b'retained diagnostic evidence\n')
        live=old_observation(os.getpid(),b'')
        self.assertFalse(Path('/proc/999999991').exists())
        denied=self.web_wait(self.web_request('config_reset',{},True)['job'],seconds=50)
        self.assertFalse(denied['ok'],denied)
        self.assertEqual(denied['failure_stage'],'runtime-disable',denied)
        self.assertTrue(denied['configuration_saved'],denied)
        self.assertFalse(scratch.exists())
        self.assertEqual((retained/'result').read_bytes(),b'retained diagnostic evidence\n')
        self.assertTrue(live.is_dir())
        for folder in (retained,live):
            for item in folder.iterdir():item.unlink()
            folder.rmdir()
        scratch=old_observation(999999991,b'')
        result=self.maintenance_job('config_reset',session)
        self.assertTrue(result['ok'],result)
        self.assertFalse(scratch.exists())
        self.assertFalse(self.cli('lifecycle-status')['main_enabled'])
        self.assertEqual(subprocess.run(['/etc/init.d/homegate','enabled'],timeout=5).returncode,1)
        self.assertIn('modules',self.cli('recovery-status'))
        self.verify_unchanged()
    def test_cli_acme(self):
        s=self.acme_setup();self.seed_unpublished_generation(63)
        saved=self.web_wait(self.web_request('maintenance_apply',{'mode':'save','log_max_lines':'1100'},True)['job'])
        self.assertTrue(saved['ok'],saved)
        self.assertEqual(self.cli('config-status')['revision'],65)
        self.cfg('lifecycle_enable',s,consent='1')
        self.assertEqual(self.cli('cert-renew')['results'],[]);self.assertFalse((STATE/'acme-fixture.json').exists())
        self.disable_fixture_setsid()
        d=self.cli('cert-renew','cert_a');self.assertTrue(d['ok']);self.assertEqual(d['state'],'issued')
        db=json.loads((STATE/'acme-fixture.json').read_text());self.assertEqual(len(db['orders']),1);self.assertEqual(db['records'],[])
        self.assertTrue(self.cli('cert-status')['certificates'][0]['valid']);self.verify_unchanged()
    def test_cli_acme_all(self):
        s=self.acme_setup();self.cfg('lifecycle_enable',s,consent='1');self.cli('service-plan-set','-','cert_a','-','open','--confirm')
        d=self.cli('cert-renew');self.assertTrue(d['ok']);self.assertEqual(len(d['results']),1);self.assertEqual(d['results'][0]['state'],'issued')
        self.assertEqual(self.cli('cert-renew')['results'],[])
        self.assertEqual(len(json.loads((STATE/'acme-fixture.json').read_text())['orders']),1);self.verify_unchanged()
    def test_cli_acme_legacy_account_preflight(self):
        session=self.login()
        self.cfg('prepare',session)
        account=self.cfg('preview_account',session,id='dns_a',name='DNS account',provider='cloudflare')['report']
        self.cfg('apply',session,confirmation=account['confirmation'],consent='1')
        self.cfg('secret_put',session,id='dns_a',provider='cloudflare',slot='secret',value='SECRET_SENTINEL',consent='1')
        self.publish(session)
        self.acme_config(session,'production')

        root=Path('/etc/homegate/acme')
        accounts=root/'accounts'
        configuration=Path('/etc/config/homegate')
        current=Path('/etc/homegate/transactions/current')
        production='https://acme-v02.api.letsencrypt.org/directory'
        staging='https://acme-staging-v02.api.letsencrypt.org/directory'
        zeros='https://acme.zerossl.com/v2/DV90'
        kid='https://acme-v02.api.letsencrypt.org/acme/acct/123456789'
        key=subprocess.check_output(['openssl','ecparam','-name','prime256v1','-genkey','-noout'],timeout=5)
        other=subprocess.check_output(['openssl','ecparam','-name','prime256v1','-genkey','-noout'],timeout=5)
        der=subprocess.check_output(['openssl','pkey','-pubout','-outform','DER'],input=key,timeout=5)

        def b64(data):
            return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

        jwk={'crv':'P-256','kty':'EC','x':b64(der[-64:-32]),'y':b64(der[-32:])}
        thumbprint=b64(hashlib.sha256(json.dumps(jwk,sort_keys=True,separators=(',',':')).encode()).digest())

        def put(path,data):
            path.write_bytes(data)
            path.chmod(0o600)

        def snapshot():
            paths=[configuration,current,*sorted(root.rglob('*'))]
            return [(p.as_posix(),p.is_symlink(),p.lstat().st_mode,p.lstat().st_mtime_ns,
                     os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None) for p in paths]

        def expect(status,reason=None,certificate='cert_a',exit_code=None):
            before=snapshot()
            p=subprocess.run(['/usr/bin/homegate','acme-legacy-account-preflight',certificate],capture_output=True,timeout=10)
            self.assertEqual(p.returncode,exit_code if exit_code is not None else int(status=='blocked'),p.stdout)
            result=json.loads(p.stdout)
            self.assertEqual((result['status'],result.get('reason')),(status,reason),result)
            self.assertEqual((result['effect'],result['write_ready']),('none',False))
            self.assertFalse(result['ca_account_verified'])
            self.assertFalse(set(result)&{'kid','jwk_thumbprint','account_url','directory','account_key','eab_profile'})
            self.assertEqual(p.stderr,b'')
            self.assertEqual(snapshot(),before)
            return result

        def metadata(ca_directory,account_url,**overrides):
            path=accounts/(hashlib.sha256(ca_directory.encode()).hexdigest()+'.json')
            values={'directory':ca_directory,'kid':account_url,'jwk_thumbprint':thumbprint}
            put(path,json.dumps({**values,**overrides}).encode())
            return path

        expect('blocked','acme_certificate_required',certificate='missing')
        expect('blocked','legacy_key_missing')
        root.mkdir(mode=0o700,exist_ok=True)
        accounts.mkdir(mode=0o700,exist_ok=True)
        put(root/'account.key',b'invalid fixture key')
        expect('blocked','legacy_key_invalid')
        put(root/'account.key',key)
        expect('blocked','legacy_metadata_missing')
        metadata(production,kid,directory_override=staging)
        expect('blocked','legacy_metadata_invalid')
        path=metadata(production,kid,directory=staging)
        expect('blocked','legacy_directory_mismatch')
        metadata(production,kid,jwk_thumbprint='different')
        expect('blocked','legacy_key_mismatch')
        metadata(production,kid.replace('acme-v02','acme-staging-v02'))
        expect('blocked','legacy_account_origin_mismatch')
        metadata(production,kid)
        result=expect('requires_ca_account_proof')
        self.assertEqual((result['ca'],result['environment'],result['configuration_revision']),
                         ('letsencrypt','production',int(current.read_text())))
        original=configuration.read_bytes()
        put(configuration,original+b'\n')
        expect('blocked','configuration_source_mismatch')
        put(configuration,original)

        scope=accounts/'letsencrypt-production'
        def account_leaf(scope):
            leaf=scope
            for part in ('ca',*zeros.removeprefix('https://').split('/')):
                leaf.mkdir(mode=0o700,exist_ok=True)
                leaf=leaf/part
            leaf.mkdir(mode=0o700)
            return leaf

        leaf=account_leaf(scope)
        put(leaf/'account.key',other)
        binding=leaf/'ca.conf'
        put(binding,f"ACCOUNT_URL='{kid}'\n".encode())
        expect('blocked','destination_conflict')
        put(leaf/'account.key',key)
        put(binding,f"ACCOUNT_URL='{kid}1'\n".encode())
        expect('blocked','destination_conflict')
        put(binding,f"ACCOUNT_URL='{kid}'\nCA_KEY_HASH='invalid'\n".encode())
        expect('blocked','destination_conflict')
        saved_hash=base64.b64encode(hashlib.sha256(key).digest()).decode()
        put(binding,f"ACCOUNT_URL='{kid}'\nCA_KEY_HASH='{saved_hash}'\n".encode())
        expect('existing_binding_matches')
        binding.unlink()
        binding.symlink_to(path)
        expect('blocked','destination_conflict')
        binding.unlink()
        put(binding,f"ACCOUNT_URL='{kid}'\n".encode())
        put(scope/'account.conf',b"UNEXPECTED='fixture'\n")
        expect('blocked','destination_conflict')
        (scope/'account.conf').unlink()

        for lock in ('/var/run/homegate/frontend.lock','/etc/homegate/transactions/.supervisor.lock'):
            with open(lock,'rb') as f:
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                expect('blocked','configuration_busy',exit_code=4)

        self.assertFalse((STATE/'acme-fixture.json').exists())
        self.verify_acme_account_confirmation('cert_a',kid,jwk,snapshot)
        self.acme_config(session,'staging')
        expect('blocked','legacy_metadata_missing')
        staging_kid=kid.replace('acme-v02','acme-staging-v02')
        metadata(staging,staging_kid)
        self.assertEqual(expect('requires_ca_account_proof')['environment'],'staging')
        self.assertFalse((STATE/'acme-fixture.json').exists())
        self.verify_acme_account_confirmation('cert_a',staging_kid,jwk,snapshot)

        secret=b64(b'PRIVATE_FIXTURE_ZERO_EAB')
        form={'mode':'save','public_service_count':'1','public_service_1_account_id':'dns_a',
              'public_service_1_zone':'example.test','public_service_1_host':'zero','public_service_1_https':'1',
              'public_service_1_cert_ca':'zerossl','public_service_1_cert_environment':'production',
              'public_service_1_external_port':'56813','public_service_1_target':'http://192.0.2.50:8080',
              'zerossl_eab_id':'fixture-eab-id','zerossl_eab_hmac':secret}
        saved=self.web_wait(self.web_request('public_apply',form,True)['job'])
        self.assertTrue(saved['ok'],saved)
        zero_certificate=self.web_request('public')['data']['services'][0]['cert_id']
        zero_kid='https://acme.zerossl.com/v2/DV90/account/fixture'
        metadata(zeros,zero_kid)
        eab=root/'zerossl-eab.json'
        credentials=json.loads(eab.read_bytes())
        eab.unlink()
        expect('blocked','eab_profile_unavailable',certificate=zero_certificate)
        profile='a'*32
        put(eab,json.dumps({**credentials,'profile':profile}).encode())
        old_leaf=account_leaf(accounts/'zerossl-production')
        put(old_leaf/'account.key',other)
        self.assertEqual(expect('requires_ca_account_proof',certificate=zero_certificate)['ca'],'zerossl')
        selected_leaf=account_leaf(accounts/('zerossl-production-'+profile))
        put(selected_leaf/'account.key',key)
        put(selected_leaf/'ca.conf',f"ACCOUNT_URL='{zero_kid}'\n".encode())
        expect('existing_binding_matches',certificate=zero_certificate)
        self.assertFalse((STATE/'acme-fixture.json').exists())
        self.verify_acme_account_confirmation(zero_certificate,zero_kid,jwk,snapshot,selected_leaf)
        self.verify_unchanged()

    def verify_acme_account_confirmation(self,certificate,kid,jwk,snapshot,leaf=None):
        fixture=STATE/'acme-fixture.json'
        enabled=STATE/'acme-account-proof'
        mode=STATE/'acme-mode'
        entered=STATE/'lookup-entered'
        resume=STATE/'lookup-resume'
        for path in (fixture,enabled,mode,entered,resume):
            self.addCleanup(path.unlink,missing_ok=True)
        enabled.touch()
        command=['/usr/bin/homegate','acme-legacy-account-confirm',certificate]

        def seed(observation='success',accounts=None):
            mode.write_text(observation)
            enrolled={kid:jwk} if accounts is None else accounts
            fixture.write_text(json.dumps({'nonce':0,'nonces':[],'accounts':enrolled,'orders':{},'records':[],'events':[]}))
            return enrolled

        def check(code,stdout,stderr,expected,reason=None):
            self.assertEqual(code,expected,stdout)
            self.assertEqual(stderr,b'')
            result=json.loads(stdout)
            self.assertEqual((result['phase'],result['status'],result.get('reason')),
                             ('acme-legacy-account-confirm','blocked' if expected else 'verified',reason),result)
            self.assertEqual((result['ok'],result['ca_account_verified'],result['write_ready'],result['effect']),
                             (not expected,not expected,False,'none'))
            for private in (kid.encode(),jwk['x'].encode(),b'PRIVATE KEY',b'SECRET_SENTINEL',b'fixture-eab-id'):
                self.assertNotIn(private,stdout)
            self.assertFalse(set(result)&{'binding','kid','account_url','directory','jwk','signature'})

        def check_fixture(enrolled,signatures,steps):
            saved=json.loads(fixture.read_text())
            self.assertEqual(saved.get('verified_jws',0),signatures)
            self.assertEqual([event['method'] for event in saved['events']],steps)
            self.assertEqual(saved['accounts'],enrolled)
            self.assertEqual((saved['orders'],saved['records']),({},[]))

        def expect(observation,exit_code,reason,signatures,steps,accounts=None):
            before=snapshot()
            enrolled=seed(observation,accounts)
            p=subprocess.run(command,capture_output=True,timeout=15)
            check(p.returncode,p.stdout,p.stderr,exit_code,reason)
            check_fixture(enrolled,signatures,steps)
            self.assertEqual(snapshot(),before)

        lookup=['GET','HEAD','POST']
        expect('success',0,None,1,lookup)
        if leaf:
            expect('lookup-eab',1,'ca_account_lookup_refused',1,lookup)
            expect('lookup-bad-nonce',0,None,2,lookup+['POST'])
            expect('lookup-repeat-nonce',1,'ca_nonce_retry_refused',2,lookup+['POST'])
            expect('lookup-stale-nonce',1,'ca_nonce_retry_refused',1,lookup)
            expect('lookup-invalid-nonce',1,'ca_nonce_unavailable',0,['GET','HEAD'])
            expect('lookup-created',1,'ca_account_lookup_refused',1,lookup)
            expect('lookup-redirect',1,'ca_account_lookup_refused',1,lookup)
            expect('lookup-mismatch',1,'ca_account_url_mismatch',1,lookup)
            expect('lookup-inactive',1,'ca_account_inactive',1,lookup)
            expect('lookup-duplicate-location',1,'ca_response_invalid',1,lookup)
            expect('lookup-duplicate-status',1,'ca_response_invalid',1,lookup)
            expect('lookup-foreign',1,'ca_endpoint_refused',0,['GET'])
            expect('lookup-dot-segment',1,'ca_endpoint_refused',0,['GET'])
            expect('lookup-transport',1,'ca_transport_unavailable',0,['GET'])
            expect('success',1,'ca_account_missing',1,lookup,{})
            lock=Path('/var/run/homegate/frontend.lock')
            with lock.open('rb') as f:
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                expect('success',4,'configuration_busy',0,[])
            for changed in (True,False):
                enrolled=seed('lookup-wait')
                target=leaf/'account.json'
                with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as client:
                    try:
                        deadline=time.monotonic()+5
                        while not entered.exists() and client.poll() is None and time.monotonic()<deadline:time.sleep(.01)
                        self.assertTrue(entered.exists())
                        if changed:
                            target.touch(mode=0o600)
                            resume.touch()
                            stdout,stderr=client.communicate(timeout=10)
                            check(client.returncode,stdout,stderr,4,'local_state_changed')
                        else:
                            with lock.open('rb') as f:
                                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                                resume.touch()
                                stdout,stderr=client.communicate(timeout=10)
                                check(client.returncode,stdout,stderr,4,'configuration_busy')
                    finally:
                        resume.touch()
                        if client.poll() is None:client.kill()
                        target.unlink(missing_ok=True)
                entered.unlink()
                resume.unlink()
                check_fixture(enrolled,1,lookup)
        for path in (fixture,enabled,mode):
            path.unlink()
    def test_cli_acme_legacy_account_import(self):
        session=self.acme_setup()
        self.cfg('lifecycle_enable',session,consent='1')
        self.disable_fixture_setsid()
        root=Path('/etc/homegate/acme')
        root.mkdir(mode=0o700,exist_ok=True)
        accounts=root/'accounts'
        accounts.mkdir(mode=0o700)
        key=subprocess.check_output(['openssl','ecparam','-name','prime256v1','-genkey','-noout'],timeout=5)
        der=subprocess.check_output(['openssl','pkey','-pubout','-outform','DER'],input=key,timeout=5)
        b64=lambda data:base64.urlsafe_b64encode(data).rstrip(b'=').decode()
        jwk={'crv':'P-256','kty':'EC','x':b64(der[-64:-32]),'y':b64(der[-32:])}
        thumbprint=b64(hashlib.sha256(json.dumps(jwk,sort_keys=True,separators=(',',':')).encode()).digest())

        def put(path,body):
            path.touch(mode=0o600)
            path.write_bytes(body)

        configured=Path('/etc/config/homegate').read_bytes()
        revision=Path('/etc/homegate/transactions/current').read_bytes()
        put(root/'account.key',key)
        scope=accounts/'letsencrypt-staging'
        scope.mkdir(mode=0o700)
        directory='https://acme-staging-v02.api.letsencrypt.org/directory'
        put(scope/'account.conf',f"DEFAULT_ACME_SERVER='{directory}'\n".encode())
        ca=scope/'ca'
        ca.mkdir(mode=0o700)
        (ca/'acme-staging-v02.api.letsencrypt.org').mkdir(mode=0o700)
        leaf=ca/'acme-staging-v02.api.letsencrypt.org/directory'
        leaf.mkdir(mode=0o700)
        original=leaf.stat().st_ino
        kid='https://acme-staging-v02.api.letsencrypt.org/account/old-fixture'
        meta=accounts/(hashlib.sha256(directory.encode()).hexdigest()+'.json')
        put(meta,json.dumps({'directory':directory,'kid':kid,'jwk_thumbprint':thumbprint}).encode())
        hashline=base64.b64encode(hashlib.sha256(key).digest()).decode()
        binding=f"ACCOUNT_URL='{kid}'\nCA_KEY_HASH='{hashline}'\n".encode()
        (STATE/'acme-account-proof').touch()
        mock=STATE/'acme-fixture.json'
        mock.write_text(json.dumps({'nonce':0,'nonces':[],'accounts':{kid:jwk},'orders':{},'records':[],'events':[]}))
        atomic=STATE/'libexec'/('homegate/components/account-rename' if bundled_install() else 'homegate-atomic/rename')
        atomic.parent.mkdir(exist_ok=True)
        atomic.write_text("""#!/usr/bin/python3
from pathlib import Path
import os,signal,subprocess,sys
args=sys.argv[1:]
result=subprocess.run(['/teststate/account-rename-real',*args]).returncode
marker=Path('/teststate/interrupt-atomic')
if not result and marker.exists():
 mode=marker.read_text()
 if ((mode=='intent' and args[2].endswith('/intent')) or
     (mode=='publication' and args[1].endswith('/incoming')) or
     (mode=='committed' and args[2].endswith('/committed')) or
     (mode=='retired' and args[2].startswith('account-imports/retired/'))):
  marker.unlink()
  os.kill(os.getppid(),signal.SIGKILL)
sys.exit(result)
""")
        atomic.chmod(0o755)
        marker=STATE/'interrupt-atomic'
        action='acme-legacy-account-import'
        pending=root/'account-imports/letsencrypt-staging'
        recovered='acme-legacy-account-recover'
        def recover_after_exit():
            deadline=time.monotonic()+3
            while time.monotonic()<deadline:
                p=subprocess.run(['/usr/bin/homegate',recovered,'--confirm'],capture_output=True,timeout=6)
                out=json.loads(p.stdout)
                if out.get('reason')!='configuration_busy':
                    self.assertEqual(p.returncode,0,out)
                    return out
                time.sleep(.02)
            self.fail('Account import worker retained the business locks')

        self.assertFalse(self.cli(action,'cert_a',ok=False)['ok'])
        self.assertEqual(json.loads(mock.read_bytes())['events'],[])

        marker.write_text('intent')
        self.assertEqual(self.cli(action,'cert_a','--confirm',ok=False)['reason'],'account_import_recovery_pending')
        self.assertFalse(marker.exists())
        self.assertEqual(recover_after_exit()['recovery']['rolled_back'],1)
        self.assertEqual(leaf.stat().st_ino,original)
        self.assertEqual(list(leaf.iterdir()),[])

        marker.write_text('publication')
        result=self.cli(action,'cert_a','--confirm',ok=False)
        self.assertEqual(result['reason'],'account_import_recovery_pending',result)
        self.assertFalse(marker.exists())
        self.assertTrue(pending.is_dir())
        self.assertEqual((leaf/'ca.conf').read_bytes(),binding)
        self.assertNotEqual(leaf.stat().st_ino,original)
        self.assertEqual(self.cli(action,'cert_a','--confirm',ok=False)['reason'],'account_import_recovery_pending')
        gate=subprocess.run(['ash','-c','. /usr/libexec/homegate/project/core/prototype/homegate-acme-common.sh; hg_import_clear "$1"','ash','letsencrypt-staging'],timeout=5)
        self.assertNotEqual(gate.returncode,0)
        unrelated=subprocess.run(['ash','-c','. /usr/libexec/homegate/project/core/prototype/homegate-acme-common.sh; hg_import_clear "$1"','ash','letsencrypt-production'],timeout=5)
        self.assertEqual(unrelated.returncode,0)
        reset=subprocess.run(['/usr/sbin/lua','/usr/libexec/homegate/project/core/prototype/homegate-acme.lua','account-import-reset-check'],timeout=5)
        self.assertNotEqual(reset.returncode,0)
        put(leaf/'ca.conf',b'changed fixture')
        self.assertEqual(self.cli(recovered,'--confirm',ok=False)['reason'],'account_import_recovery_pending')
        self.assertEqual((leaf/'ca.conf').read_bytes(),b'changed fixture')
        put(leaf/'ca.conf',binding)
        marker.write_text('retired')
        cut=subprocess.run(['/usr/bin/homegate',recovered,'--confirm'],capture_output=True,timeout=10)
        self.assertNotEqual(cut.returncode,0)
        self.assertFalse(marker.exists())
        self.assertEqual(recover_after_exit()['recovery']['cleaned'],1)
        self.assertFalse(pending.exists())
        self.assertEqual(leaf.stat().st_ino,original)
        self.assertEqual(list(leaf.iterdir()),[])

        marker.write_text('committed')
        self.assertEqual(self.cli(action,'cert_a','--confirm',ok=False)['reason'],'account_import_recovery_pending')
        self.assertEqual(recover_after_exit()['recovery']['committed'],1)
        self.assertFalse(pending.exists())
        self.assertEqual(list((root/'account-imports/retired').iterdir()),[])
        self.assertEqual(self.cli(recovered,'--confirm')['status'],'clear')
        imported=leaf.stat().st_ino
        self.assertEqual(self.cli(action,'cert_a','--confirm')['status'],'already_bound')
        self.assertEqual(leaf.stat().st_ino,imported)
        self.assertEqual((leaf/'account.key').read_bytes(),key)
        self.assertEqual((leaf/'ca.conf').read_bytes(),binding)
        self.assertEqual((root/'account.key').read_bytes(),key)
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),configured)
        self.assertEqual(Path('/etc/homegate/transactions/current').read_bytes(),revision)
        saved=json.loads(mock.read_bytes())
        self.assertEqual(saved['accounts'],{kid:jwk})
        self.assertEqual((saved['orders'],saved['records']),({},[]))
        self.assertEqual(saved['verified_jws'],4)
        (STATE/'acme-account-proof').unlink()
        result=self.cli('cert-renew','cert_a')
        self.assertEqual(result['state'],'issued')
        signed=json.loads(mock.read_bytes())
        self.assertEqual(signed['accounts'],{kid:jwk})
        self.assertEqual(sum(event['method']=='POST' and event['path']=='/account' for event in signed['events']),4)

        self.acme_config(session,'production')
        production_directory='https://acme-v02.api.letsencrypt.org/directory'
        production_kid='https://acme-v02.api.letsencrypt.org/account/production-fixture'
        production_meta=accounts/(hashlib.sha256(production_directory.encode()).hexdigest()+'.json')
        put(production_meta,json.dumps({'directory':production_directory,'kid':production_kid,'jwk_thumbprint':thumbprint}).encode())
        (STATE/'acme-account-proof').touch()
        signed['accounts'][production_kid]=jwk
        mock.write_text(json.dumps(signed))
        result=self.cli(action,'cert_a','--confirm')
        self.assertEqual((result['status'],result['effect'],result['configuration_revision']),
                         ('imported','applied',int(Path('/etc/homegate/transactions/current').read_bytes())))
        installed=accounts/'letsencrypt-production/ca/acme.zerossl.com/v2/DV90'
        self.assertEqual((installed/'account.key').read_bytes(),key)
        self.assertEqual((installed/'ca.conf').read_bytes(),f"ACCOUNT_URL='{production_kid}'\nCA_KEY_HASH='{hashline}'\n".encode())
        self.assertEqual((leaf/'ca.conf').read_bytes(),binding)
        self.assertEqual(self.cli(recovered,'--confirm')['status'],'clear')
        self.verify_unchanged()

    def test_cli_acme_unknown(self):
        s=self.acme_setup();(STATE/'acme-mode').write_text('dns-unknown');self.cfg('lifecycle_enable',s,consent='1')
        self.disable_fixture_setsid()
        d=self.cli('cert-renew','cert_a',ok=False);self.assertFalse(d['ok']);self.assertEqual(d['effect'],'unknown');self.assertEqual(len(d['job']),32)
        db=json.loads((STATE/'acme-fixture.json').read_text());self.assertTrue(db['records'])
        self.cli('cert-renew','cert_a',ok=False);self.assertEqual(json.loads((STATE/'acme-fixture.json').read_text()),db)
    def test_cli_ca_logs(self):
        self.configured()
        self.assertTrue(self.cli('acme-ca-status','letsencrypt','staging')['reachable'])
        self.assertEqual(self.cli('acme-ca-status','letsencrypt')['environment'],'production')
        self.assertEqual(self.cli('acme-ca-status',' LE ',' STAGING ')['environment'],'staging')
        self.assertEqual(self.cli('acme-ca-status','','')['environment'],'production')
        (STATE/'ca-bad').touch();self.cli('acme-ca-status','letsencrypt','staging',ok=False)
        log=Path('/var/log/homegate.log')
        log.write_text(
            '2026-10-29 12:00:00 [INFO] DDNS url=https://probe.invalid/?accessKeyId=FIRST_ID'
            '&Signature=NEXT_SIGNATURE&keep=public-value token=SECRET?WITH=SEPARATOR\n'
            '2026-10-29 12:00:01 [ERROR] ACME failed Authorization: Bearer SECRET_SENTINEL\n'
        )
        log.chmod(0o600)
        d=self.cli('log-events','1');self.assertEqual(d['count'],1);self.assertEqual(d['events'][0]['category'],'certificate');self.assertTrue(d['events'][0]['important'])
        d=self.cli('log-events')
        self.assertEqual(d['count'],2)
        self.assertEqual(d['events'][0]['raw'],
                         '2026-10-29 12:00:00 [INFO] DDNS url=https://probe.invalid/?accessKeyId=<redacted>'
                         '&Signature=<redacted>&keep=public-value token=<redacted>')
        self.assertTrue(d['events'][1]['raw'].endswith('Authorization: <redacted>'))
        log.unlink();log.symlink_to(STATE/'private-foreign');p=subprocess.run(['/usr/bin/homegate','log-events'],capture_output=True);self.assertEqual(p.returncode,0);self.assertFalse(json.loads(p.stdout)['ok'])
        hold=Path('/etc/.homegate-transition/hold');hold.touch();hold.chmod(0o600)
        self.cli('cert-renew',ok=False);self.api('configuration_api','preview_account',self.login(),{'id':'dns_b','provider':'cloudflare','name':'Blocked'},expected=503)
        hold.unlink();self.verify_unchanged()
    def test_transition_source(self):
        # Literal source driver + codec, private fixed-path mapping, external opkg
        # model. These dummy transport files are not SDK/IPK validation.
        parent=STATE/'transition-model';parent.mkdir()
        factory=(ROOT/'packaging/production/homegate.config').read_bytes()
        for index in range(13):
            root=parent/str(index);root.mkdir();data=root/'data';data.mkdir(mode=0o700)
            keep=data/'credentials';keep.write_bytes(b'PRIVATE_DATA_SENTINEL');keep.chmod(0o600)
            for name in ['kit','config','run','info','jobs']:(root/name).mkdir(mode=0o700)
            source=root/'config/homegate';source.write_bytes(b'PRIVATE_LEGACY_CONFIGURATION\n');source.chmod(0o600);inode=source.stat().st_ino
            running=root/'running';running.write_text(str(index%2));boot=root/'boot';boot.write_text(str(index//2%2))
            old=root/'oldcmd';old.write_text('#!/usr/sbin/ash\nprintf \'{"api_version":1,"service":{"running":%s}}\\n\' "$(if [ "$(cat '+str(running)+')" = 1 ];then echo true;else echo false;fi)"\n');old.chmod(0o755)
            init=root/'init';init.write_text('#!/usr/sbin/ash\ncase "$1" in enabled) [ "$(cat '+str(boot)+')" = 1 ];;stop) printf 0 > '+str(running)+';;enable) printf 1 > '+str(boot)+';;disable) printf 0 > '+str(boot)+';;*) exit 7;;esac\n');init.chmod(0o755)
            hooks={}
            names=['homegate','luci-app-homegate','luci-i18n-homegate-zh-cn']
            for name in names:
                (root/'info'/ (name+'.control')).write_text('Package: '+name+'\nVersion: legacy\n')
                for hook in ['prerm','postrm']:
                    path=root/'info'/(name+'.'+hook);body='#!/usr/sbin/ash\nrm -f '+str(keep)+'\n';path.write_text(body);path.chmod(0o755);hooks[path.name]=body
            installed=''.join('Package: '+name+'\nStatus: install ok installed\n\n' for name in names)
            dependency='Package: coreutils-stat\nStatus: install ok installed\n\n'
            database=root/'status';database.write_text(installed+dependency)
            (root/'info/coreutils-stat.list').write_text('/usr/bin/stat\n')
            opkg=root/'opkg';opkg.write_text('''#!/usr/bin/python3
import sys,json
from pathlib import Path
r=Path(__file__).parent
if sys.argv[1]=='print-architecture':
 print('arch all 1')
 if not (r/'wrong-target').exists():print('arch aarch64_cortex-a53 10')
elif sys.argv[1]=='-f':
 args=sys.argv[1:]
 assert args[2]=='-o' and args[4]=='-t' and args[6:8]==['--noaction','install'] and len(args)==11
 assert Path(args[1]).read_text()=='dest root /\\narch all 1\\narch aarch64_cortex-a53 10\\n'
 projection=(Path(args[3])/'usr/lib/opkg/status').read_text()
 assert 'Package: homegate\\n' not in projection and 'Package: luci-app-homegate\\n' not in projection
 assert 'Package: luci-i18n-homegate-zh-cn\\n' not in projection
 if 'Package: coreutils-stat\\n' not in projection:
  print('Collected errors:\\n * missing coreutils-stat');sys.exit(4)
 assert (Path(args[3])/'usr/lib/opkg/info/coreutils-stat.list').read_text()=='/usr/bin/stat\\n'
 version=json.loads((r/'kit/receipt.json').read_text())['version']
 for name in ('homegate-core','luci-app-homegate','luci-i18n-homegate-zh-cn'):
  print('Installing '+name+' ('+version+') to root...')
 if 'Status: install ok unpacked' in projection:print('Configuring coreutils-stat.')
 if (r/'foreign-install-plan').exists():print('Installing foreign (1) to root...')
elif sys.argv[1:3]==['--noaction','remove']:
 for name in sys.argv[3:]:print('Removing package '+name+' from root...')
 if (r/'unexpected-removal-plan').exists():print('Removing package foreign from root...')
elif sys.argv[1]=='remove':
 if (r/'remove-fail').exists():sys.exit(4)
 import subprocess
 for name in sys.argv[2:]:
  for hook in ['prerm','postrm']:subprocess.run([str(r/'info'/(name+'.'+hook))],check=True)
  for p in (r/'info').glob(name+'.*'):p.unlink()
else:
 receipt=json.loads((r/'kit/receipt.json').read_text())
 version=receipt['version']
 if (r/'stale-install').exists():version='1.3.0-r1'
 architecture=receipt['architecture'] if not (r/'wrong-installed-arch').exists() else 'all'
 def control(name):return 'Package: '+name+'\\nVersion: '+version+'\\nArchitecture: '+(architecture if name=='homegate-core' else 'all')+'\\n'
 (r/'info/luci-app-homegate.control').write_text(control('luci-app-homegate'))
 (r/'info/luci-app-homegate.postrm').write_text('NEW_UI_KEEP')
 if (r/'install-fail').exists():sys.exit(4)
 (r/'info/homegate-core.control').write_text(control('homegate-core'))
 (r/'info/luci-i18n-homegate-zh-cn.control').write_text(control('luci-i18n-homegate-zh-cn'))
 (r/'status').write_text('\\n'.join(control(name)+'Status: install user installed\\n' for name in ['homegate-core','luci-app-homegate','luci-i18n-homegate-zh-cn']))
 (r/'config/homegate').write_bytes((r/'kit/factory.config').read_bytes())
 (r/'config/homegate').chmod(0o600)
''');opkg.chmod(0o755)
            def mapped(raw):
                pairs=[('/etc/.homegate-transition',str(root/'transition')),('/tmp/homegate-native-kit',str(root/'kit')),("local info='/usr/lib/opkg/info'",f"local info='{root/'info'}'"),(' /usr/lib/opkg/info',' '+str(root/'info')),('/etc/homegate',str(data)),('/etc/config',str(root/'config')),('/var/run/homegate',str(root/'run')),('/usr/bin/homegate',str(old)),('/etc/init.d/homegate',str(init)),('/tmp/.homegate-purge-request',str(root/'purge')),('/tmp/homegate-frontend-jobs',str(root/'jobs'))]
                for n,(a,b) in enumerate(pairs):raw=raw.replace(a,'@@PATH_'+str(n)+'@@')
                for n,(a,b) in enumerate(pairs):raw=raw.replace('@@PATH_'+str(n)+'@@',b)
                raw=raw.replace('database=/usr/lib/opkg/status','database='+str(database))
                for command in ('-f','print-architecture','--noaction remove','remove','install'):
                    raw=raw.replace('opkg '+command,str(opkg)+' '+command)
                return raw.replace('sha256sum opkg mkdir','sha256sum '+str(opkg)+' mkdir')
            kit=root/'kit';driver=kit/'native-transition.sh';driver.write_text(mapped((ROOT/'packaging/production/native-transition.sh').read_text()));driver.chmod(0o600)
            (kit/'native-transition.lua').write_text(mapped((ROOT/'packaging/production/native-transition.lua').read_text()))
            (kit/'factory.config').write_bytes(factory)
            for name in ['homegate-core','luci-app-homegate','luci-i18n-homegate-zh-cn']:(kit/(name+'.ipk')).write_bytes(b'EXTERNAL_MODEL_TRANSPORT_ONLY')
            for path in kit.iterdir():path.chmod(0o600)
            target=index>=6
            receipt={'format':'homegate-native-kit-v1','architecture':'aarch64_cortex-a53' if target else 'all','version':'1.3.0-r'+(ROOT/'RELEASE').read_text().strip(),'sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in kit.iterdir()}}
            if target:
                receipt.update(bundled_components=True,installed_files_sha256={f'usr/libexec/homegate/fixture/path-{n:03d}':'a'*64 for n in range(180)})
                self.assertGreater(len(json.dumps(receipt)),16384)
            (kit/'receipt.json').write_text(json.dumps(receipt));(kit/'receipt.json').chmod(0o600)
            def call(action,ok=True):
                p=subprocess.run(['/usr/sbin/ash',str(driver),action,'--confirm'],capture_output=True,timeout=12)
                self.assertEqual(p.returncode==0,ok,(index,action,p.returncode,p.stdout,p.stderr[-250:]));return json.loads(p.stdout)
            if index in (7,10,11):
                if index==7:(root/'wrong-target').touch()
                if index==10:database.write_text(installed)
                if index==11:database.write_text(installed+dependency.replace('installed','unpacked'))
                call('prepare',ok=False)
                self.assertFalse((root/'transition').exists());self.assertTrue(old.is_file());self.assertEqual(source.stat().st_ino,inode)
                continue
            d=call('prepare');self.assertTrue(d['prepared']);self.assertFalse(old.exists());self.assertFalse(source.exists());self.assertEqual(keep.read_bytes(),b'PRIVATE_DATA_SENTINEL')
            self.assertEqual((root/'transition/source.config').stat().st_ino,inode)
            if index in (0,6):
                d=call('install');self.assertTrue(d['packages_replaced']);self.assertTrue(d['activation_pending']);self.assertFalse(d['runtime_authority_granted'])
            elif index==1:
                call('recover');self.assertTrue(old.exists());self.assertEqual(old.stat().st_mode&0o777,0o755)
                for name,body in hooks.items():self.assertEqual((root/'info'/name).read_text(),body)
            elif index==2:
                (root/'remove-fail').touch();call('install',ok=False);call('recover');self.assertTrue(old.exists())
            elif index==3:
                (root/'install-fail').touch();call('install',ok=False);call('recover')
                self.assertFalse(old.exists());self.assertEqual((root/'info/luci-app-homegate.postrm').read_text(),'NEW_UI_KEEP')
            elif index==4:
                source.write_bytes(b'FOREIGN_REPLACEMENT');source.chmod(0o600);call('install',ok=False);call('recover',ok=False)
                self.assertEqual(source.read_bytes(),b'FOREIGN_REPLACEMENT');self.assertEqual((root/'transition/source.config').stat().st_ino,inode)
            elif index==5:
                (root/'stale-install').touch();call('install',ok=False)
                self.assertTrue((root/'transition/hold').exists());self.assertTrue((root/'transition/source.config').exists())
                call('recover');self.assertEqual(source.stat().st_ino,inode)
            elif index==8:
                (root/'wrong-installed-arch').touch();call('install',ok=False)
                self.assertTrue((root/'transition/hold').exists());self.assertTrue((root/'transition/source.config').exists())
                call('recover');self.assertEqual(source.stat().st_ino,inode)
            elif index==9:
                (root/'unexpected-removal-plan').touch();call('install',ok=False)
                self.assertTrue((root/'info/homegate.control').is_file())
                call('recover');self.assertTrue(old.is_file());self.assertEqual(source.stat().st_ino,inode)
            else:
                (root/'foreign-install-plan').touch();call('install',ok=False)
                self.assertEqual((root/'transition/state').read_text().splitlines()[1],'prepared')
                self.assertTrue(all((root/'info'/(name+'.control')).is_file() for name in names))
                call('recover');self.assertTrue(old.is_file());self.assertEqual(source.stat().st_ino,inode)
            self.assertEqual(keep.read_bytes(),b'PRIVATE_DATA_SENTINEL')
            if index<4:self.assertEqual(source.stat().st_ino,inode);self.assertEqual(source.read_bytes(),b'PRIVATE_LEGACY_CONFIGURATION\n')
        self.verify_unchanged()
    def test_transition_identity(self):
        root=STATE/'transition-identity';root.mkdir(mode=0o700)
        executable=root/'old';shutil.copyfile('/fixture-host-bin/sleep',executable);executable.chmod(0o755)
        raw=(ROOT/'packaging/production/native-transition.lua').read_text().replace('/etc/.homegate-transition',str(root)).replace('/usr/bin/homegate',str(executable))
        script=root/'codec.lua';script.write_text(raw)
        def call(mode):return subprocess.run(['/usr/sbin/lua',str(script),mode],capture_output=True,timeout=5).returncode
        self.assertEqual(call('old-identity'),0);child=subprocess.Popen([str(executable),'10'])
        try:
            time.sleep(.05);self.assertEqual(call('old-quiet'),7);self.assertEqual(executable.stat().st_mode&0o777,0o755)
        finally:child.terminate();child.wait(timeout=5)
        self.assertEqual(call('old-quiet'),0);self.verify_unchanged()
    def test_package_source(self):
        # Source-level lifecycle model. Map only fixed paths into one private
        # filesystem so rename/inode preservation can be checked without
        # deleting namespace bind-mount roots. This is not an opkg/IPK audit.
        parent=STATE/'package-model';parent.mkdir()
        factory=(ROOT/'packaging/production/homegate.config').read_bytes()
        # A fresh install has no backup header or managed DDNS records.
        # Only the unchanged factory bytes may bypass the backup parser.
        for kind,body,expected in [('ddns_rule',factory,0),('ddns_rule',factory+b'\n',7),('certificate',factory,7)]:
            result=subprocess.run(['/usr/sbin/lua','/usr/libexec/homegate/native-cli.lua','ids',kind],
                                  input=body,capture_output=True,timeout=5)
            self.assertEqual((result.returncode,result.stdout),(expected,b''),kind)
        for index,(boot,running) in enumerate([(0,0),(0,1),(1,0),(1,1)]):
            root=parent/str(index);root.mkdir();data=root/'data/homegate';data.mkdir(parents=True,mode=0o700);data.chmod(0o700)
            config=root/'etc/config';config.mkdir(parents=True);(root/'etc/rc.d').mkdir();(root/'etc/init.d').mkdir()
            run=root/'run/homegate';run.mkdir(parents=True,mode=0o700);run.chmod(0o700);(root/'log').mkdir();(root/'info').mkdir()
            source=config/'homegate';source.write_bytes(b'PRIVATE_CONFIG_SENTINEL\n');source.chmod(0o600);inode=source.stat().st_ino
            keep=data/'keep';keep.write_bytes(b'PRIVATE_DATA_SENTINEL');keep.chmod(0o600)
            state=root/'running';state.write_text(str(running));blocked=root/'blocked'
            cli=root/'cli';cli.write_text('#!/usr/sbin/ash\ncase "$1" in status) printf \'{"api_version":1,"service":{"running":%s}}\\n\' "$(if [ "$(cat '+str(state)+')" = 1 ];then echo true;else echo false;fi)";;service-stop) [ ! -e '+str(blocked)+' ] || exit 4;printf 0 > '+str(state)+';;service-quiescent) [ "$(cat '+str(state)+')" = 0 ];;*) exit 0;;esac\n');cli.chmod(0o755)
            def mapped(raw):
                pairs=[('/etc/.homegate-transition',str(root/'transition')),('/etc/.homegate-r',str(root/'etc/.homegate-r')),('/tmp/homegate-web-',str(root/'tmp/homegate-web-')),('/tmp/homegate-luci-',str(root/'tmp/homegate-luci-')),('/tmp/homegate-update-check',str(root/'tmp/homegate-update-check')),('/tmp/.uci',str(root/'tmp/.uci')),('/usr/lib/opkg/info',str(root/'info')),('/etc/homegate',str(data)),('/etc/config',str(config)),('/etc/rc.d',str(root/'etc/rc.d')),('/var/run/homegate',str(run)),('/var/log/homegate.log',str(root/'log/homegate.log')),('/etc/init.d/homegate',str(root/'etc/init.d/homegate')),('/usr/bin/homegate',str(cli)),('/usr/libexec/homegate/native-package.lua',str(root/'codec.lua')),('/usr/libexec/homegate/native-dns-cleanup.sh',str(root/'cleanup.sh'))]
                for n,(old,new) in enumerate(pairs):raw=raw.replace(old,'@@FIXTURE_PATH_'+str(n)+'@@')
                for n,(old,new) in enumerate(pairs):raw=raw.replace('@@FIXTURE_PATH_'+str(n)+'@@',new)
                return raw
            codec=root/'codec.lua';codec.write_text(mapped((ROOT/'packaging/production/native-package.lua').read_text()))
            cleanup_log=root/'cleanup.log'
            cleanup_blocked=root/'cleanup-blocked'
            (root/'cleanup.sh').write_text(f'#!/usr/sbin/ash\n[ "$1" = --confirm ] || exit 2\nprintf cleanup >> "{cleanup_log}"\n[ ! -e "{cleanup_blocked}" ]\n')
            hook=root/'hook';hook.write_text('#!/usr/sbin/ash\n'+mapped((ROOT/'packaging/production/native-package.sh').read_text()));hook.chmod(0o755)
            postrm=root/'postrm';postrm.write_text(mapped((ROOT/'packaging/production/postrm.sh').read_text()));postrm.chmod(0o755)
            init=root/'etc/init.d/homegate';init.write_text('#!/usr/sbin/ash\n'+mapped((ROOT/'packaging/production/homegate.init').read_text())+'\nprocd_open_instance(){ :; };procd_set_param(){ :; };procd_close_instance(){ printf 1 > '+str(state)+'; };json_init(){ :; };json_add_string(){ :; };json_dump(){ echo "{}"; };ubus(){ [ "$6" = delete ] && printf "%s\\n" delete >> '+str(root/'procd-log')+'; };case "$1" in enable) enable;;disable) disable;;enabled) enabled;;start) start_service;;stop) stop_service;;package_stopped) package_stopped;;esac\n');init.chmod(0o755)
            update_log=root/'update-init.log'
            update_init=init.with_name('homegate-update')
            update_init.write_text(f'#!/usr/sbin/ash\nprintf "%s\\n" "$1" >> "{update_log}"\n')
            update_init.chmod(0o755)
            def call(args,ok=True,env=None):
                p=subprocess.run(args,capture_output=True,timeout=10,env=env);self.assertEqual(p.returncode==0,ok,(args,p.returncode,p.stderr[-250:]));return p
            scratch=root/'tmp';(scratch/'.uci').mkdir(parents=True)
            owned=[root/'etc/.homegate-r217-before-r218',scratch/('homegate-web-'+'a'*32),scratch/('homegate-luci-'+'b'*32),scratch/'homegate-update-check',run.with_name('homegate-audit'),run.with_name('homegate-proxy-body')]
            for path in owned:
                path.mkdir(mode=0o700);(path/'fixture').write_text('private state')
            for path in (config/'.homegate-projection.103',config/'homegate.opkg',config/'homegate-opkg',scratch/'.uci/homegate'):
                path.write_text('private settings');path.chmod(0o600);owned.append(path)
            foreign_checkpoint=root/'etc/.homegate-r217-before-r218-copy';foreign_checkpoint.mkdir(mode=0o700)
            (foreign_checkpoint/'keep').write_text('keep')
            checkpoint_link=root/'etc/.homegate-r310-before-r311';checkpoint_link.symlink_to(foreign_checkpoint)
            if boot:call([str(init),'enable'])
            call([str(hook),'prerm','upgrade'],env={**os.environ,'PKG_UPGRADE':'1'})
            call([str(postrm),'upgrade']);self.assertTrue(all(path.exists() for path in owned))
            self.assertFalse(source.exists());self.assertEqual((data/'package-config').stat().st_ino,inode)
            source.write_bytes(factory);source.chmod(0o600);call([str(hook),'postinst'])
            self.assertEqual(update_log.read_text().splitlines(),['stop','enable','start'])
            self.assertEqual(source.stat().st_ino,inode);self.assertEqual(source.read_bytes(),b'PRIVATE_CONFIG_SENTINEL\n')
            call([str(init),'enable']);call([str(init),'start'])
            self.assertEqual((root/'etc/rc.d/S95homegate').is_symlink(),bool(boot));self.assertEqual(state.read_text(),str(running));self.assertEqual(keep.read_bytes(),b'PRIVATE_DATA_SENTINEL')
            if index==3:
                call(['/usr/sbin/ash','-c','"$1" prerm remove; code=$?; exit "$code"','--force-reinstall',str(hook)])
                self.assertEqual((data/'package-state').read_text().splitlines()[1],'reinstall')
                call([str(postrm),'remove']);self.assertTrue(keep.exists())
                source.write_bytes(factory);source.chmod(0o600);call([str(hook),'postinst']);call([str(init),'enable']);call([str(init),'start'])
                self.assertEqual(source.stat().st_ino,inode);self.assertEqual(state.read_text(),'1')
            (root/'info/homegate.control').write_text('legacy')
            call([str(hook),'preinst'],ok=False);self.assertTrue(keep.exists());(root/'info/homegate.control').unlink()
            transition=root/'transition';transition.mkdir(mode=0o700);protected=transition/'source.config';protected.write_bytes(b'RETAINED_PRIVATE_SOURCE');protected.chmod(0o600)
            call([str(hook),'prerm','remove'],ok=False);self.assertTrue(keep.exists());self.assertEqual(protected.read_bytes(),b'RETAINED_PRIVATE_SOURCE');protected.unlink()
            retained=transition/'old-hook';retained.write_text('RETAINED_OLD_HOOK');retained.chmod(0o600)
            # Unknown stop cannot authorize postrm to delete data.
            blocked.touch();state.write_text('1');call([str(hook),'prerm','remove'],ok=False)
            call([str(postrm),'remove'],ok=False);self.assertTrue(keep.exists());blocked.unlink()
            # Even if the external stop blocker has cleared, no completed
            # package transaction authorizes stop/disable or procd deletion.
            link=root/'etc/rc.d/S95homegate';before_link=link.is_symlink()
            call([str(init),'disable'],ok=False);call([str(init),'stop'],ok=False)
            before_procd=(root/'procd-log').read_bytes()
            call([str(init),'package_stopped'],ok=False)
            self.assertEqual((root/'procd-log').read_bytes(),before_procd)
            self.assertEqual(link.is_symlink(),before_link);self.assertEqual(state.read_text(),'1')
            foreign=root/'foreign-lease';foreign.write_text('KEEP');foreign.chmod(0o600)
            call(['/usr/sbin/ash','-c','exec 9>>"$1"; flock -n 9; "$2" disable','sdk-default',str(foreign),str(init)],ok=False);self.assertEqual(foreign.read_text(),'KEEP')
            self.assertFalse(cleanup_log.exists())
            cleanup_blocked.touch()
            call([str(hook),'prerm','remove'],ok=False)
            call([str(postrm),'remove'],ok=False)
            self.assertTrue(source.is_file() and keep.is_file())
            cleanup_blocked.unlink()
            call([str(hook),'prerm','remove']);call([str(postrm),'remove']);self.assertFalse(data.exists());self.assertFalse(source.exists());self.assertFalse(transition.exists())
            self.assertEqual(cleanup_log.read_text(),'cleanupcleanup')
            self.assertEqual(update_log.read_text().splitlines()[-2:],['stop','disable'])
            self.assertFalse(any(path.exists() for path in owned));self.assertTrue(checkpoint_link.is_symlink());self.assertEqual((foreign_checkpoint/'keep').read_text(),'keep')
        self.verify_unchanged()

    def web_request(self,route,form=None,write=False):
        p=Path('/tmp/native-web-request');p.write_text(json.dumps({'route':route,'form':form or {},'write':write}));p.chmod(0o600)
        try:
            result=self.cli('web-submit' if write else 'web-read',str(p))
            if INSTALLED:print('PACKAGE_ROUTE:'+json.dumps({'route':route,'write':write,'ok':result.get('ok'),'fields':sorted(result)}),flush=True)
            return result
        finally:p.unlink()
    def save_public_rows(self,*rows):
        form={'mode':'save','public_service_count':str(len(rows))}
        for i,row in enumerate(rows,1):
            form.update({f'public_service_{i}_{key}':value for key,value in row.items()})
        job=self.web_request('public_apply',form,True)['job']
        result=self.web_wait(job,seconds=35)
        self.assertTrue(result['ok'],result)
    def maintenance_job(self,route,session,**fields):
        sid,token=session
        code,_,body=self.exchange(
            path=BASE+'/'+route,verb='POST',
            headers={'Cookie':'sysauth='+sid,'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},
            raw=urlencode({'token':token,**fields}).encode())
        self.assertEqual(code,200,body[:300])
        submitted=json.loads(body)
        self.assertTrue(submitted['ok'] and submitted['pending'],submitted)
        result=self.web_wait(submitted['job'],seconds=35)
        self.assertTrue(result['ok'],result)
        return result
    def update_url_fields(self,value,**fields):
        page=self.web_request('maintenance')['data']
        return dict({'mode':'apply','plugin_update_url':value,'plugin_update_url_base':page['plugin_update_url'],
                     'log_level':page['main'].get('log_level','info'),
                     'log_max_lines':page['main'].get('log_max_lines','1024')},**fields)
    def web_wait(self,job,ack=True,seconds=18):
        start=time.monotonic()
        while time.monotonic()-start<seconds:
            d=self.cli('web-job-status',job)
            if not d['pending']:
                result=d['result']
                if ack and not result.get('uncertain'):self.cli('web-job-ack',job)
                return result
            time.sleep(.1)
        processes=[]
        for p in Path('/proc').glob('[0-9]*/stat'):
            try:
                raw=p.read_text();fields=raw.rsplit(') ',1)[1].split();fds=[]
                for fd in (p.parent/'fd').iterdir():
                    try:
                        target=os.readlink(fd)
                        if target.startswith('/var/run/homegate/') or target.endswith('/.supervisor.lock'):fds.append((fd.name,target))
                    except OSError:pass
                command=(p.parent/'cmdline').read_bytes().split(b'\0')[:2];processes.append((p.parent.name,fields[:4],(p.parent/'wchan').read_text(),command,fds))
            except OSError:pass
        reports={}
        for action in ['service-admission','lifecycle-status','config-status','status']:
            p=subprocess.run(['/usr/bin/homegate',action],capture_output=True,timeout=5);raw=p.stdout[:3000].decode(errors='replace');reports[action]=(p.returncode,raw if 'SECRET_SENTINEL' not in raw else '[redacted]')
        for name in ['procd-api','procd-daemon-output']:
            if (STATE/name).exists():reports[name]=(STATE/name).read_text()[:3000]
        self.fail('Web task did not settle: '+str({'status':d,'processes':processes,'reports':reports,'store_files':[str(p.relative_to('/etc/homegate/transactions')) for p in Path('/etc/homegate/transactions').iterdir()]}))
    def test_web_forms(self):
        s=self.configured()
        for route in ['overview','public','wol','maintenance']:
            d=self.web_request(route);self.assertIn('template',d,(route,d));self.assertNotIn('SECRET_SENTINEL',json.dumps(d))
        for route,destination in [('basic','overview'),('settings/basic','overview'),('settings/public','public'),('settings/wol','wol')]:
            self.assertEqual(self.web_request(route)['redirect'],BASE+'/'+destination)
        for route in ['api/status','api/version','api/network','api/ddns','api/certs','api/proxy','api/firewall','api/wol','api/logs','api/log_events','api/access_recent','api/dns_zones','domain','web']:
            d=self.web_request(route);self.assertTrue(d['ok'],(route,d));self.assertTrue('body' in d or 'redirect' in d,(route,d))
        store=Path('/etc/homegate/transactions')
        original=self.seed_unpublished_generation(63)
        d=self.web_request('basic_apply',{'mode':'save','ddns_interval':'420','https_port':'444','proxy_https_port':'10444','auto_firewall':'1'},True)
        result=self.web_wait(d['job']);self.assertTrue(result['ok'],result);self.assertIn('notice=',result['redirect'])
        status=self.cli('config-status');self.assertEqual(status['revision'],65);self.assertEqual(status['history_capacity'],96)
        self.assertEqual(status['history_remaining'],96-len(list(store.glob('gen-*'))))
        credentials='credentials/cloudflare.dns_a.secret'
        self.assertEqual((store/'gen-65'/credentials).read_bytes(),(original/credentials).read_bytes())
        self.assertIn('network',self.cli('network-resolve'))
        self.assertTrue(self.cli('dns-provider-status','dns_a')['credentials_valid'])
        self.assertTrue(self.cli('cert-status')['ok'])
        self.assertIn("option ddns_interval '420'",Path('/etc/config/homegate').read_text())
        self.assertEqual(self.web_request('overview')['data']['main']['ddns_interval'],'420')
        wol_form={'wol_interface':'br-lan','wol_host_count':'1','wol_host_name_1':'Test desktop','wol_host_mac_1':'02:11:22:33:44:55'}
        lock=Path('/var/run/homegate/frontend.lock')
        config=Path('/etc/config/homegate')
        before=config.read_bytes()
        lock.chmod(0o644)
        d=self.web_request('wol_apply',wol_form,True)
        self.assertFalse(self.web_wait(d['job'])['ok'])
        self.assertEqual(lock.stat().st_mode & 0o777,0o644)
        self.assertEqual(config.read_bytes(),before)
        self.assertEqual((store/'current').read_text().strip(),'65')
        lock.unlink()
        self.assertEqual(self.cli('config-status',ok=False)['error'],'Unsafe shared writer lock')
        self.assertIn('template',self.web_request('wol'))
        self.assertFalse(lock.exists())
        d=self.web_request('wol_apply',wol_form,True)
        result=self.web_wait(d['job']);self.assertTrue(result['ok'],result)
        self.assertEqual(lock.stat().st_mode & 0o777,0o600)
        status=self.cli('config-status');self.assertEqual(status['revision'],67);self.assertFalse(status['service_enabled'])
        self.assertEqual((store/'gen-67'/credentials).read_bytes(),(original/credentials).read_bytes())
        hosts=self.web_request('wol')['data']['hosts'];self.assertEqual(len(hosts),1);self.assertEqual(hosts[0]['mac'],'02:11:22:33:44:55')
        before=Path('/etc/config/homegate').read_bytes()
        duplicate={**wol_form,'wol_host_count':'2','wol_host_id_1':hosts[0]['id'],
                   'wol_host_name_2':'Duplicate desktop','wol_host_mac_2':'02-11-22-33-44-55'}
        for mode in ('save','apply'):
            d=self.web_request('wol_apply',{**duplicate,'mode':mode},True);result=self.web_wait(d['job'])
            self.assertFalse(result['ok']);self.assertFalse(result.get('configuration_saved'))
            self.assertEqual(result['error'],'MAC 地址不能重复。请删除重复的主机条目后再保存。')
            self.assertEqual(result['failure_stage'],'wol-duplicate-mac')
            self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
            self.assertEqual(self.cli('config-status')['revision'],67)
        rename={**wol_form,'wol_host_id_1':hosts[0]['id'],'wol_host_name_1':'Renamed desktop','mode':'save'}
        d=self.web_request('wol_apply',{**rename,'wol_host_mac_1':'02:11:22:33:44:56'},True)
        result=self.web_wait(d['job']);self.assertFalse(result['ok']);self.assertFalse(result.get('configuration_saved'))
        self.assertEqual(result['error'],'已有主机的 MAC 地址不能修改。要更换地址，请删除该条目后重新添加。')
        self.assertEqual(result['failure_stage'],'wol-fixed-mac')
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        self.assertEqual(self.cli('config-status')['revision'],67)
        d=self.web_request('wol_apply',rename,True);result=self.web_wait(d['job']);self.assertTrue(result['ok'],result)
        wol_page=self.web_request('wol')['data']
        renamed=wol_page['hosts'][0]
        self.assertEqual((renamed['id'],renamed['name'],renamed['mac']),(hosts[0]['id'],'Renamed desktop','02:11:22:33:44:55'))
        self.assertEqual(wol_page['wol_pending_add'],renamed['id'])
        extra={**rename,'wol_host_count':'2','wol_host_name_2':'Second desktop','wol_host_mac_2':'02:11:22:33:44:56'}
        denied=self.web_wait(self.web_request('wol_apply',extra,True)['job'])
        self.assertEqual(denied['failure_stage'],'wol-pending-add')
        applied=self.web_wait(self.web_request('wol_apply',{**rename,'mode':'apply'},True)['job'])
        self.assertTrue(applied['ok'],applied)
        self.assertNotIn('wol_pending_add',self.web_request('wol')['data'])
        two={**extra,'wol_host_count':'3','wol_host_name_3':'Third desktop','wol_host_mac_3':'02:11:22:33:44:57'}
        denied=self.web_wait(self.web_request('wol_apply',two,True)['job'])
        self.assertEqual(denied['failure_stage'],'wol-pending-add')
        self.assertEqual(len(self.web_request('wol')['data']['hosts']),1)
        logger=['ash','/usr/libexec/homegate/native-log.sh','package-upgrade']
        for phase,stage in [('begin','none'),('verified','none'),('verified','none'),('failed','install')]:
            subprocess.run([*logger,phase,'1.3.0-r242','1.3.0-r243',stage],check=True,timeout=5)
        bad=subprocess.run([*logger,'verified','1.3.0-r242','invalid-target','none'],timeout=5)
        self.assertEqual(bad.returncode,2)
        log='\n'.join(event['raw'] for event in self.cli('log-events')['events'])
        self.assertIn('保存网络唤醒设置，操作失败，MAC 地址不能重复。',log)
        self.assertIn('保存网络唤醒设置，操作失败，已有主机的 MAC 地址不能修改。',log)
        self.assertIn('HomeGate 版本升级 1.3.0-r242 → 1.3.0-r243，开始',log)
        self.assertEqual(log.count('HomeGate 版本升级 1.3.0-r242 → 1.3.0-r243，成功'),1)
        self.assertIn('[ERROR] HomeGate 版本升级 1.3.0-r242 → 1.3.0-r243，失败，软件包安装未完成',log)
        before=Path('/etc/config/homegate').read_bytes()
        d=self.web_request('basic_apply',{'https_port':'99999'},True);result=self.web_wait(d['job']);self.assertFalse(result['ok']);self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        d=self.web_request('config_export',{},True);result=self.web_wait(d['job']);self.assertTrue(result['ok'],result);self.assertIn('# secrets: omitted',result['body']);self.assertNotIn('SECRET_SENTINEL',result['body'])
        d=self.web_request('basic_apply',{'mode':'apply','enabled':'1'},True);result=self.web_wait(d['job'],seconds=25);self.assertTrue(result['ok'],result);self.assertTrue(result['runtime_applied'])
        self.assertEqual(self.web_request('overview')['data']['main']['enabled'],'1');self.assertTrue(self.cli('status')['service']['running'])
        (STATE/'provider-calls').unlink(missing_ok=True)
        self.verify_unchanged()
    def test_web_online_update(self):
        import io
        import tarfile
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from threading import Thread
        from project import identity
        sid,token=self.configured()
        version=identity()
        current=version['normalized']
        revision=int(version['release'])+7
        target=f"{version['version']}-r{revision}"
        preceding=f"{version['version']}-r{revision-1}"
        arch='aarch64_cortex-a53'
        name=f'homegate-r{revision}-offline-three'
        package_names=[f'{package}_{target}_{arch if package=="homegate-core" else "all"}.ipk'
                       for package in ('homegate-core','luci-app-homegate','luci-i18n-homegate-zh-cn')]
        sha=lambda data:hashlib.sha256(data).hexdigest()
        source=Path('/etc/config/homegate')
        before=source.read_bytes()
        sha_before=self.cli('config-status')['revision']
        installed_path=STATE/'libexec/homegate/RELEASE'
        original_release=installed_path.read_bytes()
        begin=STATE/'update-installer-started'
        stop=STATE/'update-installer-fail'
        installer=('#!/bin/sh\nset -eu\ncd "$(dirname "$0")"\nsha256sum -c SHA256SUMS\n'
                   'ash /usr/libexec/homegate/native-web.sh purge - >/dev/null\n'
                   f'touch "{begin}"\nif [ -e "{stop}" ];then printf "homegate_offline_failed=package_install\\n";exit 7;fi\n'
                   f'printf "%s\\n" "{revision}" > "{installed_path}"\n'
                   'printf "homegate_offline_verified=true\\n"\n').encode()
        files={p:('package '+p).encode() for p in package_names}
        files[package_names[0]]+=bytes(2*1024*1024)
        inventory={'version':target,'minimum_version':current,'architecture':arch,'sha256':{p:sha(files[p]) for p in package_names}}
        files.update({'install.sh':installer,'upgrade-log.sh':b'# fixture\n',
                      'SOURCE.json':json.dumps(inventory).encode(),'installed-SHA256SUMS':b'# fixture\n'})
        files['SHA256SUMS']=''.join(f'{sha(body)}  {p}\n' for p,body in files.items()).encode()
        raw=io.BytesIO()
        with tarfile.open(fileobj=raw,mode='w',format=tarfile.USTAR_FORMAT) as archive:
            for filename,body in files.items():
                member=tarfile.TarInfo(name+'/'+filename);member.size=len(body)
                archive.addfile(member,io.BytesIO(body))
        bundle=raw.getvalue()
        release={'from_version':preceding,'version':target,'architecture':arch,
                 'artifact':name+'.tar','sha256':sha(bundle),'size':len(bundle)}
        manifest=json.dumps({**release,'minimum_version':current}).encode()
        key=STATE/'update-test.key'
        pub=STATE/'libexec/homegate/update-public.pem'
        subprocess.run(['/usr/bin/openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],
                       capture_output=True,check=True,timeout=10)
        def sign(body):
            return subprocess.check_output(['/usr/bin/openssl','dgst','-sha256','-sign',str(key)],input=body,timeout=5)
        signature=sign(manifest)
        opkg=STATE/'tools/opkg'
        opkg.write_text('#!/bin/sh\ncase "$*" in\n "status homegate-core") printf "Package: homegate-core\\nArchitecture: '+arch+'\\n";;\n print-architecture) printf "arch '+arch+' 10\\n";;\n *) exit 2;;\nesac\n')
        opkg.chmod(0o755)

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.server.requests.append(self.path)
                payload=self.server.assets.get(self.path)
                if payload is None:self.send_error(404);return
                self.send_response(200);self.send_header('Content-Length',str(len(payload)));self.end_headers()
                self.wfile.write(payload)
            def log_message(self,*args):
                pass

        def fetch(route):
            code,_,body=self.cgi(BASE+'/'+route,cookie=sid)
            self.assertEqual(code,200,body[:280])
            return json.loads(body)

        def post(route, fields):
            code,_,body=self.cgi(BASE+'/'+route,cookie=sid,verb='POST',fields={'token':token,**fields})
            self.assertEqual(code,200,body[:280])
            import re
            return re.search(rb"var id='([0-9a-f]{32})'",body).group(1).decode()

        def submit(offer, offline=False):
            fields={'update_target':target,'update_offer':offer}
            if offline: fields['update_mode']='offline'
            return post('update_confirm',fields)

        def upload(payload, csrf=token):
            boundary='homegate-fixture-boundary'
            split=b'--'+boundary.encode()
            body=(split+b'\r\nContent-Disposition: form-data; name="token"\r\n\r\n'+csrf.encode()+b'\r\n'+
                split+b'\r\nContent-Disposition: form-data; name="archive_size"\r\n\r\n'+str(len(payload)).encode()+b'\r\n'+
                split+b'\r\nContent-Disposition: form-data; name="archive"; filename="offline.tar"\r\n'+
                b'Content-Type: application/octet-stream\r\n\r\n'+payload+b'\r\n'+split+b'--\r\n')
            return self.exchange(path=BASE+'/update_upload',verb='POST',raw=body,
                headers={'Cookie':'sysauth='+sid,'Content-Type':'multipart/form-data; boundary='+boundary})

        def offline_bundle(sig, content):
            output=io.BytesIO()
            with tarfile.open(fileobj=output,mode='w',format=tarfile.USTAR_FORMAT) as archive:
                for filename,body in (('manifest.json',manifest),('manifest.sig',sig),(name+'.tar',content)):
                    member=tarfile.TarInfo(filename);member.size=len(body)
                    archive.addfile(member,io.BytesIO(body))
            return output.getvalue()

        def finished(job):
            for _ in range(35):
                result=fetch('api/update_result')
                if result.get('job')==job and result['state'] in ('success','failed','recovery'):return result
                time.sleep(.1)
            self.fail(result)

        with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
            http='http://127.0.0.1:'+str(server.server_port)
            paths=['manifest.json','manifest.sig',name+'.tar']
            server.requests=[]
            server.assets={'/latest':json.dumps(dict(tag_name='v'+target,draft=False,prerelease=False,body='Test release',
                assets=[{'name':p,'browser_download_url':http+'/'+p} for p in paths])).encode(),
                '/manifest.json':manifest,'/manifest.sig':signature,'/'+name+'.tar':bundle}
            fixture=STATE/'curl-fixture'
            fixture.write_text('''#!/usr/bin/python3
import json,os,sys
args=sys.argv[1:]
i=args.index('--config')
url=json.loads(sys.stdin.read().split('=',1)[1])
assert url.startswith('''+repr(http+'/')+''')
args[i:i+2]=['--url',url]
os.execv('/fixture-host-bin/curl',['curl',*args])
''')
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                saved=self.maintenance_job('maintenance_apply',(sid,token),**self.update_url_fields(http+'/latest'))
                self.assertTrue(saved['ok'],saved)
                self.assertEqual(fetch('api/overview_update')['state'],'scheduled')
                self.run_update_schedule(23)
                metadata=fetch('api/overview_update')
                self.assertEqual(metadata['install_blocked'],'trust')
                self.assertNotIn('offer',metadata)
                subprocess.run(['/usr/bin/openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,timeout=5)
                pub.chmod(0o644)
                self.assertEqual(server.requests,['/latest'])
                legacy=json.dumps(release).encode()
                server.assets['/manifest.json'],server.assets['/manifest.sig']=legacy,sign(legacy)
                self.run_update_schedule(24)
                legacy_result=fetch('api/overview_update')
                self.assertEqual(legacy_result.get('minimum_version'),preceding)
                self.assertEqual(legacy_result.get('install_blocked'),'version')
                self.assertNotIn('offer',legacy_result)
                server.assets['/manifest.json'],server.assets['/manifest.sig']=manifest,signature
                self.run_update_schedule(25)
                installed_path.write_text(str(int(version['release'])-1)+'\n')
                too_old=fetch('api/overview_update')
                self.assertEqual(too_old.get('minimum_version'),current)
                self.assertEqual(too_old.get('install_blocked'),'version')
                self.assertNotIn('offer',too_old)
                installed_path.write_bytes(original_release)
                day=Path('/etc/homegate/update-check-day').read_bytes()
                self.assertNotEqual(self.cgi(BASE+'/update_check',cookie=sid,verb='POST')[0],200)
                self.assertEqual(self.web_wait(post('update_check',{}))['update_check']['state'],'available')
                self.assertEqual(Path('/etc/homegate/update-check-day').read_bytes(),day)
                offer=fetch('api/overview_update')['offer']
                self.assertEqual(fetch('api/update_result')['state'],'idle')
                self.assertFalse(begin.exists())
                self.assertNotIn('/'+name+'.tar',server.requests)
                self.assertNotEqual(self.cgi(BASE+'/update_confirm',cookie=sid,verb='POST',
                                            fields={'update_offer':offer,'update_target':target})[0],200)
                stale=self.web_wait(submit('0'*32))
                self.assertEqual(stale['update_reason'],'offer')
                self.assertFalse(begin.exists())
                server.assets['/manifest.sig']=bytes([signature[0]^1])+signature[1:]
                rejected=finished(submit(offer))
                self.assertEqual((rejected['state'],rejected['reason']),('failed','signature'),rejected)
                self.assertNotIn('/'+name+'.tar',server.requests)
                changed=json.dumps({**release,'minimum_version':current,'sha256':'0'*64}).encode()
                server.assets['/manifest.json'],server.assets['/manifest.sig']=changed,sign(changed)
                rejected=finished(submit(offer))
                self.assertEqual((rejected['state'],rejected['reason']),('failed','offer'),rejected)
                self.assertNotIn('/'+name+'.tar',server.requests)
                server.assets['/manifest.json']=manifest
                server.assets['/manifest.sig']=signature
                server.assets['/'+name+'.tar']=b'X'+bundle[1:]
                rejected=finished(submit(offer))
                self.assertEqual((rejected['state'],rejected['reason']),('failed','checksum'),rejected)
                self.assertFalse(begin.exists())
                server.assets['/'+name+'.tar']=bundle
                applied=finished(submit(offer))
                self.assertEqual((applied['state'],applied['target']),('success',target),applied)
                self.assertTrue(begin.is_file())
                self.assertEqual(installed_path.read_text().strip(),str(revision))
                self.assertEqual(fetch('api/overview_update')['state'],'latest')
                self.assertEqual(source.read_bytes(),before)
                self.assertEqual(self.cli('config-status')['revision'],sha_before)
                # Reuse the isolated baseline to verify authenticated offline staging.
                installed_path.write_bytes(original_release)
                begin.unlink()
                requests=list(server.requests)
                signed_offline=offline_bundle(signature,bundle)
                self.assertNotEqual(upload(signed_offline,'invalid')[0],200)
                bad_signature=offline_bundle(bytes([signature[0]^1])+signature[1:],bundle)
                code,_,body=upload(bad_signature)
                self.assertEqual((code,json.loads(body).get('update_reason')),(503,'signature'),body)
                code,_,body=upload(offline_bundle(signature,b'X'+bundle[1:]))
                self.assertEqual((code,json.loads(body).get('update_reason')),(503,'checksum'),body)
                code,_,body=upload(signed_offline)
                self.assertEqual(code,200,body[:280])
                staged=json.loads(body)
                self.assertEqual((staged['current'],staged['latest']),(current,target))
                self.assertEqual(fetch('api/update_result')['state'],'idle')
                self.assertFalse(begin.exists())
                self.assertEqual(self.web_wait(submit('0'*32,offline=True))['update_reason'],'offer')
                applied=finished(submit(staged['offer'],offline=True))
                self.assertEqual((applied['state'],applied['target']),('success',target),applied)
                self.assertEqual(server.requests,requests)
                self.assertTrue(begin.is_file())
                self.assertEqual(self.cli('config-status')['revision'],sha_before)
                # Model the same upgrade in a separate recovery case.
                installed_path.write_bytes(original_release)
                self.assertEqual(fetch('api/update_result')['state'], 'idle')
                stop.touch()
                failure=finished(submit(offer))
                self.assertEqual((failure['state'],failure['reason']),('recovery','package_install'),failure)
                code, _, overview = self.cgi(BASE+'/overview', cookie=sid)
                self.assertEqual(code, 200)
                self.assertIn((BASE+'/maintenance#hg-package-recovery').encode(), overview)
                code, _, maintenance = self.cgi(BASE+'/maintenance', cookie=sid)
                self.assertEqual(code, 200)
                self.assertIn(b'id="hg-package-recovery"', maintenance)
                self.assertIn(target.encode(), maintenance)
                self.assertNotIn(b'id="hg-recover-application"', maintenance)
                refused=self.web_wait(submit(offer))
                self.assertEqual(refused['update_reason'],'recovery')
                self.assertEqual(installed_path.read_bytes(),original_release)
                installed_path.write_text(str(revision)+'\n')
                self.assertEqual(fetch('api/update_result')['state'],'recovery')
                checkpoint=STATE/'etc'/f".homegate-r{version['release']}-before-r{revision}"
                checkpoint.mkdir(mode=0o700)
                (checkpoint/'upgrade-log-verified').touch(mode=0o600)
                self.assertEqual(fetch('api/update_result')['state'],'success')
                code, _, maintenance = self.cgi(BASE+'/maintenance', cookie=sid)
                self.assertEqual(code, 200)
                self.assertNotIn(b'id="hg-package-recovery"', maintenance)
            finally:
                installed_path.write_bytes(original_release)
                pub.unlink(missing_ok=True)
                server.shutdown();thread.join(timeout=5)
        self.verify_unchanged()

    def test_web_http(self):
        s=self.configured();sid,token=s
        routes={'api/overview_status':{'ok':True,'service':{'running':False},'coordinator':{'state':'stopped'}},
                'api/overview_ipv6':{'ok':True,'public_ipv6':'2001:db8::2'}}
        # These observations stay available while a configuration writer holds
        # the business lock. The endpoints retain the LuCI login requirement.
        import fcntl
        with Path('/var/run/homegate/frontend.lock').open('rb') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            for route,expected in routes.items():
                url=BASE+'/'+route
                self.assertIn(self.cgi(url)[0],(302,403))
                start=time.monotonic()
                code,_,body=self.cgi(url,cookie=sid)
                self.assertEqual(code,200)
                self.assertEqual(json.loads(body),expected)
                print('OVERVIEW_TIMING:'+json.dumps({'route':route,'seconds':round(time.monotonic()-start,3)}),flush=True)
        ip=STATE/'tools/ip'
        ubus=STATE/'tools/ubus'
        old_ip,old_ubus=ip.read_text(),ubus.read_text()
        try:
            ip.write_text('#!/bin/sh\nexit 1\n')
            ubus.write_text('''#!/bin/sh
[ "$*" = '-t 2 call network.interface.wan6 status' ] || exit 1
cat /teststate/overview-wan6.json
''')
            wan6=STATE/'overview-wan6.json'
            data={'up':True,'ipv6-address':[{'address':'fd00::2'},{'address':'2001:db8::4','preferred':0},{'address':'2001:db8::5','preferred':60}]}
            wan6.write_text(json.dumps(data))
            code,_,body=self.cgi(BASE+'/api/overview_ipv6',cookie=sid)
            self.assertEqual((code,json.loads(body)),(200,{'ok':True,'public_ipv6':'2001:db8::5'}))
            data.update(up=False)
            wan6.write_text(json.dumps(data))
            code,_,body=self.cgi(BASE+'/api/overview_ipv6',cookie=sid)
            self.assertEqual((code,json.loads(body)),(200,{'ok':True}))
        finally:
            ip.write_text(old_ip)
            ubus.write_text(old_ubus)
        code,headers,_=self.cgi(BASE+'/configuration',cookie=sid)
        self.assertEqual(code,302);self.assertTrue(headers['location'].endswith(BASE+'/maintenance'),headers)
        code,_,body=self.cgi(BASE+'/api/management_domains',cookie=sid)
        self.assertEqual(code,200)
        self.assertTrue(json.loads(body)['ok'])
        self.assertFalse(json.loads(body)['domains'])
        for route in ['overview','public','wol','maintenance']:
            code,_,body=self.cgi(BASE+'/'+route,cookie=sid);self.assertEqual(code,200,(route,body[:300]));self.assertNotIn(b'SECRET_SENTINEL',body)
            self.assertIn(b'<form',body,(route,body[:200]))
            self.assertIn(b'/homegate/native-operations.js',body)
            self.assertNotIn(b'hg-recover-application',body)
            if route=='overview':
                self.assertIn(b'id="homegate-basic-form"',body)
                self.assertIn(b'id="hg_service"',body)
            self.assertNotIn(b'Internal Server Error',body)
            import re
            scripts=[v.decode().replace(token,'0'*32) for v in re.findall(rb'<script\b[^>]*>(.*?)</script>',body,re.S)]
            print('NATIVE_WEB_SCRIPTS:'+json.dumps({'route':route,'scripts':scripts}),flush=True)
        code,_,_=self.cgi(BASE+'/basic_apply',cookie=sid);self.assertNotEqual(code,200)
        code,_,_=self.cgi(BASE+'/basic_apply',cookie=sid,verb='POST',fields={'https_port':'444'});self.assertNotEqual(code,200)
        code,_,body=self.cgi(BASE+'/basic_apply',cookie=sid,verb='POST',fields={'token':token,'mode':'save','https_port':'445'})
        self.assertEqual(code,200,body[:400]);self.assertIn('请求已受理'.encode(),body)
        print('NATIVE_WEB_SCRIPTS:'+json.dumps({'route':'pending','scripts':[v.decode().replace(token,'0'*32) for v in re.findall(rb'<script\b[^>]*>(.*?)</script>',body,re.S)]}),flush=True)
        import re
        job=re.search(rb"var id='([0-9a-f]{32})'",body).group(1).decode();result=self.web_wait(job,ack=False);self.assertTrue(result['ok'],result)
        print('NATIVE_WEB_RESULT:'+json.dumps(result),flush=True)
        code,_,body=self.cgi(BASE+'/compat_job/'+job,cookie=sid);self.assertEqual(code,200);self.assertFalse(json.loads(body)['pending'])
        code,_,_=self.cgi(BASE+'/compat_ack/'+job,cookie=sid,verb='POST',fields={'token':token});self.assertEqual(code,200)
        source=Path('/etc/config/homegate');before=source.read_bytes()
        exported=self.maintenance_job('config_export',s)
        self.assertEqual(exported['headers']['Content-Disposition'],'attachment; filename="homegate-config-backup.conf"')
        self.assertIn('# secrets: omitted',exported['body'])
        self.assertNotIn('SECRET_SENTINEL',exported['body'])
        candidate=exported['body'].replace('DNS account','Imported through maintenance')
        self.assertNotEqual(candidate,exported['body'])
        preview=json.loads(self.maintenance_job('config_import',s,config_payload=candidate,mode='check')['body'])
        self.assertTrue(preview['ok'] and preview['can_commit'],preview)
        self.assertTrue(preview['changes'])
        self.assertEqual(source.read_bytes(),before)
        rejected=json.loads(self.maintenance_job('config_import',s,config_payload=candidate,mode='restore',
                             confirmation='invalid')['body'])
        self.assertFalse(rejected['ok'])
        self.assertEqual(source.read_bytes(),before)
        restored=json.loads(self.maintenance_job('config_import',s,config_payload=candidate,mode='restore',
                             confirmation=preview['confirmation'])['body'])
        self.assertTrue(restored['ok'] and restored['restored'],restored)
        self.assertFalse(restored['services_enabled'])
        self.assertIn(b'Imported through maintenance',source.read_bytes())
        self.assertNotIn(b'SECRET_SENTINEL',source.read_bytes())
        store=Path('/etc/homegate/transactions')
        generation=store/('gen-'+(store/'current').read_text().strip())
        self.assertEqual((generation/'credentials/cloudflare.dns_a.secret').read_bytes(),b'SECRET_SENTINEL')
        self.assertFalse(self.cli('status')['service']['running'])
        before=source.read_bytes()
        # A damaged historical manifest must not affect page reads. A write
        # still performs the original full history check before publishing.
        pointer=(store/'current').read_bytes()
        old=store/'gen-1'/'manifest';raw=old.read_bytes();old.write_bytes(b'bad checksum\n')
        try:
            code,_,body=self.cgi(BASE+'/overview',cookie=sid)
            self.assertEqual(code,200,body[:300]);self.assertIn(b'hg_service',body)
            rejected=self.web_request('basic_apply',{'mode':'save','https_port':'446'},True)
            self.assertFalse(self.web_wait(rejected['job'])['ok'])
            self.assertEqual((store/'current').read_bytes(),pointer)
            self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        finally:
            old.write_bytes(raw)
        # Interrupt an import submitted by the maintenance form after rename.
        # Use the recovery form rendered by the same page to roll it back.
        candidate=source.read_text().replace('Imported through maintenance','Interrupted maintenance import')
        preview=json.loads(self.maintenance_job('config_import',s,config_payload=candidate,mode='check')['body'])
        self.assertTrue(preview['ok'],preview)
        sync=STATE/'tools/fsync'
        sync.unlink()
        sync.write_text("""#!/usr/sbin/ash
case "$1:$2" in /etc/config/homegate:/etc/config) exit 1;; esac
exec /usr/sbin/busybox fsync "$@"
""")
        sync.chmod(0o755)
        try:
            report=json.loads(self.maintenance_job('config_import',s,config_payload=candidate,mode='restore',
                              confirmation=preview['confirmation'])['body'])
            self.assertFalse(report['ok'])
            self.assertIn(b'Interrupted maintenance import',source.read_bytes())
            self.assertTrue((store/'application').is_file())
        finally:
            sync.unlink()
            sync.symlink_to('busybox')
        code,_,body=self.cgi(BASE+'/maintenance',cookie=sid)
        self.assertEqual(code,200,body[:300])
        form=re.search(rb'<form[^>]+id="hg-recover-application"[^>]+action="([^"]+)"[^>]*>(.*?)</form>',body,re.S)
        self.assertIsNotNone(form)
        recovery_fields={key.decode():value.decode() for key,value in re.findall(rb'name="([^"]+)" value="([^"]*)"',form[2])}
        self.assertEqual(recovery_fields,{'token':token,'consent':'1'})
        code,_,body=self.cgi(form[1].decode(),cookie=sid,verb='POST',fields=recovery_fields)
        self.assertEqual(code,200,body[:300])
        self.assertTrue(json.loads(body)['ok'])
        self.assertEqual(source.read_bytes(),before)
        self.assertEqual((store/'current').read_bytes(),pointer)
        self.assertEqual((generation/'credentials/cloudflare.dns_a.secret').read_bytes(),b'SECRET_SENTINEL')
        self.assertFalse((store/'application').exists())
        self.assertFalse(self.cli('status')['service']['running'])
        code,_,body=self.cgi(BASE+'/maintenance',cookie=sid)
        self.assertEqual(code,200,body[:300])
        self.assertNotIn(b'id="hg-recover-application"',body)
        self.verify_unchanged()
    def test_web_security(self):
        self.configured();p=Path('/tmp/web-invalid');before=Path('/etc/config/homegate').read_bytes()
        for raw in ['{"route":"basic","route":"overview","form":{}}','{"route":"basic","form":[]}','{"route":"basic","form":{}} {}','{"route":"basic","form":{"x":"a","x":"b"}}','{"route":"basic_apply","form":{}}']:
            p.write_text(raw);p.chmod(0o600);self.cli('web-read',str(p),ok=False)
        p.unlink();p.symlink_to('/etc/config/homegate');self.cli('web-read',str(p),ok=False);p.unlink()
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        jobs=[]
        for i in range(8):jobs.append(self.web_request('config_export',{},True)['job'])
        p.write_text(json.dumps({'route':'config_export','form':{},'write':True}));p.chmod(0o600)
        refused=self.cli('web-submit',str(p));self.assertFalse(refused['ok']);self.assertTrue(refused['queue_unavailable']);p.unlink()
        self.assertEqual(len([d for d in Path('/tmp/homegate-frontend-jobs').iterdir() if d.is_dir()]),8)
        for job in jobs:
            result=self.web_wait(job,ack=False);self.assertTrue(result['ok'],result)
            self.assertFalse(self.cli('web-job',job)['pending']);self.cli('web-job-ack',job)
        d=self.web_request('config_export',{},True);self.assertTrue(self.web_wait(d['job'],ack=False)['ok'])
        p=subprocess.run(['/usr/sbin/ash','/usr/libexec/homegate/native-web.sh','purge','-'],capture_output=True,timeout=5);self.assertEqual(p.returncode,0,p.stdout[:300]);self.assertFalse(Path('/tmp/homegate-frontend-jobs').exists())
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        self.verify_unchanged()
    def test_web_public(self):
        self.configured()
        d=self.web_request('public_account_apply',{'provider':'aliyun','key_id':'WEB_ACCOUNT_ID','secret':'WEB_PRIVATE_SECRET'},True)
        result=self.web_wait(d['job']);self.assertTrue(result['ok'],result)
        rendered=self.web_request('public')['data'];self.assertEqual(len(rendered['dns_accounts']),2)
        encoded=json.dumps(rendered);self.assertNotIn('WEB_PRIVATE_SECRET',encoded);self.assertNotIn('WEB_ACCOUNT_ID',encoded)
        form={'mode':'save','public_service_count':'1','public_service_1_domain':'files.example.test','public_service_1_target':'http://192.168.1.2:8080','public_service_1_provider':'cloudflare','public_service_1_enabled':'1','public_service_1_https':'0','public_service_1_external_port':'18080'}
        d=self.web_request('public_apply',form,True);result=self.web_wait(d['job']);self.assertTrue(result['ok'],result)
        saved_view=self.web_request('public')['data']
        rows=saved_view['services'];self.assertEqual(len(rows),1);self.assertEqual(rows[0]['domain'],'files.example.test')
        self.assertEqual(saved_view['public_applied_enabled'],'')
        source=Path('/etc/config/homegate').read_text();self.assertIn('files.example.test',source);self.assertNotIn('192.168.1.2',source)
        current=Path('/etc/homegate/transactions/current').read_text().strip();credentials=Path('/etc/homegate/transactions')/('gen-'+current)/'credentials'
        self.assertEqual((credentials/('web.'+rows[0]['web_id']+'.target')).read_text(),'http://192.168.1.2:8080')
        self.assertIn(b'WEB_PRIVATE_SECRET',[p.read_bytes() for p in credentials.iterdir()])
        standard={'web_id':rows[0]['web_id'],'account_id':'dns_a','zone':'example.test','host':'files.example.test',
                  'domain':'files.example.test','target':'http://192.168.1.2:8080','enabled':'1','https':'0','provider':'cloudflare','external_port':'18080'}
        custom={**standard,'web_id':'','external_port':'8443','target':'http://192.168.1.3:8080','enabled':'0'}
        def save_ports(entries,mode='save',block=None,revision=None):
            fields={'mode':mode,'public_service_count':str(len(entries))}
            if block is not None:fields['block_standard_public_ports']=block
            if revision is not None:fields['configuration_revision']=revision
            for index,entry in enumerate(entries,1):
                fields.update({f'public_service_{index}_{key}':value for key,value in entry.items()})
            return self.web_wait(self.web_request('public_apply',fields,True)['job'],seconds=30)
        saved=save_ports([standard,custom]);self.assertTrue(saved['ok'],saved)
        rows=self.web_request('public')['data']['services'];self.assertEqual(len(rows),2)
        self.assertEqual([row['external_port'] for row in rows],['18080','8443'])
        self.assertTrue(rows[0]['ddns_id']);self.assertEqual(rows[0]['ddns_id'],rows[1]['ddns_id'])
        self.assertEqual(rows[1]['port_suffix'],':8443')
        before=Path('/etc/config/homegate').read_bytes()
        other={**custom,'host':'other','domain':'other.example.test'}
        duplicate_port=save_ports([standard,{**other,'external_port':'18080','https':'1'}])
        self.assertFalse(duplicate_port['ok']);self.assertIn('公网端口 18080 已被其他条目使用',duplicate_port['error'])
        duplicate_target=save_ports([standard,{**other,'target':'http://192.168.1.2:08080/'}])
        self.assertFalse(duplicate_target['ok']);self.assertIn('内网网址已被其他条目使用',duplicate_target['error'])
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        other_account=next(row['id'] for row in rendered['dns_accounts'] if row['id']!='dns_a')
        result=save_ports([{**standard,'account_id':other_account},custom]);self.assertFalse(result['ok'],result)
        self.assertIn('DNS',result['error']);self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        result=save_ports([standard,{**custom,'account_id':other_account}]);self.assertFalse(result['ok'],result)
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        self.assertFalse(save_ports([standard,{**custom,'external_port':'80'}])['ok'])
        import socket
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1',0));occupied.listen()
            result=save_ports([standard,{**custom,'external_port':str(occupied.getsockname()[1])}])
            self.assertFalse(result['ok']);self.assertIn('已被路由器上的其他服务占用',result['error'])
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        kept={**standard,'ddns_id':rows[0]['ddns_id']}
        result=save_ports([kept],'apply');self.assertTrue(result['ok'],result)
        applied_view=self.web_request('public')['data']
        retained=applied_view['services'];self.assertEqual(len(retained),1)
        self.assertEqual(retained[0]['ddns_id'],kept['ddns_id'])
        self.assertEqual(applied_view['public_applied_enabled'],kept['web_id'])
        result=save_ports([{**kept,'external_port':'80'}],block='1');self.assertFalse(result['ok'],result)
        self.assertNotIn('block_standard_public_ports',self.web_request('public')['data']['main'])
        revision=self.web_request('public')['data']['configuration_revision']
        saved=save_ports([kept,custom],revision=revision);self.assertTrue(saved['ok'],saved)
        after=self.web_request('public')['data'];self.assertTrue(after['public_pending_add'])
        pending=next(row for row in after['services'] if row['web_id']==after['public_pending_add'])
        stable=Path('/etc/config/homegate').read_bytes()
        stale=save_ports([kept],revision=revision)
        self.assertFalse(stale['ok']);self.assertEqual(stale['failure_stage'],'editor-stale')
        existing_custom={**custom,'web_id':pending['web_id'],'ddns_id':pending['ddns_id']}
        third={**other,'zone':'other.test','domain':'other.other.test','external_port':'56899','target':'http://192.168.1.4:8080'}
        guard=save_ports([kept,existing_custom,third],revision=after['configuration_revision'])
        self.assertFalse(guard['ok']);self.assertEqual(guard['failure_stage'],'public-pending-add')
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),stable)
        applied=save_ports([kept,existing_custom],'apply',revision=after['configuration_revision'])
        self.assertTrue(applied['ok'],applied)
        self.assertNotIn('public_pending_add',self.web_request('public')['data'])
        overflow=[kept,existing_custom]+[
            {**third,'host':f'overflow{i}','external_port':str(48300+i),'target':f'http://192.168.1.4:{8080+i}'}
            for i in range(15)
        ]
        refused=save_ports(overflow)
        self.assertEqual(refused.get('failure_stage'),'public-list-full',refused)
        separated=save_ports([kept,existing_custom,third],'apply')
        self.assertTrue(separated['ok'],separated)
        rows=self.web_request('public')['data']['services']
        saved_third={**third,'web_id':rows[2]['web_id'],'ddns_id':rows[2]['ddns_id']}
        fourth={**custom,'host':'second','domain':'second.example.test','external_port':'56898','target':'http://192.168.1.5:8080','enabled':'1'}
        added=save_ports([kept,existing_custom,saved_third,fourth],'apply')
        self.assertTrue(added['ok'],added)
        rows=self.web_request('public')['data']['services']
        self.assertEqual([r['external_port'] for r in rows],['18080','8443','56898','56899'])
        self.assertEqual([r['zone'] for r in rows],['example.test']*3+['other.test'])
        saved_fourth={**fourth,'web_id':rows[2]['web_id'],'ddns_id':rows[2]['ddns_id']}
        deleted=save_ports([saved_third,existing_custom,saved_fourth],'apply')
        self.assertTrue(deleted['ok'],deleted)
        rows=self.web_request('public')['data']['services']
        self.assertEqual([r['external_port'] for r in rows],['8443','56898','56899'])
        self.verify_unchanged()
    def test_web_certificate(self):
        self.configured();pair=self.certificate_pair('web-local',domains='DNS:files.example.test',date_case='current')
        self.disable_fixture_setsid()
        form={'mode':'save','public_service_count':'1','public_service_1_domain':'files.example.test','public_service_1_target':'http://192.168.1.2:8080','public_service_1_provider':'cloudflare','public_service_1_enabled':'1','public_service_1_https':'1','public_service_1_external_port':'10444','public_service_1_cert_mode':'local','public_service_1_local_cert_pem':pair[0],'public_service_1_local_key_pem':pair[1]}
        original=Path('/etc/config/homegate').read_bytes();bad=dict(form);bad['public_service_1_local_key_pem']=self.certificate_pair('wrong-key',domains='DNS:files.example.test')[1]
        d=self.web_request('public_apply',bad,True);result=self.web_wait(d['job'],seconds=35);self.assertFalse(result['ok']);self.assertEqual(Path('/etc/config/homegate').read_bytes(),original)
        d=self.web_request('public_apply',form,True);result=self.web_wait(d['job'],seconds=35);self.assertTrue(result['ok'],result)
        rows=self.web_request('public')['data']['services'];self.assertEqual(len(rows),1);self.assertTrue(rows[0]['cert_id'])
        cert_id=rows[0]['cert_id']
        self.assertTrue(self.cli('certificate-status',cert_id)['valid'])
        self.assertNotIn('PRIVATE KEY',json.dumps(self.web_request('public')))
        import fcntl
        with Path('/var/run/homegate/frontend.lock').open('ab') as ddns_writer:
            fcntl.flock(ddns_writer,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.cli('certificate-status',cert_id,ok=False)
            report=json.loads(self.web_request('api/certs')['body'])
            self.assertTrue(report['ok'],report)
            self.assertEqual([row['id'] for row in report['certificates']],[cert_id])
            status=report['certificates'][0]
            self.assertTrue(status['exists'] and status['identity_valid'] and status['valid'],status)
            self.assertGreater(status['days'],0,status)
        self.assertFalse(list(Path('/tmp/homegate-frontend-jobs').glob('*/certificate-check')))
        material=Path('/etc/homegate/certs',cert_id);self.assertTrue(material.is_dir())
        metadata=material/(material/'current').read_text().strip()/'result.json'
        before=metadata.read_bytes()
        try:
            tampered=json.loads(before);tampered['expires_epoch']+=86400
            metadata.write_text(json.dumps(tampered))
            self.assertEqual(json.loads(self.web_request('api/certs')['body'])['certificates'],[])
        finally:
            metadata.write_bytes(before)
        shared={'mode':'save','public_service_count':'2','public_service_1_web_id':rows[0]['web_id'],
                'public_service_1_domain':'files.example.test','public_service_1_target':'http://192.168.1.2:8080',
                'public_service_1_enabled':'1','public_service_1_https':'1','public_service_1_cert_mode':'local',
                'public_service_1_cert_id':cert_id,'public_service_1_external_port':'10444','public_service_2_domain':'files.example.test',
                'public_service_2_target':'http://192.168.1.3:8080','public_service_2_external_port':'8443',
                'public_service_2_enabled':'1','public_service_2_https':'1'}
        d=self.web_request('public_apply',shared,True);result=self.web_wait(d['job'],seconds=35);self.assertTrue(result['ok'],result)
        rows=self.web_request('public')['data']['services'];self.assertEqual([row['cert_id'] for row in rows],[cert_id,cert_id])
        d=self.web_request('public_apply',{'mode':'apply','public_service_count':'0'},True)
        result=self.web_wait(d['job'],seconds=35)
        self.assertTrue(result['ok'],result)
        self.assertEqual(metadata.read_bytes(),before)
        restore={key:value for key,value in form.items() if not key.endswith(('_cert_pem','_key_pem'))}
        d=self.web_request('public_apply',restore,True);result=self.web_wait(d['job'],seconds=35);self.assertTrue(result['ok'],result)
        rows=self.web_request('public')['data']['services']
        self.assertEqual([row['cert_id'] for row in rows],[cert_id])
        self.assertEqual(metadata.read_bytes(),before)
        result=self.web_wait(self.web_request('config_reset',{},True)['job'],seconds=50)
        self.assertTrue(result['ok'],result);self.assertFalse(material.exists())
        self.verify_unchanged()
    def test_web_acme(self):
        import base64
        s=self.acme_setup();self.acme_config(s,'production');self.cfg('lifecycle_enable',s,consent='1')
        self.disable_fixture_setsid()
        (STATE/'acme-mode').write_text('rate-limited')
        fields={'op':'cert_renew','id':'cert_a'}
        first=self.web_request('public_action',fields,True)
        limited=self.web_wait(first['job'],seconds=30)
        self.assertFalse(limited['ok']);self.assertEqual(limited['failure_stage'],'acme-rate-limited',limited)
        self.assertGreater(limited['retry_at'],time.time()+1100)
        logs=self.cli('log-events')['events']
        stamp=time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime(limited['retry_at']))
        self.assertTrue(any(stamp+' UTC 后可重试' in event['raw'] for event in logs),logs)
        observed=json.loads(self.web_request('api/certs')['body'])['certificates'][0]
        self.assertEqual(observed['retry_at'],limited['retry_at'])
        fixture=STATE/'acme-fixture.json';before=fixture.read_bytes()
        self.assertFalse(json.loads(before)['orders']);self.assertFalse(json.loads(before)['records'])
        second=self.web_request('public_action',fields,True)
        blocked=self.web_wait(second['job'],seconds=12)
        self.assertEqual(blocked['failure_stage'],'acme-rate-limited',blocked)
        self.assertEqual(blocked['retry_at'],limited['retry_at']);self.assertEqual(fixture.read_bytes(),before)
        raw=Path('/etc/homegate/acme/jobs',first['job'],'http.response')
        expired=time.time()-1300;os.utime(raw,(expired,expired))
        (STATE/'acme-mode').unlink()
        d=self.web_request('public_action',{'op':'cert_renew','id':'cert_a'},True)
        result=self.web_wait(d['job'],seconds=65);self.assertTrue(result['ok'],result);self.assertEqual(result['native_job'],d['job'])
        self.assertTrue(self.cli('certificate-status','cert_a')['valid']);self.assertEqual(len(json.loads((STATE/'acme-fixture.json').read_text())['orders']),1)
        pair=Path('/etc/homegate/certs/cert_a/current');old=pair.read_bytes()
        form={'mode':'save','public_service_count':'1','public_service_1_account_id':'dns_a',
              'public_service_1_zone':'example.test','public_service_1_host':'@','public_service_1_https':'1',
              'public_service_1_cert_id':'cert_a','public_service_1_cert_ca':'letsencrypt','public_service_1_cert_environment':'production',
              'public_service_1_external_port':'56813','public_service_1_target':'http://192.0.2.50:8080'}
        def submit(route,fields,seconds=35):
            return self.web_wait(self.web_request(route,fields,True)['job'],seconds=seconds)
        saved=submit('public_apply',form);self.assertTrue(saved['ok'],saved)
        web_id=self.web_request('public')['data']['services'][0]['web_id']
        switch={**form,'public_service_1_web_id':web_id,'public_service_1_cert_ca':'zerossl'}
        missing=submit('public_apply',switch);self.assertFalse(missing['ok']);self.assertIn('EAB',missing['error'])
        secret=base64.urlsafe_b64encode(b'ZERO_FIXTURE_EAB_KEY_20261120_0123').decode().rstrip('=')
        eab={'zerossl_eab_id':'fixture-eab-id','zerossl_eab_hmac':secret}
        credentials=Path('/etc/homegate/acme/zerossl-eab.json')
        invalid=submit('public_apply',{**switch,'zerossl_eab_id':eab['zerossl_eab_id']})
        self.assertFalse(invalid['ok']);self.assertIn('EAB',invalid['error']);self.assertFalse(credentials.exists())
        invalid=submit('public_apply',{**switch,**eab,'public_service_1_external_port':'443'})
        self.assertFalse(invalid['ok']);self.assertFalse(credentials.exists())
        saved=submit('public_apply',{**switch,**eab});self.assertTrue(saved['ok'],saved)
        self.assertEqual(credentials.stat().st_mode&0o777,0o600)
        public=self.web_request('public')
        self.assertEqual(public['data']['zerossl_eab_key_id'],'fixture-eab-id')
        self.assertNotIn(secret,json.dumps(public))
        for readback in ('maintenance','api/certs','config_export','diagnostic_download'):
            response=submit(readback,{}) if readback in ('config_export','diagnostic_download') else self.web_request(readback)
            self.assertNotIn(secret,json.dumps(response));self.assertNotIn('fixture-eab-id',json.dumps(response))
        saved=submit('public_apply',switch);self.assertTrue(saved['ok'],saved)
        status=self.cli('certificate-status','cert_a');self.assertTrue(status['valid']);self.assertTrue(status['renew'])
        saved=submit('basic_apply',{'mode':'save','enabled':'1'})
        self.assertTrue(saved['ok'],saved)
        before=fixture.read_bytes()
        applied=submit('public_apply',{**switch,'mode':'apply'},seconds=50)
        self.assertTrue(applied['ok'] and applied['runtime_applied'],applied)
        self.assertEqual(fixture.read_bytes(),before)
        self.assertEqual(pair.read_bytes(),old)
        self.assertEqual(json.loads(Path('/etc/homegate/native-service-plan').read_text())['certificates'],[])
        self.assertEqual(self.web_request('public')['data']['services'][0]['enabled'],'0')
        self.cli('service-stop','--confirm')
        self.wait_service(lambda status:status['state']=='stopped')
        self.cfg('lifecycle_enable',s,consent='1')
        (STATE/'acme-mode').write_text('rate-limited')
        d=self.web_request('public_action',fields,True)
        limited_zero=self.web_wait(d['job'],seconds=45)
        self.assertEqual(limited_zero['failure_stage'],'acme-rate-limited',limited_zero)
        self.assertEqual(pair.read_bytes(),old);self.assertTrue(self.cli('certificate-status','cert_a')['valid'])
        raw=Path('/etc/homegate/acme/jobs',d['job'],'http.response')
        expired=time.time()-1300;os.utime(raw,(expired,expired));(STATE/'acme-mode').unlink()
        for _ in range(2):
            if _==0:(STATE/'acme-mode').write_text('certificate-transport-once')
            previous=pair.read_bytes();issued=submit('public_action',fields,65);self.assertTrue(issued['ok'],issued)
            self.assertNotEqual(pair.read_bytes(),previous)
            if _==0:
                (STATE/'acme-mode').unlink()
                db=json.loads(fixture.read_text())
                self.assertTrue(db['certificate_transport_failed'])
                self.assertEqual(len(db['verification_waits']),2)
                zero_downloads=[event['path'] for event in db['events'] if event['host']=='acme.zerossl.com'
                                and event['path'].startswith('/certificate/')]
                self.assertEqual(len(zero_downloads),2)
                self.assertEqual(zero_downloads[0],zero_downloads[1])
                self.assertEqual(sum(row['issuer']=='acme.zerossl.com' for row in db['orders'].values()),1)
                self.assertIn('curl 退出码 28',Path('/var/log/homegate.log').read_text())
                replacement=base64.urlsafe_b64encode(b'ZERO_FIXTURE_REPLACEMENT_01234567').decode().rstrip('=')
                changed=submit('public_apply',{**switch,'zerossl_eab_id':'fixture-replacement-id','zerossl_eab_hmac':replacement})
                self.assertTrue(changed['ok'],changed)
                self.assertNotIn(replacement,json.dumps(changed))
                self.assertEqual(credentials.stat().st_mode&0o777,0o600)
                self.assertTrue(json.loads(credentials.read_text())['profile'])
                self.cfg('lifecycle_enable',s,consent='1')
        db=json.loads(fixture.read_text());self.assertTrue(db['zero_eab_verified']);self.assertEqual(db['records'],[])
        self.assertEqual(db['zero_eab_bindings'],['fixture-eab-id','fixture-replacement-id'])
        orders=[order for order in db['orders'].values() if order['issuer']=='acme.zerossl.com']
        self.assertEqual(len(orders),2)
        self.assertTrue(all({item['value'] for item in order['ids']}=={'example.test','*.example.test'} for order in orders))
        self.assertFalse(self.cli('certificate-status','cert_a')['renew'])
        revision=self.web_request('public')['data']['configuration_revision']
        changed=submit('public_apply',{**form,'configuration_revision':revision,'public_service_1_web_id':web_id})
        self.assertFalse(changed['ok'],changed)
        self.assertEqual(changed['error'],'该域名已绑定证书颁发机构，请沿用现有机构。')
        self.verify_unchanged()
    def test_web_unknown(self):
        s=self.acme_setup();self.cfg('lifecycle_enable',s,consent='1');(STATE/'acme-mode').write_text('dns-unknown')
        self.disable_fixture_setsid()
        d=self.web_request('public_action',{'op':'cert_renew','id':'cert_a'},True);job=d['job']
        result=self.web_wait(job,seconds=65);self.assertFalse(result['ok']);self.assertTrue(result['uncertain'])
        self.assertFalse(self.cli('web-job-ack',job)['ok']);before=(STATE/'acme-fixture.json').read_bytes()
        self.assertFalse(self.cli('web-job',job)['pending']);self.assertEqual((STATE/'acme-fixture.json').read_bytes(),before)
        p=subprocess.run(['/usr/sbin/ash','/usr/libexec/homegate/native-web.sh','purge','-'],capture_output=True,timeout=5);self.assertNotEqual(p.returncode,0)
        self.assertTrue(Path('/tmp/homegate-frontend-jobs',job,'result').exists())
    def test_web_admission(self):
        import fcntl
        s=self.configured();p=Path('/var/run/homegate/frontend-web.lock');p.write_bytes(b'');p.chmod(0o600)
        before=Path('/etc/config/homegate').read_bytes()
        with p.open('ab') as lease:
            fcntl.flock(lease,fcntl.LOCK_EX)
            d=self.web_request('basic_apply',{'mode':'save','https_port':'446'},True);job=d['job'];time.sleep(.2)
            self.assertTrue(self.cli('web-job-status',job)['pending']);self.cli('config-preview',ok=False)
            self.api('configuration_api','preview_account',s,{'id':'dns_b','provider':'cloudflare','name':'Blocked'},expected=503)
            self.assertTrue(self.web_request('overview')['ok']);self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
            self.assertTrue(self.cli('web-job',job)['pending'])
            fcntl.flock(lease,fcntl.LOCK_UN)
        self.assertTrue(self.web_wait(job)['ok']);self.assertIn("option https_port '446'",Path('/etc/config/homegate').read_text())
        job='a'*32;root=Path('/tmp/homegate-frontend-jobs',job);root.mkdir(mode=0o700)
        for name,body in [('request',json.dumps({'route':'config_export','form':{},'write':True})),('owner.lock','')]:
            f=root/name;f.write_text(body);f.chmod(0o600)
        d=self.cli('web-job',job);self.assertTrue(d['pending']);self.assertTrue(d['recovery_required']);self.assertFalse(d['owner_running'])
        self.assertFalse(self.cli('web-job-ack',job)['ok']);self.assertFalse((root/'result').exists())

    def fill_config_history(self):
        store=Path('/etc/homegate/transactions')
        head=int((store/'current').read_text())
        for revision in range(head+1,97):
            generation=store/f'gen-{revision}'
            shutil.copytree(store/f'gen-{head}',generation)
            parent=f'{revision-1}\n'.encode()
            (generation/'parent').write_bytes(parent)
            manifest=generation/'manifest'
            rows=manifest.read_text().splitlines()
            rows=[hashlib.sha256(parent).hexdigest()+'  parent' if row.endswith('  parent') else row for row in rows]
            manifest.write_text('\n'.join(rows)+'\n')
        (store/'current').write_text('96\n')
        return store

    def test_web_save_then_disable(self):
        s=self.configured()
        store=self.fill_config_history()
        current=store/'gen-96'
        secret='credentials/cloudflare.dns_a.secret'
        before=(current/secret).read_bytes()
        self.assertEqual(self.cli('config-status')['history_remaining'],0)

        # The faster inventory must still refuse unsafe retained directories,
        # and a lightweight read must still validate the current generation.
        engine='/usr/libexec/homegate/project/core/prototype/homegate-config-prototype.sh'
        editor_read=['/usr/sbin/ash','-c','exec 3>&1; exec /usr/sbin/ash "$@"','ash',
                     engine,'--persistent','editor-state-read']
        self.assertEqual(subprocess.run(editor_read,capture_output=True,timeout=8).returncode,0)
        oldest=store/'gen-1'
        hidden=store/'.test-gen-1'
        oldest.rename(hidden)
        try:
            oldest.symlink_to(hidden,target_is_directory=True)
            self.assertNotEqual(subprocess.run(editor_read,capture_output=True,timeout=8).returncode,0)
        finally:
            oldest.unlink(missing_ok=True)
            hidden.rename(oldest)
        parent=current/'parent'
        parent_bytes=parent.read_bytes()
        try:
            parent.write_bytes(b'94\n')
            self.assertNotEqual(subprocess.run(editor_read,capture_output=True,timeout=8).returncode,0)
        finally:
            parent.write_bytes(parent_bytes)

        # A writer interrupted before publishing the boundary may leave an
        # incomplete private staging file.
        stage=store/'.history-floor-next'
        stage.touch(mode=0o600)
        # Reopen with a retired directory left by a failed directory sync.
        sync=STATE/'tools/fsync';sync.unlink()
        sync.write_text('''#!/usr/sbin/ash
if [ "$1" = /etc/homegate/transactions ] && [ -d "$1/.history-retired" ]; then exit 1; fi
exec /usr/sbin/busybox fsync "$@"
''');sync.chmod(0o755)
        try:
            result=self.web_wait(self.web_request('basic_apply',{'enabled':'1','mode':'save'},True)['job'],seconds=25)
            self.assertFalse(result['ok'],result)
            self.assertTrue((store/'.history-retired').is_dir())
            self.assertFalse(stage.exists())
            self.assertEqual((store/'current').read_text(),'96\n')
            self.assertEqual((current/secret).read_bytes(),before)
        finally:
            sync.unlink();sync.symlink_to('busybox')
        def timed_apply(fields, label):
            before=time.monotonic()
            job=self.web_request('basic_apply',fields,True)['job']
            result=self.web_wait(job,seconds=120)
            print('APPLY_TIMING:'+json.dumps({'action':label,'seconds':round(time.monotonic()-before,2),
                                             'ok':result['ok']}),flush=True)
            return result
        # Production status uses the native coordinator. Fail the test if a
        # save or status check still invokes the legacy observation launcher.
        lua=STATE/'tools/lua'
        original_lua=lua.read_text()
        lua.write_text(original_lua.replace('#!/bin/sh\n', '''#!/bin/sh
case "$1:$2" in */native-web-session.lua:observe-config-health) touch /teststate/legacy-health-called; exit 126;; esac
if [ "${1##*/}:$2:${3:-}" = worker-process.lua:pause:50 ]; then
    /usr/bin/lua5.1 /teststate/lua-runner.lua "$@" || exit $?
    touch /teststate/observer-short-pause
    exit 0
fi
''',1))
        try:
            result=self.web_wait(self.web_request('basic_apply',{'enabled':'1','mode':'save'},True)['job'],seconds=25)
            self.assertTrue(result['ok'] and result['configuration_saved'],result)
            status=self.cli('status');self.assertFalse(status['service']['running'])
            result=timed_apply({'mode':'apply'},'disable-after-save')
            self.assertTrue(result['ok'],result)
            self.assertFalse(self.cli('lifecycle-status')['main_enabled'])
            response=self.web_request('api/status')
            status=json.loads(response['body'])
            self.assertTrue(status['ok'],status)
            self.assertFalse(status['service']['running'])
            self.assertFalse(status['service']['enabled'])
            self.assertFalse(status.get('state_unknown',False))
            self.assertFalse(list(Path('/var/run/homegate').glob('.health-read-*')))
            self.assertFalse((STATE/'legacy-health-called').exists())
            self.assertEqual(subprocess.run(['/etc/init.d/homegate','enabled'],timeout=5).returncode,1)
            self.assertTrue(timed_apply({'mode':'apply','enabled':'1'},'enable')['runtime_applied'])
            report=json.loads(self.web_request('api/overview_status')['body'])
            receipt=json.loads(Path('/var/run/homegate/native-service.json').read_text())
            self.assertTrue(report['service']['running'])
            self.assertEqual(report['runtime']['pid'],receipt['pid'])
            self.assertEqual(self.cli('status')['runtime']['pid'],receipt['pid'])
            self.assertTrue(timed_apply({'mode':'apply'},'disable-while-running')['ok'])
            runtime_log=self.web_request('api/logs')['body']
            for text in ('保存并应用 HomeGate 启用设置，配置已应用，服务已启动并通过运行校验',
                         '保存并应用 HomeGate 停用设置，正在停止当前服务',
                         '保存并应用 HomeGate 停用设置，服务及开机自启已停用'):
                self.assertIn(text,runtime_log)
            report=json.loads(self.web_request('api/overview_status')['body'])
            self.assertFalse(report['service']['running'])
            self.assertNotIn('runtime',report)
            self.assertTrue((STATE/'observer-short-pause').exists(), 'Service observer fell back to whole-second polling')
            status=self.cli('config-status')
            self.assertEqual(status['revision'],104)
            self.assertLessEqual(len(list(store.glob('gen-*'))),96)
            self.assertFalse((store/'.history-retired').exists())
            self.assertEqual((store/'gen-104'/secret).read_bytes(),before)
            self.cli('config-rollback-preview','102')
            self.cli('config-cancel')
            self.cli('config-rollback-preview','1',ok=False)
        finally:
            lua.write_text(original_lua)
        self.verify_unchanged()
    def test_web_apply(self):
        s=self.configured()
        receipt=Path('/var/run/homegate/native-service.json')
        revision=int(Path('/etc/homegate/transactions/current').read_text())
        binding='a'*64
        probe=['/usr/sbin/lua','/usr/libexec/homegate/native-service.lua','web-running',str(revision),binding]
        old_failure={'phase':'native-service','version':self.cli('version')['version'],'state':'failed',
                     'configuration_revision':revision-1,'source_binding_digest':binding}
        try:
            receipt.write_text(json.dumps(old_failure));receipt.chmod(0o600)
            self.assertEqual(subprocess.run(probe,timeout=5).returncode,3)
            old_failure.update(configuration_revision=revision,source_binding_digest='b'*64)
            receipt.write_text(json.dumps(old_failure))
            self.assertEqual(subprocess.run(probe,timeout=5).returncode,3)
            old_failure['source_binding_digest']=binding
            receipt.write_text(json.dumps(old_failure))
            self.assertEqual(subprocess.run(probe,timeout=5).returncode,1)
        finally:
            receipt.unlink(missing_ok=True)
        rc_common=STATE/'etc/rc.common'
        original_rc=rc_common.read_text()
        lua=STATE/'tools/lua'
        original_lua=lua.read_text()
        # Age only the Web owner's clock after publication. r200 exhausts its
        # shared receipt deadline here even though the coordinator starts later.
        lua.write_text(original_lua.replace('#!/bin/sh\n',r'''#!/bin/sh
case "$1:$2" in
 */native-web-store.lua:start-options) touch /teststate/web-publication-complete;;
 */worker-process.lua:pause)
  if [ "${3:-}" = 300 ];then
   parent=$(tr '\000' ' ' < "/proc/$PPID/cmdline" 2>/dev/null)
   case "$parent" in *'/native-web.sh owner '*) touch /teststate/web-short-receipt-pause;; esac
  fi;;
 */worker-process.lua:now)
  if [ -f /teststate/web-publication-complete ];then
   parent=$(tr '\000' ' ' < "/proc/$PPID/cmdline" 2>/dev/null)
   case "$parent" in *'/native-web.sh owner '*)
    now=$(/usr/bin/lua5.1 /teststate/lua-runner.lua "$@") || exit 1
    touch /teststate/web-aged-clock
    printf '%s\n' "$((now+176))";exit 0;;
   esac
  fi;;
esac
''',1))
        # procd may have accepted the start even when init returns an error.
        anchor='start) start_service;;'
        self.assertEqual(original_rc.count(anchor),1)
        rc_common.write_text(original_rc.replace(anchor,
            'start) echo start >> /teststate/web-start-calls; (sleep 8; start_service) </dev/null >/dev/null 2>&1 & exit 1;;'))
        try:
            import re
            code,_,body=self.cgi(BASE+'/basic_apply',cookie=s[0],verb='POST',fields={'token':s[1],'enabled':'1','mode':'apply','https_port':'447'});self.assertEqual(code,200)
            job=re.search(rb"var id='([0-9a-f]{32})'",body).group(1).decode()
            limit=time.monotonic()+30
            while True:
                pending=self.cli('web-job-status',job)
                if pending.get('configuration_saved'):
                    self.assertTrue(pending['pending']);break
                self.assertTrue(pending['pending'] and time.monotonic()<limit,pending)
                time.sleep(.2)
            result=self.web_wait(job,seconds=45);self.assertTrue(result['ok'],result);self.assertTrue(result['runtime_applied'])
            self.assertTrue((STATE/'web-aged-clock').exists())
            self.assertTrue((STATE/'web-short-receipt-pause').exists())
            self.assertEqual((STATE/'web-start-calls').read_text().splitlines(),['start'])
            status=self.cli('status');self.assertTrue(status['service']['healthy']);self.assertTrue(status['service']['running'])
            self.assertEqual(self.web_request('overview')['data']['main']['https_port'],'447')
            self.assertEqual(subprocess.run(['/etc/init.d/homegate','enabled'],timeout=8).returncode,0)
        finally:
            rc_common.write_text(original_rc)
            lua.write_text(original_lua)
        self.assertFalse(Path('/etc/homegate/transactions/ddns-authority').exists())
        # Keep the real owner paused until the Web writer uses a short retry.
        # The target sleep command rejects fractional arguments.
        import signal
        run=Path('/var/run/homegate')
        pid=json.loads((run/'native-service.json').read_text())['pid']
        lua.write_text(original_lua.replace('#!/bin/sh\n',r'''#!/bin/sh
if [ "${1##*/}:$2:${3:-}" = worker-process.lua:pause:300 ];then
 parent=$(tr '\000' ' ' < "/proc/$PPID/cmdline" 2>/dev/null)
 case "$parent" in *HGWEBEXIT*)
  /usr/bin/lua5.1 /teststate/lua-runner.lua "$@" || exit $?
  touch /teststate/web-stop-slept
  exit 0;;
 esac
fi
''',1))
        waited=threading.Event()
        os.kill(pid,signal.SIGSTOP)
        def resume_owner_after_retry():
            try:
                deadline=time.monotonic()+12
                while time.monotonic()<deadline:
                    if (run/'native-service.stop').exists() and (STATE/'web-stop-slept').exists():
                        waited.set();return
                    time.sleep(.05)
            finally:
                os.kill(pid,signal.SIGCONT)
        resume=threading.Thread(target=resume_owner_after_retry)
        resume.start()
        try:
            result=self.web_wait(self.web_request('basic_apply',{'mode':'apply'},True)['job'],seconds=30)
        finally:
            resume.join()
            lua.write_text(original_lua)
        self.assertTrue(waited.is_set(),'Web writer did not use a short stop retry')
        self.assertTrue(result['ok'],result)
        self.assertTrue(result['runtime_stopped_for_save'],result)
        self.assertFalse(self.cli('status')['service']['running']);self.cli('service-quiescent');self.verify_unchanged()
    def test_web_reapply(self):
        import fcntl
        self.configured()
        for port in ['447','448']:
            result=self.web_wait(self.web_request('basic_apply',{'enabled':'1','mode':'apply','https_port':port},True)['job'],seconds=30);self.assertTrue(result['ok'],result);self.assertTrue(result['runtime_applied'])
            self.assertEqual(self.web_request('overview')['data']['main']['https_port'],port)
        self.assertTrue(result['runtime_stopped_for_save'])
        before=self.cli('status')
        receipt=Path('/var/run/homegate/native-service.json')
        pid=json.loads(receipt.read_text())['pid']
        test_url='http://127.0.0.1:1/homegate-test'
        update_fields=self.update_url_fields(test_url)
        with Path('/etc/homegate/transactions/.supervisor.lock').open('rb') as lease:
            fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
            live=self.web_wait(self.web_request('maintenance_apply',update_fields,True)['job'])
        self.assertTrue(live['ok'],live)
        self.assertEqual(live['plugin_update_url'],test_url)
        self.assertFalse(live.get('runtime_stopped_for_save') or live.get('runtime_applied'))
        self.assertEqual(self.web_request('maintenance')['data']['plugin_update_url'],test_url)
        self.assertEqual(self.cli('status')['configuration_revision'],before['configuration_revision'])
        self.assertEqual(json.loads(receipt.read_text())['pid'],pid)
        self.assertFalse(Path('/var/run/homegate/native-service.stop').exists())
        result=self.web_wait(self.web_request('maintenance_apply',{'mode':'save','log_max_lines':'2048'},True)['job']);self.assertTrue(result['ok'],result);self.assertTrue(result['runtime_stopped_for_save'])
        from urllib.parse import unquote
        self.assertIn('任务已停止',unquote(result['redirect']));self.cli('service-quiescent')
        applied=self.web_wait(self.web_request('maintenance_apply',self.update_url_fields(''),True)['job'],seconds=30)
        self.assertTrue(applied['ok'] and applied['runtime_applied'],applied)
        self.assertEqual(applied['plugin_update_url'],'')
        self.assertEqual(self.web_request('maintenance')['data']['main']['log_max_lines'],'2048')
        self.verify_unchanged()
    def test_web_apply_ddns(self):
        import fcntl
        self.configured()
        self.seed_unpublished_generation(98)
        form={'mode':'save','public_service_count':'2'}
        for i in [1,2]:
            prefix='public_service_'+str(i)+'_';form.update({prefix+k:v for k,v in {'zone':'example.test','host':'web'+str(i),'account_id':'dns_a','provider':'cloudflare','enabled':'1','https':'0'}.items()})
        result=self.web_wait(self.web_request('public_apply',form,True)['job']);self.assertTrue(result['ok'],result)
        ids=sorted(x['ddns_id'] for x in self.web_request('public')['data']['services']);self.assertEqual(len(ids),2)
        result=self.web_wait(self.web_request('basic_apply',{'enabled':'1','mode':'save'},True)['job']);self.assertTrue(result['ok'],result)
        with Path('/var/run/homegate/frontend.lock').open('ab') as writer:
            fcntl.flock(writer,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.assertEqual(self.web_request('overview')['data']['main']['enabled'],'1')
        result=self.web_wait(self.web_request('basic_apply',{'enabled':'1','mode':'apply'},True)['job'],seconds=60);self.assertTrue(result['ok'],result)
        self.assertGreater(int(Path('/etc/homegate/transactions/current').read_text()),100)
        saved=json.loads(Path('/etc/homegate/native-service-plan').read_text());self.assertEqual(saved['ddns'],ids)
        grant=Path('/etc/homegate/transactions/ddns-authority').read_text();self.assertTrue(all(x in grant for x in ids))
        self.assertTrue(result['runtime_applied']);self.assertTrue(self.cli('schedule-status')['running'])
        # This case checks both selected rules, the exact grant, and real
        # coordinator/scheduler startup. Provider completion and cooperative
        # shutdown are separately exercised by daemon_ddns; an admitted batch
        # keeps FD6/7 and is never killed or declared quiescent by this receipt.
        self.assertTrue(self.cli('service-stop','--confirm')['stop_requested'])
        self.verify_unchanged(allow_provider_calls=True)
    def test_web_apply_proxy(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body=b'LEGACY_WEB_NATIVE_PROXY';self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            def log_message(self,*a):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        s=self.configured();public=self.backup(s);candidate=public.replace("option http_port '0'","option http_port '18080'");self.assertNotEqual(candidate,public)
        p=self.cfg('backup_preview',s,backup=candidate)['report'];self.cfg('apply',s,confirmation=p['confirmation'],consent='1')
        form={'mode':'save','public_service_count':'1','public_service_1_zone':'example.test','public_service_1_host':'www','public_service_1_account_id':'dns_a','public_service_1_target':'http://127.0.0.1:'+str(server.server_port),'public_service_1_provider':'cloudflare','public_service_1_enabled':'1','public_service_1_https':'0','public_service_1_external_port':'18080'}
        result=self.web_wait(self.web_request('public_apply',form,True)['job']);self.assertTrue(result['ok'],result)
        result=self.web_wait(self.web_request('basic_apply',{'enabled':'1','auto_firewall':'1','mode':'save'},True)['job']);self.assertTrue(result['ok'],result)
        source=Path('/etc/config/homegate');before=source.read_bytes()
        self.assertEqual(self.web_request('overview')['data']['main']['enabled'],'1')
        # A failed startup plan must preserve the already saved settings and
        # identify the failed stage, including when Apply has no new edits.
        plan=Path('/etc/homegate/native-service-plan');plan.symlink_to(STATE/'foreign-private')
        try:
            result=self.web_wait(self.web_request('basic_apply',{'enabled':'1','auto_firewall':'1','mode':'apply'},True)['job'],seconds=45)
            self.assertFalse(result['ok'],result);self.assertTrue(result['configuration_saved'],result)
            self.assertEqual(result['failure_stage'],'runtime-plan',result)
            self.assertIn('启动计划',result['error']);self.assertEqual(source.read_bytes(),before)
        finally:
            plan.unlink()
        firewall_fault=STATE/'fw-fault';firewall_fault.write_text('fail-once')
        result=self.web_wait(self.web_request('basic_apply',{'enabled':'1','auto_firewall':'1','mode':'apply'},True)['job'],seconds=45)
        self.assertFalse(result['ok'],result);self.assertTrue(result['configuration_saved'],result)
        self.assertEqual((result['failure_stage'],result['receipt_exit']),('runtime-start',1),result)
        self.assertFalse(result['uncertain'],result)
        self.assertIn('IPv6 防火墙配置失败',result['error'])
        self.assertEqual(self.wait_service(lambda d:d['state']=='failed')['reason'],'firewall_apply_failed')
        self.assertFalse(firewall_fault.exists())
        # Emulate QWRT's integer-only sleep and let the audit worker take long
        # enough to expose a missing delay. A due DDNS job must be dispatched
        # only after the proxy has reported readiness.
        sleep=STATE/'tools/sleep'
        sleep.unlink(missing_ok=True)
        sleep.write_text('#!/bin/sh\ncase "$1" in ""|*[!0-9]*) exit 1;; esac\nexec /usr/sbin/busybox sleep "$@"\n')
        sleep.chmod(0o755)
        lua=STATE/'tools/lua';original=lua.read_text()
        lua.write_text(original.replace('#!/bin/sh\n', '''#!/bin/sh
case "$1:$2:$3:$4" in
 */homegate-access-audit.lua:serve:*) /usr/sbin/busybox sleep 1;;
 */homegate-ddns-schedule.lua:report:true:running)
  grep -q '"state":"running"' /var/run/homegate/proxy/report || exit 1
  touch /teststate/ddns-started-after-proxy;;
esac
''',1))
        firewall_fault.write_text('slow-apply')
        try:
            result=self.web_wait(self.web_request('basic_apply',{'enabled':'1','auto_firewall':'1','mode':'apply'},True)['job'],seconds=85)
            self.assertTrue(result['ok'] and result['runtime_applied'],result)
            self.assertTrue((STATE/'ddns-started-after-proxy').exists())
            self.assertTrue(self.cli('firewall-status')['active'])
        finally:
            lua.write_text(original)
            firewall_fault.unlink(missing_ok=True)
        conn=http.client.HTTPConnection('127.0.0.1',self.proxy_port('www.example.test'),timeout=5);conn.request('GET','/',headers={'Host':'www.example.test'});response=conn.getresponse();self.assertEqual(response.status,200);self.assertEqual(response.read(),b'LEGACY_WEB_NATIVE_PROXY');conn.close()
        deadline=time.monotonic()+5
        while not self.cli('access-recent')['entries'] and time.monotonic()<deadline:
            time.sleep(.1)
        self.assertTrue(self.cli('access-recent')['entries'])
        owner=Path('/var/run/homegate/native-service.json')
        nginx_pid=Path('/var/run/homegate/proxy/nginx.pid')
        def runtime_identity():
            status=json.loads(owner.read_text())
            return status['pid'],status['configuration_revision'],nginx_pid.read_text()
        original_identity=runtime_identity()
        invalid={**form,'mode':'apply','public_service_1_target':'http://255.255.255.255:999999'}
        rejected=self.web_wait(self.web_request('public_apply',invalid,True)['job'])
        self.assertFalse(rejected['ok'],rejected)
        self.assertIn('1–65535',rejected['error'])
        self.assertEqual(runtime_identity(),original_identity)
        cleared=self.web_wait(self.web_request('access_delete_all',{},True)['job'])
        self.assertTrue(cleared['ok'] and cleared['access_records_cleared'],cleared)
        self.assertFalse(self.cli('access-recent')['entries'])
        self.assertEqual(runtime_identity(),original_identity)
        conn=http.client.HTTPConnection('127.0.0.1',self.proxy_port('www.example.test'),timeout=5)
        conn.request('GET','/',headers={'Host':'www.example.test'})
        response=conn.getresponse();self.assertEqual(response.status,200);conn.close()
        def status_code():
            conn=http.client.HTTPConnection('127.0.0.1',self.proxy_port('www.example.test'),timeout=5)
            try:
                conn.request('GET','/',headers={'Host':'www.example.test'})
                return conn.getresponse().status
            finally:
                conn.close()
        def access_change(case,route,fields,expected):
            started=time.monotonic()
            result=self.web_wait(self.web_request(route,fields,True)['job'],seconds=8)
            self.assertTrue(result['ok'] and result['runtime_applied'],result)
            self.assertEqual(status_code(),expected)
            self.assertEqual(runtime_identity(),original_identity)
            self.action_result(case,seconds=round(time.monotonic()-started,3),http_status=expected)
        loopback={'rule_token':'127.0.0.1'}
        access_change('access-live-add','access_save_rule',{'kind':'allow',**loopback},200)
        access_change('access-live-deny','access_save_rule',{'kind':'deny','old_kind':'allow','old_rule_token':'127.0.0.1',**loopback},403)
        self.assertEqual(self.cli('access-status')['deny_prefixes'],1)
        access_change('access-live-edit','access_save_rule',{'kind':'deny','old_kind':'deny','old_rule_token':'127.0.0.1','rule_token':'192.0.2.1'},200)
        access_change('access-live-delete','access_delete_rule',{'kind':'deny','rule_token':'192.0.2.1'},200)
        access_change('access-live-add-deny','access_save_rule',{'kind':'deny',**loopback},403)
        access_change('access-live-clear','access_delete_all',{},200)
        access=Path('/etc/homegate/access');access.mkdir(mode=0o700,exist_ok=True)
        cache=access/'CN.cidr'
        ipv4=[f'10.{i//256}.{i%256}.0/24' for i in range(8796)]
        ipv6=[f'2001:0db8:{i:04x}:0000:0000:0000:0000:0000/48' for i in range(2046)]
        cache.write_text('\n'.join([f'HGREGION1|{int(time.time())}|{len(ipv4)}|{len(ipv6)}',*ipv4,*ipv6,'']))
        cache.chmod(0o600)
        service=self.web_request('public')['data']['services'][0]
        cn={**form,'mode':'apply','access_scope':'CN'}
        for key in ('web_id','ddns_id','cert_id'):
            cn['public_service_1_'+key]=service[key]
        applied=self.web_wait(self.web_request('public_apply',cn,True)['job'],seconds=70)
        self.assertTrue(applied['ok'] and applied['runtime_applied'] and applied['runtime_stopped_for_save'],applied)
        self.assertEqual(self.web_request('public')['data']['main']['access_enabled'],'1')
        proxy=self.cli('proxy-status')
        self.assertTrue(proxy['running'] and proxy['policy']=='allow' and proxy['cn_available'],proxy)
        self.assertEqual(status_code(),403)
        self.action_result('access-cn-active-apply',http_status=403,prefixes=len(ipv4)+len(ipv6))
        original_identity=runtime_identity()
        access_change('access-cn-live-allow','access_save_rule',{'kind':'allow','rule_origin':'observed',**loopback},200)
        access_change('access-cn-live-deny','access_save_rule',{'kind':'deny','old_kind':'allow','old_rule_token':'127.0.0.1',**loopback},403)
        self.assertEqual(self.web_request('public')['data']['main']['.access_observed'],'127.0.0.1')
        self.assertTrue(Path('/var/run/homegate/access-update/report').is_file())
        # Remove the last active service via the actual staged public form.
        (STATE/'provider-mode').write_text('delete-present')
        removed=self.web_wait(self.web_request('public_apply',{'mode':'apply','public_service_count':'0','access_scope':'CN'},True)['job'],seconds=70)
        self.assertTrue(removed['ok'] and removed['runtime_applied'],removed)
        rows=self.web_request('public')['data']
        self.assertEqual(rows['services'],[])
        self.assertEqual([account['id'] for account in rows['dns_accounts']],['dns_a'])
        self.assertEqual([service['domain'] for service in rows['public_history']],['www.example.test'])
        self.assertTrue(self.cli('status')['service']['healthy'])
        self.assertFalse(self.cli('proxy-status')['running'])
        self.cli('service-stop','--confirm');self.wait_service(lambda d:d['state']=='stopped');self.cli('service-quiescent');self.verify_unchanged(allow_provider_calls=True)
    def test_web_region_after_start(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200);self.end_headers()
            def log_message(self,*args):pass

        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        session=self.configured()
        source=self.backup(session).replace("option http_port '0'", "option http_port '18080'")
        preview=self.cfg('backup_preview',session,backup=source)['report']
        self.cfg('apply',session,confirmation=preview['confirmation'],consent='1')
        cache=Path('/etc/homegate/access');cache.mkdir(mode=0o700,exist_ok=True)
        cache=cache/'CN.cidr'
        cache.write_text(f'HGREGION1|{int(time.time())}|1|1\n10.1.0.0/16\n2001:0db8:0000:0000:0000:0000:0000:0000/32\n')
        cache.chmod(0o600)
        form={'mode':'save','public_service_count':'2','access_scope':'CN'}
        for i,host in enumerate(('www','web2'),1):
            row={'enabled':'1','https':'0','zone':'example.test','host':host,'ttl':'120','provider':'cloudflare','account_id':'dns_a',
                 'target':f'http://127.0.0.1:{server.server_port}/{host}','external_port':str(18079+i)}
            form.update({f'public_service_{i}_{k}':v for k,v in row.items()})
        def apply(route,data,seconds=70):
            return self.web_wait(self.web_request(route,data,True)['job'],seconds=seconds)
        saved=apply('public_apply',form)
        self.assertTrue(saved['ok'],saved)
        basic={'mode':'save','enabled':'1','auto_firewall':'1'}
        self.assertTrue(apply('basic_apply',basic)['ok'])
        rows={r['domain']:r for r in self.web_request('public')['data']['services']}
        for i,host in enumerate(('www','web2'),1):
            for k in ['web_id','ddns_id']:
                form[f'public_service_{i}_{k}']=rows[host+'.example.test'][k]
        fixture=STATE/'curl-fixture'
        original=fixture.read_text()
        anchor="record='dns_records' in raw"
        assert anchor in original
        delay='''if Path('/teststate/startup-ddns-delay').exists():
    time.sleep(6)
'''
        patched=original.replace(anchor,delay+anchor)
        patched=patched.replace("'name':'www.example.test','type':'AAAA'","'name':('web2.example.test' if 'web2.example.test' in raw else 'www.example.test'),'type':'AAAA'")
        fixture.write_text(patched)
        hold=STATE/'startup-ddns-delay';hold.touch()
        def release_delay(): hold.unlink(missing_ok=True)
        self.addCleanup(fixture.write_text,original);self.addCleanup(release_delay)
        enabled=apply('basic_apply',{**basic,'mode':'apply'})
        self.assertTrue(enabled['ok'] and enabled['runtime_applied'],enabled)
        deadline=time.monotonic()+3
        while True:
            logs=self.web_request('api/logs')['body']
            if 'HomeGate 已运行' in logs:break
            self.assertLess(time.monotonic(),deadline,logs)
            time.sleep(.1)
        self.assertIn('保存并应用 HomeGate 启用设置，配置已提交，正在启动并校验服务',logs)
        owner=Path('/var/run/homegate/native-service.json')
        pid=json.loads(owner.read_text())['pid']

        def probe(expected):
            for host in ('www','web2'):
                domain=host+'.example.test'
                conn=http.client.HTTPConnection('127.0.0.1',self.proxy_port(domain),timeout=4)
                try:
                    conn.request('GET','/',headers={'Host':domain})
                    self.assertEqual(conn.getresponse().status,expected)
                finally:
                    conn.close()

        # A request recorded under an earlier policy keeps its audit outcome.
        audit=Path('/var/run/homegate/access.json')
        old={'host':'www.example.test','allowed':True,'reason':'disabled','region':'',
             'time':'2026-10-30T00:00:00Z','count':1}
        foreign_ip,domestic_ip='2001:db9::3','2001:db8::3'
        snapshot=audit.with_name('access-test.next')
        snapshot.write_text(json.dumps({'entries':[{**old,'ip':ip} for ip in (foreign_ip,domestic_ip)]}))
        snapshot.chmod(0o600);snapshot.replace(audit)
        def observed():
            result=self.web_request('api/access_recent')
            self.assertTrue(result['ok'],result)
            return {row['ip']:row for row in json.loads(result['body'])['entries']}
        restricted=observed()
        self.assertEqual((restricted[foreign_ip]['current_region'],restricted[foreign_ip]['current_reason'],
                          restricted[foreign_ip]['current_allowed']),('foreign','denied',False))
        self.assertEqual((restricted[domestic_ip]['current_region'],restricted[domestic_ip]['current_reason'],
                          restricted[domestic_ip]['current_allowed']),('CN','region',True))
        self.assertEqual(restricted[foreign_ip]['reason'],'disabled')
        job=self.web_request('public_apply',{**form,'mode':'apply','access_scope':''},True)['job']
        time.sleep(21)
        state=self.cli('web-job-status',job)
        self.assertTrue(state['pending'],state)
        schedule=self.cli('schedule-status')
        self.assertTrue(schedule['running'] and schedule['ticks']>=1,schedule)
        self.assertEqual(json.loads(owner.read_text())['pid'],pid)
        probe(403)
        deadline=time.monotonic()+4
        while True:
            denied=[entry for entry in observed().values() if entry['reason']=='denied']
            if denied: break
            self.assertLess(time.monotonic(),deadline,'Region denial was not recorded')
            time.sleep(.1)
        previous=denied[0]
        unrestricted=self.web_wait(job,seconds=105)
        release_delay()
        self.assertTrue(unrestricted['ok'] and unrestricted['runtime_applied'],unrestricted)
        reopened=observed()[previous['ip']]
        self.assertEqual((reopened['current_region'],reopened['current_reason'],
                          reopened['current_allowed']),('','disabled',True))
        self.assertEqual((reopened['reason'],reopened['time']),(previous['reason'],previous['time']))
        probe(200)
        deadline=time.monotonic()+35
        while self.cli('schedule-status')['status']=='running' and time.monotonic()<deadline:
            time.sleep(.2)
        self.cli('service-stop','--confirm')
        self.wait_service(lambda d:d['state']=='stopped')
        self.cli('service-quiescent')

    def test_web_region_preflight(self):
        import fcntl

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
            def log_message(self,*args):pass

        self.configured()
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        domains=('one.example.test','two.example.test')
        form={'mode':'save','public_service_count':'2'}
        for i,domain in enumerate(domains,1):
            row={'enabled':'1','https':'0','domain':domain,'target':f'http://127.0.0.1:{server.server_port}/service-{i}','external_port':str(18079+i)}
            form.update({f'public_service_{i}_{key}':value for key,value in row.items()})
        def apply(route,fields):
            return self.web_wait(self.web_request(route,fields,True)['job'],seconds=70)
        saved=apply('public_apply',form)
        self.assertTrue(saved['ok'],saved)
        services={r['domain']:r['web_id'] for r in self.web_request('public')['data']['services']}
        for i,domain in enumerate(domains,1):
            form[f'public_service_{i}_web_id']=services[domain]
        form['mode']='apply'

        store=Path('/etc/homegate/transactions')
        head=int((store/'current').read_text())
        count=len(list(store.glob('gen-*')))
        for revision in range(head+1,head+97-count):
            old=store/f'gen-{head}'
            new=store/f'gen-{revision}'
            shutil.copytree(old,new)
            parent=f'{revision-1}\n'.encode()
            (new/'parent').write_bytes(parent)
            manifest=new/'manifest'
            lines=manifest.read_text().splitlines()
            manifest.write_text('\n'.join(hashlib.sha256(parent).hexdigest()+'  parent' if line.endswith('  parent') else line for line in lines)+'\n')
        (store/'current').write_text(f'{head+96-count}\n')
        self.assertEqual(self.cli('config-status')['history_remaining'],0)

        active=apply('basic_apply',{'mode':'apply','enabled':'1'})
        self.assertTrue(active['ok'] and active['runtime_applied'],active)
        baseline=self.wait_service(lambda d:d['state']=='running')
        def probe(expected):
            for domain in domains:
                conn=http.client.HTTPConnection('127.0.0.1',self.proxy_port(domain),timeout=3)
                try:
                    conn.request('GET','/',headers={'Host':domain})
                    self.assertEqual(conn.getresponse().status,expected,domain)
                finally:
                    conn.close()
        probe(200)

        access=Path('/etc/homegate/access')
        access.mkdir(mode=0o700,exist_ok=True)
        cache=access/'CN.cidr'
        cache.write_text(f'HGREGION1|{int(time.time())-86400}|1|1\n10.1.0.0/16\n2001:0db8:0000:0000:0000:0000:0000:0000/32\n')
        cache.chmod(0o600)
        engine=STATE/'libexec/homegate/project/core/prototype/homegate-config-prototype.sh'
        original=engine.read_text()
        engine.write_text(original.replace('#!/bin/sh\n', '''#!/bin/sh
marker=/teststate/editor-fault
if [ "${1:-}:${2:-}" = --persistent:editor-check ] && [ -f /teststate/observe-editor ]; then
    touch /teststate/editor-entered
fi
if [ "${1:-}" = --persistent ] && [ -f "$marker" ] && [ "${2:-}" = "$(cat "$marker")" ]; then
    printf '%s\\n' '{"api_version":1,"ok":false,"phase":"config-transaction","error":"Editor candidate invalid"}'
    exit 1
fi
''',1))
        self.addCleanup(engine.write_text,original)
        fault=STATE/'editor-fault'
        cn={**form,'access_scope':'CN'}
        fault.write_text('editor-check')
        failed=apply('public_apply',cn)
        self.assertFalse(failed['ok'],failed)
        self.assertEqual(failed['failure_stage'],'editor-check')
        self.assertFalse(failed.get('runtime_stopped_for_save',False))
        self.assertEqual(self.wait_service(lambda d:d['state']=='running')['pid'],baseline['pid'])
        probe(200)
        fault.write_text('editor-preview')
        failed=apply('public_apply',cn)
        self.assertFalse(failed['ok'],failed)
        self.assertTrue(failed['runtime_restored'],failed)
        self.assertEqual(self.cli('config-status')['revision'],baseline['configuration_revision'])
        probe(200)
        fault.unlink()
        self.assertTrue(apply('public_apply',cn)['runtime_applied'])
        probe(403)
        baseline=self.wait_service(lambda d:d['state']=='running')
        unrestricted={**form,'access_scope':''}
        observed=STATE/'observe-editor'
        entered=STATE/'editor-entered'
        observed.touch()
        with Path('/var/run/homegate/frontend.lock').open('ab') as writer:
            fcntl.flock(writer,fcntl.LOCK_EX)
            job=self.web_request('public_apply',unrestricted,True)['job']
            deadline=time.monotonic()+10
            while not entered.exists() and time.monotonic()<deadline:
                time.sleep(.05)
            self.assertTrue(entered.exists(),'The web job did not reach the configuration check')
            time.sleep(5)
            self.assertTrue(self.cli('web-job-status',job)['pending'],'An ordinary writer hold outlasted the retry budget')
            self.assertEqual(json.loads(Path('/var/run/homegate/native-service.json').read_text())['pid'],baseline['pid'])
            self.assertEqual(int((store/'current').read_text()),baseline['configuration_revision'])
            probe(403)
        applied=self.web_wait(job,seconds=70)
        self.assertTrue(applied['ok'] and applied['runtime_applied'],applied)
        probe(200)
        observed.unlink()
        baseline=self.wait_service(lambda d:d['state']=='running')
        with Path('/var/run/homegate/frontend.lock').open('ab') as writer:
            fcntl.flock(writer,fcntl.LOCK_EX)
            refused=apply('public_apply',cn)
            self.assertFalse(refused['ok'],refused)
            self.assertEqual(refused['failure_stage'],'editor-busy',refused)
            self.assertEqual(refused.get('editor_stage'),'editor-check',refused)
            self.assertEqual(refused.get('editor_blocker'),'shared-writer',refused)
            self.assertFalse(refused.get('runtime_stopped_for_save',False),refused)
            self.assertEqual(json.loads(Path('/var/run/homegate/native-service.json').read_text())['pid'],baseline['pid'])
            self.assertEqual(int((store/'current').read_text()),baseline['configuration_revision'])
            probe(200)
        self.assertTrue(apply('public_apply',cn)['runtime_applied'])
        probe(403)
        baseline=self.wait_service(lambda d:d['state']=='running')
        old_cache=cache.read_bytes()
        download=STATE/'access-mode'
        download.write_text('truncated')
        refused=apply('access_update',{'region':'CN'})
        self.assertFalse(refused['ok'],refused)
        self.assertEqual(cache.read_bytes(),old_cache)
        self.assertEqual(self.wait_service(lambda d:d['state']=='running')['pid'],baseline['pid'])
        probe(403)
        download.write_text('large-mirror')
        updated=apply('access_update',{'region':'CN'})
        self.assertTrue(updated['ok'] and updated['runtime_applied'],updated)
        self.assertNotEqual(cache.read_bytes(),old_cache)
        self.assertGreater(Path('/var/run/homegate/access-update/download').stat().st_size,4*1024*1024)
        probe(200)
        baseline=self.wait_service(lambda d:d['state']=='running')
        first_cache=cache.read_bytes()
        same=apply('access_update',{'region':'CN'})
        self.assertEqual(same.get('access_region_state'),'cached',same)
        self.assertNotIn('runtime_start',same)
        self.assertEqual(same['access_region_updated'],updated['access_region_updated'])
        self.assertRegex(same['access_region_updated'],r'^\d{4}/\d{2}/\d{2} \d{2}:\d{2}$')
        self.assertEqual(cache.read_bytes(),first_cache)
        self.assertEqual(self.wait_service(lambda d:d['state']=='running')['pid'],baseline['pid'])
        denied=apply('access_save_rule',{'kind':'deny','rule_token':'127.0.0.1'})
        self.assertTrue(denied['ok'] and denied['runtime_applied'],denied)
        probe(403)
        removed=apply('access_delete_rule',{'kind':'deny','rule_token':'127.0.0.1'})
        self.assertTrue(removed['ok'] and removed['runtime_applied'],removed)
        probe(200)
        self.assertEqual(self.wait_service(lambda d:d['state']=='running')['pid'],baseline['pid'])
        download.write_text('alternate')
        second=apply('access_update',{'region':'CN'})
        self.assertTrue(second['ok'] and second['runtime_applied'],second)
        self.assertNotEqual(cache.read_bytes(),first_cache)
        self.assertTrue(cache.read_bytes().splitlines()[0].endswith(b'|2'))
        probe(403)
        before=cache.read_bytes()
        calls=(STATE/'access-calls').read_bytes()
        download.write_text('ok')
        limited=apply('access_update',{'region':'CN'})
        self.assertEqual(limited.get('access_region_state'),'limited',limited)
        self.assertNotIn('runtime_start',limited)
        self.assertEqual(cache.read_bytes(),before)
        self.assertEqual((STATE/'access-calls').read_bytes(),calls)
        header,ranges=before.split(b'\n',1)
        old_day=time.strftime('%Y%m%d',time.localtime(time.time()-86400)).encode()
        cache.write_bytes(b'|'.join(header.split(b'|')[:4]+[old_day,b'2'])+b'\n'+ranges)
        tomorrow=apply('access_update',{'region':'CN'})
        self.assertEqual(tomorrow.get('access_region_state'),'published',tomorrow)
        self.assertTrue(cache.read_bytes().splitlines()[0].endswith(b'|1'))
        probe(200)
        self.cli('service-stop','--confirm')
        self.wait_service(lambda d:d['state']=='stopped')
        self.cli('service-quiescent')
    def legacy_material(self):
        s=self.configured();self.certificate_config(s)
        pair=self.certificate_pair('legacy',date_case='current');root=Path('/etc/homegate/certs');root.mkdir(mode=0o700,exist_ok=True);p=root/'cert_a';p.mkdir(mode=0o700)
        for name,raw in zip(['fullchain.pem','privkey.pem'],pair):q=p/name;q.write_text(raw);q.chmod(0o600)
        return s,p,pair
    def test_cert_adopt(self):
        s,p,pair=self.legacy_material();self.cli('cert-adopt','cert_a','--confirm')
        self.assertTrue(self.cli('certificate-status','cert_a')['valid']);self.assertEqual((p/'privkey.pem').read_text(),pair[1]);self.assertTrue((p/'legacy-adopted').exists())
        neighbor=p.parent/'foreign';neighbor.mkdir(mode=0o700);(neighbor/'keep').write_text('foreign')
        result=self.web_wait(self.web_request('public_action',{'op':'cert_delete','id':'cert_a'},True)['job']);self.assertTrue(result['ok'],result)
        self.assertFalse(p.exists());self.assertEqual((neighbor/'keep').read_text(),'foreign');self.verify_unchanged()
    def test_cert_adopt_acme(self):
        self.acme_setup();pair=self.certificate_pair('legacy-acme',date_case='current')
        root=Path('/etc/homegate/certs');root.mkdir(mode=0o700,exist_ok=True);p=root/'cert_a';p.mkdir(mode=0o700)
        for name,value in zip(['fullchain.pem','privkey.pem'],pair):f=p/name;f.write_text(value);f.chmod(0o644 if name=='fullchain.pem' else 0o600)
        self.cli('cert-adopt','cert_a','--confirm');self.assertTrue(self.cli('certificate-status','cert_a')['valid']);self.assertFalse((STATE/'acme-fixture.json').exists());self.assertFalse(Path('/etc/homegate/transactions/ddns-authority').exists());self.verify_unchanged()
    def test_cert_ownership(self):
        s,p,pair=self.legacy_material();key=p/'privkey.pem';key.unlink();key.symlink_to(STATE/'foreign-private')
        failed=subprocess.run(['/usr/bin/homegate','cert-adopt','cert_a','--confirm'],capture_output=True,timeout=8);self.assertNotEqual(failed.returncode,0);self.assertFalse((p/'current').exists())
        key.unlink();key.write_text(pair[1]);key.chmod(0o600)
        if (p/'.pending').exists():self.cfg('cert_cancel',s,id='cert_a',consent='1')
        self.cli('cert-adopt','cert_a','--confirm');(p/'foreign-file').write_text('KEEP');(p/'foreign-file').chmod(0o600)
        result=self.web_wait(self.web_request('public_action',{'op':'cert_delete','id':'cert_a'},True)['job']);self.assertFalse(result['ok']);self.assertTrue(result['material_retained']);self.assertEqual((p/'foreign-file').read_text(),'KEEP')
        (p/'foreign-file').unlink();self.cli('cert-purge','cert_a','--confirm');self.assertFalse(p.exists());self.assertFalse(list(p.parent.glob('.purge-*')));self.verify_unchanged()
    def test_cli_arity(self):
        contract=json.loads((ROOT / 'docs/核心CLI合同.json').read_text(encoding='utf-8'))
        arities=contract['argument_counts']
        self.assertEqual(set(arities),set(contract['cli_commands']))
        for name,allowed in arities.items():
            for count in (0,5):
                if count not in allowed:
                    command=['/usr/bin/homegate',name,*(['extra']*count)]
                    result=subprocess.run(command,capture_output=True,timeout=3)
                    self.assertEqual(result.returncode,2,(name,count,result.returncode))
        for cmd in [['dns-check-private','/tmp/missing'],['dns-provider-status','missing'],['cert-import','missing','/tmp/a','/tmp/b']]:
            p=subprocess.run(['/usr/bin/homegate',*cmd],capture_output=True,timeout=8);self.assertEqual(p.returncode,1,(cmd,p.returncode))
        self.assertNotEqual(self.cli('version')['arch'],'all');self.verify_unchanged()
    def test_web_owner_refusal(self):
        self.configured()
        # Reproduce a status reader holding the freshly created owner lock
        # before the owner has acquired it. The real separate open-file
        # description holds the actual lock; no business lock is replaced.
        tool=STATE/'tools/flock';link=os.readlink(tool) if tool.is_symlink() else None;original=tool.read_bytes() if tool.exists() and link is None else None
        if tool.exists() or tool.is_symlink():tool.unlink()
        tool.write_text('''#!/usr/sbin/ash
parent=$(tr '\\000' ' ' < /proc/$PPID/cmdline)
case "$1:${2:-}:$parent" in
 '-n:9:/bin/ash /usr/libexec/homegate/native-web.sh owner '*)
  if mkdir /teststate/owner-probe-once 2>/dev/null;then
   path=$(readlink /proc/$$/fd/9)
   hold=.20;[ ! -e /teststate/owner-probe-long ] || hold=2
   (exec 9>&-;exec 3>>"$path";/usr/sbin/busybox flock 3 || exit 1;touch /teststate/owner-probe-ready;/usr/sbin/busybox sleep "$hold") </dev/null >/dev/null 2>&1 &
   tries=0;while [ ! -e /teststate/owner-probe-ready ];do tries=$((tries+1));[ "$tries" -lt 100 ] || exit 1;/usr/sbin/busybox sleep .01;done
  fi;;
esac
exec /usr/sbin/busybox flock "$@"
''');tool.chmod(0o755)
        try:
            result=self.web_wait(self.web_request('maintenance_apply',{'mode':'save','log_max_lines':'2049'},True)['job'])
            self.assertTrue(result['ok'],result);self.assertTrue((STATE/'owner-probe-ready').exists());self.assertIn("option log_max_lines '2049'",Path('/etc/config/homegate').read_text())
            (STATE/'owner-probe-ready').unlink();(STATE/'owner-probe-once').rmdir();(STATE/'owner-probe-long').touch()
            before=Path('/etc/config/homegate').read_bytes()
            result=self.web_wait(self.web_request('maintenance_apply',{'mode':'save','log_max_lines':'2050'},True)['job'])
            self.assertFalse(result['ok']);self.assertIs(result['started'],False);self.assertEqual(result['error_code'],'preflight')
            self.assertEqual(Path('/etc/config/homegate').read_bytes(),before)
        finally:
            tool.unlink()
            if link is not None:tool.symlink_to(link)
            elif original is not None:tool.write_bytes(original);tool.chmod(0o755)
        before=Path('/etc/config/homegate').read_bytes();launcher=STATE/'tools/lua';raw=launcher.read_text()
        launcher.write_text('#!/bin/sh\nif [ "$1" = /usr/libexec/homegate/project/core/prototype/worker-process.lua ] && [ "${2:-}" = info ] && [ "${4:-}" = none ];then exit 73;fi\n'+raw)
        try:
            job=self.web_request('basic_apply',{'mode':'save','https_port':'450'},True)['job'];result=self.web_wait(job);self.assertFalse(result['ok']);self.assertNotIn('uncertain',result)
        finally:launcher.write_text(raw)
        self.assertEqual(Path('/etc/config/homegate').read_bytes(),before);self.verify_unchanged()
    def test_cert_purge_resume(self):
        s,p,pair=self.legacy_material();self.cli('cert-adopt','cert_a','--confirm')
        # Unknown extra content forces the actual controller to retain material.
        f=p/'keep';f.write_text('KEEP');f.chmod(0o600)
        result=self.web_wait(self.web_request('public_action',{'op':'cert_delete','id':'cert_a'},True)['job']);self.assertFalse(result['ok']);f.unlink()
        shim=STATE/'purge-interrupt.lua';shim.write_text("local fs=require('nixio.fs');local original=fs.unlink;local count=0;fs.unlink=function(p)if p:find('/.purge-cert_a/',1,true)then count=count+1;if count==2 then os.exit(75)end end;return original(p)end;local path=table.remove(arg,1);arg[0]=path;assert(loadfile(path))(unpack(arg))\n")
        launcher=STATE/'tools/lua';raw=launcher.read_text();launcher.write_text('#!/bin/sh\nif [ "$1" = /usr/libexec/homegate/native-certificates.lua ];then exec /usr/bin/lua5.1 /teststate/lua-runner.lua /teststate/purge-interrupt.lua "$@";fi\n'+raw)
        try:
            failed=subprocess.run(['/usr/bin/homegate','cert-purge','cert_a','--confirm'],capture_output=True,timeout=10);self.assertNotEqual(failed.returncode,0)
        finally:launcher.write_text(raw)
        self.assertTrue((p.parent/'.purge-cert_a').is_dir());self.assertTrue((p.parent/'.purge-cert_a.json').is_file())
        self.cli('cert-purge','cert_a','--confirm');self.assertFalse(list(p.parent.glob('.purge-*')));self.assertFalse(p.exists());self.verify_unchanged()

class Deployment(unittest.TestCase):
    def test_transition_kit_source_and_payload(self):
        # Synthetic containers exercise the inspector; no SDK/package build.
        import io,tarfile
        from native_transition import prepare_kit,module,NAMES
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);feed=root/'feed';stage_package(ROOT,feed);packages=root/'packages';packages.mkdir()
            translated=root/'translated';po=module(ROOT/'project/luci/common/tools/po2lmo.py','native_test_po');po.build(feed/'po/zh_Hans/homegate.po',translated)
            make=(feed/'Makefile').read_text();version='1.3.0-r'+(ROOT/'RELEASE').read_text().strip()
            def archive(files):
                out=io.BytesIO()
                with tarfile.open(fileobj=out,mode='w:gz') as t:
                    for name,raw,mode in files:
                        item=tarfile.TarInfo(name);item.size=len(raw);item.mode=mode;t.addfile(item,io.BytesIO(raw))
                return out.getvalue()
            for name,part in zip(NAMES,('core','web','translation')):
                body=[(p.relative_to(feed/'payload'/part).as_posix(),p.read_bytes(),p.stat().st_mode&0o777) for p in (feed/'payload'/part).rglob('*') if p.is_file()] if part!='translation' else [('usr/lib/lua/luci/i18n/homegate.zh-cn.lmo',translated.read_bytes(),0o644)]
                dependencies=('homegate-core (= '+version+')' if part=='web' else
                              'homegate-core (= '+version+'), luci-app-homegate (= '+version+')' if part=='translation' else 'busybox')
                control=[('control',('Package: '+name+'\nVersion: '+version+'\nArchitecture: all\nDepends: '+dependencies+'\n').encode(),0o644)]
                hooks={'core':('preinst','prerm','postinst','postrm'),'web':('postinst','postrm')}
                for hook in hooks.get(part,()):
                    definition=make.split(f'define Package/{name}/{hook}\n',1)[1].split('\nendef',1)[0]
                    body_bytes=(definition.replace('$$','$').strip()+'\n').encode()
                    if hook=='prerm':
                        control.append(('prerm-pkg',body_bytes,0o755))
                        body_bytes=(feed/'tools/homegate-core.prerm').read_bytes()
                    control.append((hook,body_bytes,0o755))
                container=archive([('debian-binary',b'2.0\n',0o644),('control.tar.gz',archive(control),0o644),('data.tar.gz',archive(body),0o644)])
                (packages/(name+'.ipk')).write_bytes(container)
            result=prepare_kit(ROOT,packages,root/'kit');self.assertEqual(len(result['sha256']),6);self.assertEqual((root/'kit').stat().st_mode&0o777,0o700)
            for p in (root/'kit').iterdir():self.assertEqual(p.stat().st_mode&0o777,0o600)
            bad=packages/'homegate-core.ipk';blob=bad.read_bytes();bad.write_bytes(blob[:-40])
            with self.assertRaises(Exception):prepare_kit(ROOT,packages,root/'bad-kit')
            self.assertFalse((root/'bad-kit').exists())
    def test_native_SDK_lifecycle_dispatchers(self):
        # Exercise the real SDK layout and reject wrapper/body injection,
        # missing/duplicate bodies and archive owner/mode substitutions.
        import io,tarfile
        from native_transition import verify_lifecycle_hooks
        with tempfile.TemporaryDirectory() as work:
            feed=Path(work)/'feed';stage_package(ROOT,feed);make=(feed/'Makefile').read_text();files={}
            prerm_dispatcher=(feed/'tools/homegate-core.prerm').read_bytes()
            for hook in ('preinst','prerm','postinst','postrm'):
                wanted=(make.split('define Package/homegate-core/'+hook+'\n')[1].split('\nendef')[0].replace('$$','$').strip()+'\n').encode()
                if hook in ('prerm','postinst'):
                    wrapper=b'#!/bin/sh\n'
                    if hook=='postinst':wrapper+=b'[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0\n'
                    wrapper+=b'[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0\n. ${IPKG_INSTROOT}/lib/functions.sh\ndefault_'+hook.encode()+b' $0 $@\n'
                    files[hook]=prerm_dispatcher if hook=='prerm' else wrapper
                    files[hook+'-pkg']=wanted
                else:files[hook]=wanted
            def archive(rows,unsafe=None):
                out=io.BytesIO()
                with tarfile.open(fileobj=out,mode='w:gz') as t:
                    for name,raw in rows:
                        item=tarfile.TarInfo('./'+name);item.size=len(raw);item.mode=0o755
                        if unsafe=='owner' and name=='prerm-pkg':item.uid=65534
                        if unsafe=='mode' and name=='prerm-pkg':item.mode=0o644
                        t.addfile(item,io.BytesIO(raw))
                return out.getvalue()
            good=list(files.items());result=verify_lifecycle_hooks(archive(good),make,prerm_dispatcher=prerm_dispatcher)
            self.assertEqual(result['prerm'],'HomeGate-live-dispatcher-and-exact-pkg-body')
            old_prerm=files['postinst'].replace(b'[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0\n',b'').replace(b'default_postinst',b'default_prerm')
            cases=[([(n,b'exit 0\n'+v if n=='prerm' else v) for n,v in good],None),
                   ([(n,old_prerm if n=='prerm' else v) for n,v in good],None),
                   ([(n,v+b'echo injected\n' if n=='postinst-pkg' else v) for n,v in good],None),
                   ([(n,v) for n,v in good if n!='prerm-pkg'],None),
                   (good+[('prerm-pkg',files['prerm-pkg'])],None),(good,'owner'),(good,'mode')]
            for rows,unsafe in cases:
                with self.subTest(unsafe=unsafe,rows=[n for n,_ in rows]):
                    with self.assertRaises(ValueError):verify_lifecycle_hooks(archive(rows,unsafe),make,prerm_dispatcher=prerm_dispatcher)
    def test_source_package_tree(self):
        with tempfile.TemporaryDirectory() as work:
            dest=Path(work)/'feed';stage_package(ROOT,dest);make=(dest/'Makefile').read_text()
            self.assertNotIn('@HOMEGATE_',make);self.assertIn('BuildPackage,homegate-core',make);self.assertIn('CONFLICTS:=homegate homegate-engineering-core',make)
            for name in ['preinst','prerm','postinst','postrm']:
                body=make.split('define Package/homegate-core/'+name+'\n')[1].split('\nendef')[0].replace('$$','$')
                p=subprocess.run(['busybox','ash','-n'],input=body.encode(),capture_output=True);self.assertEqual(p.returncode,0,(name,p.stderr))
            self.assertEqual((dest/'payload/core/etc/config/homegate').stat().st_mode&0o777,0o600)
            self.assertEqual((dest/'payload/core/usr/bin/homegate').read_bytes(),payload(ROOT)['usr/bin/homegate'])
            self.assertFalse(list(dest.rglob('*.ipk')))
    def test_native_exact_dependencies(self):
        from native_transition import verify_version_dependencies
        version=(ROOT/'VERSION').read_text().strip()+'-r'+(ROOT/'RELEASE').read_text().strip()
        for package,required in [('luci-app-homegate',['homegate-core']),('luci-i18n-homegate-zh-cn',['homegate-core','luci-app-homegate'])]:
            depends=', '.join(n+' (= '+version+')' for n in required)
            verify_version_dependencies({'name':package,'depends':'libc, '+depends},version)
            for bad in [depends.replace(' (= '+version+')',''),depends.replace('(= ','(>= '),depends.replace(version,'1.3.0-r1'), 'busybox']:
                with self.assertRaises(ValueError):verify_version_dependencies({'name':package,'depends':bad},version)
    def test_actual_payload_and_grammar(self):
        from lupa.lua51 import LuaRuntime
        lua=LuaRuntime();files=payload(ROOT)
        self.assertIn('usr/bin/homegate',files)
        for name,raw in files.items():
            self.assertNotIn(b'/etc/homegate-engineering',raw,name);self.assertNotIn(b'/usr/bin/homegate-engineering',raw,name)
            if name.endswith('.sh') or name=='usr/bin/homegate':
                p=subprocess.run(['busybox','ash','-n'],input=raw,capture_output=True);self.assertEqual(p.returncode,0,(name,p.stderr))
            elif name.endswith('.lua'):lua.compile(raw)
        self.assertIn(b'service_actions_enabled=false',files['usr/libexec/homegate/project/core/prototype/homegate-config-prototype.sh'])
        self.assertIn(b'HG_NATIVE_NAT',files['usr/libexec/homegate/project/core/prototype/homegate-firewall.lua'])
        self.assertTrue(files['usr/bin/homegate'].startswith(b'#!/bin/sh\n'))
        for p in (ROOT/'packaging/production').iterdir():
            if p.suffix=='.lua':lua.compile(p.read_bytes())
            if p.suffix=='.sh':
                r=subprocess.run(['busybox','ash','-n',str(p)],capture_output=True);self.assertEqual(r.returncode,0,(p.name,r.stderr))

def main():
    global NGINX,FIXTURE,PROXY,INSTALLED,WOL,WOL_FIXTURE,ACTIONS
    groups=['migration','backup','rollback','recovery','cold_config_recovery','security','diagnostics',
            'daemon','daemon_ddns','daemon_source','daemon_security','daemon_web','daemon_acme','daemon_acme_unknown',
            'daemon_proxy','daemon_idle_firewall','daemon_management','package_source','cli_compat','cli_acme','cli_ca_logs','cli_acme_unknown','cli_acme_all','cli_acme_legacy_account_preflight','cli_acme_legacy_account_import',
            'transition_source','transition_identity','web_forms','web_http','web_online_update','web_security','web_public','web_certificate',
            'web_acme','web_unknown','web_admission','web_apply','web_save_then_disable','cert_adopt','cert_ownership',
            'cli_arity','web_owner_refusal','cert_purge_resume','web_reapply','web_apply_ddns','web_apply_proxy',
            'cert_adopt_acme','cli_reports','cli_selftest','cli_ddns','cli_ddns_unknown','cli_ddns_batch','cli_queue',
            'cli_actions','web_access_actions','web_maintenance_actions','web_reset_running','web_reset_aliyun','web_reset_diagnostic','cli_firewall','daemon_component_failure',
            'daemon_maintenance','daemon_certificate_retry','web_certificate_environment','web_region_after_start','web_region_preflight']
    proxy_groups=('daemon_proxy','daemon_idle_firewall','daemon_management','web_apply_proxy','cli_firewall','daemon_component_failure','daemon_maintenance','daemon_certificate_retry','web_certificate_environment','web_region_after_start','web_region_preflight','web_reset_running')
    p=argparse.ArgumentParser();p.add_argument('--runtime-dir',type=Path,default=ROOT/'build/rpcd');p.add_argument('--http-runtime-dir',type=Path,default=ROOT/'build/uhttpd');p.add_argument('--luci-runtime-dir',type=Path,default=ROOT/'build/luci');p.add_argument('--nginx-runtime-dir',type=Path,default=NGINX);p.add_argument('--nginx-fixture-dir',type=Path,default=FIXTURE);p.add_argument('--wol-runtime-dir',type=Path,default=WOL);p.add_argument('--wol-fixture-dir',type=Path,default=WOL_FIXTURE);p.add_argument('--installed-root',type=Path);p.add_argument('--inside-net');p.add_argument('--inside-uid');p.add_argument('--group',choices=['deployment',*groups]);a=p.parse_args()
    NGINX=a.nginx_runtime_dir.resolve();FIXTURE=a.nginx_fixture_dir.resolve();PROXY=a.group in proxy_groups;INSTALLED=a.installed_root.resolve() if a.installed_root else None;WOL=a.wol_runtime_dir.resolve();WOL_FIXTURE=a.wol_fixture_dir.resolve();ACTIONS=a.group in ACTION_GROUPS
    if a.group=='deployment':
        suite=unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case) for case in (Deployment,WANRecovery))
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    rpc.WORK,luci.HTTP,luci.LUA=a.runtime_dir.resolve(),a.http_runtime_dir.resolve(),a.luci_runtime_dir.resolve();web.BASE,web.PAGE,luci.BASE,luci.PAGE=BASE,PAGE,BASE,PAGE
    if a.inside_net:
        rpc.OUTER_NET,rpc.OUTER_UID=a.inside_net,a.inside_uid
        if INSTALLED:
            receipt=json.loads((STATE/'native-package-stage.json').read_text())
            for name,h in receipt['files_sha256'].items():
                if name.startswith('usr/libexec/homegate/') or name=='usr/bin/homegate':
                    assert hashlib.sha256(Path('/'+name).read_bytes()).hexdigest()==h,name
            print('PACKAGE_EXECUTION:'+json.dumps({'installed_root':str(INSTALLED),'verified_files':len(receipt['files_sha256']),'SDK_translation_bytes_verified':True,'AArch64_dependency_binaries_executed':False}),flush=True)
        return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Native('test_'+a.group)])).wasSuccessful() else 1
    for group in [a.group] if a.group else groups:
        PROXY=group in proxy_groups
        ACTIONS=group in ACTION_GROUPS
        if ACTIONS:
            spec=importlib.util.spec_from_file_location('native_wol',ROOT/'scripts/prepare-wol.py');component=importlib.util.module_from_spec(spec);spec.loader.exec_module(component);component.validate(WOL)
            data=json.loads((WOL_FIXTURE/'metadata.json').read_text());assert data['source_sha256']==hashlib.sha256((ROOT/'scripts/wol-syscall-fixture.c').read_bytes()).hexdigest() and data['library_sha256']==hashlib.sha256((WOL_FIXTURE/'transport.so').read_bytes()).hexdigest()
        if PROXY:
            spec=importlib.util.spec_from_file_location('native_nginx',ROOT/'scripts/prepare-nginx.py');runtime=importlib.util.module_from_spec(spec);spec.loader.exec_module(runtime);runtime.validate_runtime(NGINX)
            runtime.validate_fixture(FIXTURE)
        def state_setup(s):
            setup_state(s,bin_ubus=group in ('web_maintenance_actions','web_reset_diagnostic','web_apply','web_save_then_disable','cli_compat')+FIRMWARE_JOB_GROUPS,
                        switchable_setsid=group in ('cli_compat','cli_actions','web_reset_diagnostic')+FIRMWARE_JOB_GROUPS,
                        cold_config=group=='cold_config_recovery',management_dns=group=='daemon_management',
                        account_import=group=='cli_acme_legacy_account_import')
        result=rpc.isolated(rpc.WORK,guest_script=Path(__file__).resolve(),guest_timeout={'daemon_maintenance':190,'web_certificate_environment':190,'web_apply_proxy':130,'web_acme':120,'web_region_preflight':240,'web_region_after_start':240,'web_reset_running':160}.get(group,90),
          extra_ro=((luci.HTTP,luci.LUA,NGINX,FIXTURE) if PROXY else (luci.HTTP,luci.LUA))+((INSTALLED,) if INSTALLED else ())+((WOL,WOL_FIXTURE) if ACTIONS else ()),
          extra_mounts=lambda s:(((s/'luci-library',luci.LUA/'prefix/lib/lua/luci'),) if INSTALLED else ())+((Path('/etc/ssl'),'/etc/ssl'),(Path('/usr/bin'),'/fixture-host-bin'),(s/'usr-bin','/usr/bin'),(s/'controllers',luci.LUA/'prefix/lib/lua/luci/controller'),(s/'models',luci.LUA/'prefix/lib/lua/luci/model'),(s/'libexec','/usr/libexec'),(s/'tools','/usr/sbin'),(s/'curl-fixture','/usr/bin/curl'))+(((s/'i18n',luci.LUA/'prefix/lib/lua/luci/i18n'),) if INSTALLED else ())+(((s/'wol-sys-net','/sys/class/net'),) if ACTIONS else ())+(((s/'boot-id','/proc/sys/kernel/random/boot_id'),) if group=='cold_config_recovery' else ()),
          extra_rw_mounts=lambda s:((s/'etc/rc.d','/etc/rc.d'),(s/'var-log','/var/log'),(s/'etc/.homegate-transition','/etc/.homegate-transition'),(s/'etc/homegate','/etc/homegate'),(s/'etc/homegate-engineering','/etc/homegate-engineering'),(s/'etc/config','/etc/config')),
          state_setup=state_setup,guest_args=['--http-runtime-dir',str(luci.HTTP),'--luci-runtime-dir',str(luci.LUA),'--nginx-runtime-dir',str(NGINX),'--nginx-fixture-dir',str(FIXTURE),'--wol-runtime-dir',str(WOL),'--wol-fixture-dir',str(WOL_FIXTURE),'--group',group]+(['--installed-root',str(INSTALLED)] if INSTALLED else []))
        if result:return result
    return 0
if __name__=='__main__':sys.exit(main())
