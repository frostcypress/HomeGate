-- Inspect legacy account material without running the client or publishing state.
local base=assert(arg[0]:match('^(.*)/[^/]+$'))
local proto=base..'/project/core/prototype/'
local codec=assert(loadfile(base..'/project/luci/lua/luasrc/model/homegate/backup.lua'))()
local strict=assert(loadfile(proto..'cloudflare-codec.lua'))('library')
local crypto=assert(loadfile(base..'/native-acme-account-crypto.lua'))()
local fs=require('nixio.fs')
local nx=require('nixio')

local root='/etc/homegate/acme'
local store='/etc/homegate/transactions'
local report={api_version=1,phase='acme-legacy-account-preflight',effect='none',write_ready=false,ca_account_verified=false}
local snapshot=arg[2]=='snapshot' or arg[2]=='publish'
local binding
local function importer()return assert(loadfile(base..'/native-acme-account-import.lua'))() end

if arg[2]=='recover' and arg[1]=='recover' and not arg[3] then
    local ok,counts=pcall(function()return importer().recover()end)
    report.phase='acme-legacy-account-recover'
    report.ok=ok
    report.status=ok and 'clear' or 'blocked'
    if ok then
        report.recovery=counts
        if counts.rolled_back+counts.committed+counts.cleaned>0 then report.status='recovered';report.effect='applied' end
    else
        report.reason='account_import_recovery_pending'
    end
    io.write(codec.json(report),'\n')
    os.exit(ok and 0 or 4)
end

local function private_dir(path)
    local st=fs.lstat(path)
    assert(st and st.type=='dir' and st.uid==0 and st.modedec==700)
end

local function read_private(path,limit)
    local before=fs.lstat(path)
    if not before then return nil end
    assert(before.type=='reg' and before.uid==0 and before.nlink==1 and before.modedec==600 and before.size<=limit)
    local fd=assert(io.open(path,'rb'))
    local data=fd:read(limit+1) or ''
    assert(fd:close())
    local after=assert(fs.lstat(path))
    assert(after.dev==before.dev and after.ino==before.ino and after.size==before.size and
        after.mtime==before.mtime and after.modedec==600 and after.uid==0 and after.nlink==1 and #data==before.size)
    return data
end

local function key_fingerprint(pem)
    local jwk=crypto.public_jwk(pem)
    if not jwk then return nil end
    return crypto.base64url(crypto.digest(codec.json(jwk))),jwk
end

local function valid_account_url(value,directory)
    if type(value)~='string' or #value>2048 or value:find('[^a-zA-Z0-9_~%.:/=&%%%-]') then return false end
    local host,resource=value:match('^https://([^/]+)/(.+)$')
    return resource~=nil and host==directory:match('^https://([^/]+)/')
end

local function settings(data,allowed)
    local out={}
    for line in (data..'\n'):gmatch('([^\n]*)\n') do
        if line:match('%S') and not line:match('^%s*#') then
            local name,value=line:match("^([A-Z_][A-Z_0-9]*) *= *'([^']*)'$")
            assert(name and allowed[name] and out[name]==nil and not value:find('%c'))
            out[name]=value
        end
    end
    return out
end

local account_fields={ACCOUNT_EMAIL=true,DEFAULT_ACME_SERVER=true,USER_PATH=true,AUTO_UPGRADE=true,
    UPGRADE_HASH=true,LOG_FILE=true,LOG_LEVEL=true,SYS_LOG=true,DEBUG=true}
local ca_fields={ACCOUNT_URL=true,CA_KEY_HASH=true,CA_EMAIL=true,CA_EAB_KEY_ID=true,CA_EAB_HMAC_KEY=true}
local account_files={['account.key']=16384,['account.json']=65536,['ca.conf']=16384}

local function inspect_destination(home,selected,legacy_fingerprint,legacy_url,observed)
    if not fs.lstat(home) then return 'requires_ca_account_proof' end
    private_dir(home)
    -- acme.sh initializes its CA paths before applying the explicit --server.
    -- Only the pinned default and selected directory are recognized here.
    local default=assert(codec.acme_directory('zerossl','production'))
    local account_data=read_private(home..'/account.conf',16384)
    local account=settings(account_data or '',account_fields)
    assert(not account.DEFAULT_ACME_SERVER or account.DEFAULT_ACME_SERVER==default or account.DEFAULT_ACME_SERVER==selected)
    local active=(account.DEFAULT_ACME_SERVER or default):sub(9)
    if observed then
        observed.home=home;observed.active=active
        if account_data then observed.account=crypto.base64url(crypto.digest(account_data)) end
    end
    local leaves={[selected:sub(9)]=true,[default:sub(9)]=true}
    for name in assert(fs.dir(home)) do
        assert(name=='.' or name=='..' or name=='account.conf' or name=='ca')
    end
    if not fs.lstat(home..'/ca') then return 'requires_ca_account_proof' end
    local occupied=false
    local function inspect(path,relative)
        private_dir(path)
        if observed then observed['dir/'..relative]=true end
        local files={}
        for name in assert(fs.dir(path)) do
            if name~='.' and name~='..' then
                if leaves[relative] then
                    assert(account_files[name] and relative==active)
                    files[name]=assert(read_private(path..'/'..name,account_files[name]))
                    if observed then observed[relative..'/'..name]=crypto.base64url(crypto.digest(files[name])) end
                else
                    local child=relative=='' and name or relative..'/'..name
                    local allowed=false
                    for leaf in pairs(leaves) do
                        if child==leaf or leaf:sub(1,#child+1)==child..'/' then allowed=true end
                    end
                    assert(allowed);inspect(path..'/'..name,child)
                end
            end
        end
        if next(files) then
            assert(not occupied and files['account.key'] and files['ca.conf'])
            local ca=settings(files['ca.conf'],ca_fields)
            assert(ca.ACCOUNT_URL==legacy_url and key_fingerprint(files['account.key'])==legacy_fingerprint)
            assert(not ca.CA_KEY_HASH or ca.CA_KEY_HASH==nx.bin.b64encode(crypto.digest(files['account.key'])))
            occupied=true
        end
    end
    inspect(home..'/ca','')
    return occupied and 'existing_binding_matches' or 'requires_ca_account_proof'
end

local function preflight()
    local id=arg[1]
    assert(id and #id<=64 and id:match('^[a-zA-Z0-9_-]+$') and (not arg[2] or snapshot) and not arg[3])
    if snapshot then
        assert(fs.stat(arg[2]=='publish' and '/proc/self/fd/0' or '/proc/self/fd/1','type')=='fifo')
    end
    report.certificate=id
    local raw_revision=assert(read_private(store..'/current',10))
    assert(raw_revision:match('^[1-9][0-9]*\n$') and #raw_revision<=10)
    report.configuration_revision=tonumber(raw_revision)
    local source=assert(read_private('/etc/config/homegate',262144))
    local generation=store..'/gen-'..raw_revision:sub(1,-2)
    private_dir(generation)
    if source~=read_private(generation..'/public.conf',262144) then return 'blocked','configuration_source_mismatch' end
    local configuration=assert(codec.private_configuration(source))
    local values
    for _,section in ipairs(configuration.configuration) do
        if section.kind=='certificate' and section.name==id then values=section.values;break end
    end
    if not values or values.source~='acme' then return 'blocked','acme_certificate_required' end
    local directory=assert(codec.acme_directory(values.ca,values.environment))
    report.ca=values.ca;report.environment=values.environment
    if not fs.lstat(root) then return 'blocked','legacy_key_missing' end
    private_dir(root)
    local pem=read_private(root..'/account.key',1024)
    if not pem then return 'blocked','legacy_key_missing' end
    if not pem:match('^%-%-%-%-%-BEGIN EC PRIVATE KEY%-%-%-%-%-\n[A-Za-z0-9+/=\n]+%-%-%-%-%-END EC PRIVATE KEY%-%-%-%-%-\n?$') then
        return 'blocked','legacy_key_invalid'
    end
    local fingerprint,jwk=key_fingerprint(pem)
    if not fingerprint then return 'blocked','legacy_key_invalid' end
    local accounts=root..'/accounts'
    if not fs.lstat(accounts) then return 'blocked','legacy_metadata_missing' end
    private_dir(accounts)
    local raw=read_private(accounts..'/'..nx.bin.hexlify(crypto.digest(directory))..'.json',8192)
    if not raw then return 'blocked','legacy_metadata_missing' end
    local metadata=strict.parse(raw)
    if type(metadata)~='table' then return 'blocked','legacy_metadata_invalid' end
    for key in pairs(metadata) do
        if key~='directory' and key~='kid' and key~='jwk_thumbprint' then return 'blocked','legacy_metadata_invalid' end
    end
    if metadata.directory~=directory then return 'blocked','legacy_directory_mismatch' end
    if metadata.jwk_thumbprint~=fingerprint then return 'blocked','legacy_key_mismatch' end
    if not valid_account_url(metadata.kid,directory) then return 'blocked','legacy_account_origin_mismatch' end
    local home=accounts..'/'..values.ca..'-'..values.environment
    local eab
    if values.ca=='zerossl' then
        local profile=crypto.command('lua','',32,proto..'homegate-acme.lua','eab-profile')
        if not profile then return 'blocked','eab_profile_unavailable' end
        if profile~='original' then
            assert(#profile==32 and profile:match('^[a-f0-9]+$'));home=home..'-'..profile
        end
        if snapshot then eab=crypto.base64url(crypto.digest(assert(read_private(root..'/zerossl-eab.json',2048)))) end
    end
    local journal=root..'/account-imports'
    if fs.lstat(journal) then
        private_dir(journal)
        if fs.lstat(journal..'/'..home:match('[^/]+$')) then return 'blocked','account_import_recovery_pending' end
    end
    local observed=snapshot and {} or nil
    local ok,status=pcall(inspect_destination,home,directory,fingerprint,metadata.kid,observed)
    if not ok then return 'blocked','destination_conflict' end
    if snapshot then
        binding={pem=pem,jwk=jwk,directory=directory,account_url=metadata.kid,home=home,destination=observed,
            source=crypto.base64url(crypto.digest(source)),metadata=crypto.base64url(crypto.digest(raw)),
            identity=crypto.base64url(crypto.digest(assert(read_private(store..'/identity',512)))),eab=eab}
    end
    return status
end

local ok,status,reason=pcall(preflight)
report.status=ok and status or 'blocked'
report.reason=ok and reason or (not ok and 'observation_unavailable' or nil)
report.ok=report.status~='blocked'
if report.ok and snapshot then report.binding=binding end
if arg[2]=='publish' then
    local proof=io.stdin:read(66)
    local valid=report.ok and proof==nx.bin.hexlify(crypto.digest(codec.json(report)..'\n'))..'\n'
    local written,outcome,issue
    if valid then written,outcome,issue=pcall(function()return importer().publish(binding,status)end) end
    report.binding=nil
    report.phase='acme-legacy-account-import'
    report.ok=written==true and outcome~=nil
    report.status=report.ok and outcome or 'blocked'
    report.ca_account_verified=report.ok
    report.effect=outcome=='imported' and 'applied' or 'none'
    if not report.ok then
        report.reason=issue or (not valid and 'local_state_changed' or 'account_import_recovery_pending')
    end
    io.write(codec.json(report),'\n')
    os.exit(report.ok and 0 or 4)
end
io.write(codec.json(report),'\n')
os.exit(report.ok and 0 or 1)
