-- This module runs under the existing frontend and supervisor locks.
local base=assert(arg[0]:match('^(.*)/[^/]+$'))
local codec=assert(loadfile(base..'/project/luci/lua/luasrc/model/homegate/backup.lua'))()
local strict=assert(loadfile(base..'/project/core/prototype/cloudflare-codec.lua'))('library')
local crypto=assert(loadfile(base..'/native-acme-account-crypto.lua'))()
local nx=require('nixio')
local fs=require('nixio.fs')
require('nixio.util')
local root='/etc/homegate/acme'
local journal='account-imports'
local retired=journal..'/retired'
local executable='/usr/libexec/homegate-atomic/rename'
local default=assert(codec.acme_directory('zerossl','production')):sub(9)
local M={}

local function path(p)return root..'/'..p end
local function exists(p)return fs.lstat(path(p))~=nil end
local function digest(s)return nx.bin.hexlify(crypto.digest(s)) end
local function hex(s,n)return type(s)=='string' and #s==n and s:match('^[0-9a-f]+$')~=nil end
local function dh(p)
    local st=assert(fs.lstat(path(p)))
    assert(st.type=='dir' and st.modedec==700 and st.uid==0)
    return st
end
local function names(p)
    dh(p)
    local out={}
    for name in assert(fs.dir(path(p))) do
        if name~='.' and name~='..' then
            out[#out+1]=name
            assert(#out<=16)
        end
    end
    table.sort(out)
    return out
end
local function sync(p)
    assert(crypto.command('fsync','',0,p=='' and root or path(p)))
end
local function parent(p)return assert(p:match('^(.*)/[^/]+$')) end
local function mkdir(p)
    assert(fs.mkdir(path(p),'700'))
end
local function ensure(p)
    if not exists(p) then
        mkdir(p)
        sync(p)
        sync(p:match('^(.*)/[^/]+$') or '')
    end
    dh(p)
end
local function read(p,limit)
    local st=assert(fs.lstat(path(p)))
    assert(st.type=='reg' and st.uid==0 and st.modedec==600 and st.nlink==1 and st.size<=limit)
    local f=assert(io.open(path(p),'rb'))
    local body=f:read(limit+1) or ''
    assert(f:close())
    local after=assert(fs.lstat(path(p)))
    assert(st.ino==after.ino and st.dev==after.dev and st.size==after.size and st.mtime==after.mtime and #body==st.size)
    return body
end
local function put(p,body)
    local f=assert(nx.open(path(p),nx.open_flags('wronly','creat','excl'),'600'))
    assert(f:writeall(body)==#body)
    assert(f:close())
    sync(p)
end
local function move(src,dest,exchange)
    local _,code=crypto.process(executable,'',0,{exchange and 'exchange' or 'noreplace',src,dest})
    assert(code==0)
end
local function get(work,name)
    if not exists(work..'/'..name) then return nil end
    return assert(strict.parse(read(work..'/'..name,8192)))
end
local function save(work,name,data)
    local p=work..'/'..name
    put(p..'.next',codec.json(data)..'\n')
    move(p..'.next',p,false)
    sync(work)
end

local function scope_directory(scope)
    if scope=='letsencrypt-production' then return codec.acme_directory('letsencrypt','production'):sub(9) end
    if scope=='letsencrypt-staging' then return codec.acme_directory('letsencrypt','staging'):sub(9) end
    if scope=='zerossl-production' or hex(scope:match('^zerossl%-production%-(.+)$'),32) then return default end
end
local function prefix(value,base)return value==base or value:sub(1,#base+1)==base..'/' end
local function leaf_paths(scope)
    local selected=assert(scope_directory(scope))
    local p='accounts/'..scope..'/ca/'
    return p..default,p..selected
end
local function suffix(plan,scope)
    assert(type(plan.target)=='string' and type(plan.leaf)=='string')
    local first,second=leaf_paths(scope)
    assert((plan.leaf==first or plan.leaf==second) and prefix(plan.leaf,plan.target) and
        prefix(plan.target,'accounts/'..scope))
    assert(plan.previous==false or (hex(plan.previous,64) and plan.target==plan.leaf))
    return plan.leaf:sub(#plan.target+1)
end
local function key(p)
    local st=dh(p)
    assert(st.ino<9007199254740992)
    return string.format('%.0f:%.0f',st.dev,st.ino)
end
local function empty(p)
    assert(#names(p)==0)
    return digest(key(p))
end
local function old_present(target,previous)
    if previous==false then return not exists(target) end
    return exists(target) and #names(target)==0 and empty(target)==previous
end
local function candidate(p,remaining)
    local pieces={key(p)}
    for part in remaining:gmatch('[^/]+') do
        local list=names(p)
        assert(#list==1 and list[1]==part)
        p=p..'/'..part
        pieces[#pieces+1]=key(p)
    end
    local list=names(p)
    assert(#list==2 and list[1]=='account.key' and list[2]=='ca.conf')
    pieces[#pieces+1]=digest(read(p..'/account.key',1024))
    pieces[#pieces+1]=digest(read(p..'/ca.conf',4096))
    return digest(table.concat(pieces,'\n'))
end

local records={['intent']=true,['prepared']=true,['committed']=true,['terminal']=true}
local function retired_scope(name)
    local scope,token=name:match('^([a-z0-9%-]+)%.([a-f0-9]+)$')
    if scope and scope_directory(scope) and hex(token,32) then return scope end
end
local function clean(work,scope)
    local terminal=get(work,'terminal')
    if not terminal then assert(#names(work)==0);assert(fs.rmdir(path(work)));sync(retired);return end
    assert(terminal.name==work:match('[^/]+$') and retired_scope(terminal.name)==scope and
        (terminal.outcome=='rolled_back' or terminal.outcome=='committed'))
    local plan=get(work,'intent')
    local leaf=plan and 'incoming'..suffix(plan,scope)
    local items={}
    local function collect(relative)
        local p=work..'/'..relative
        local st=assert(fs.lstat(path(p)))
        if st.type=='dir' then
            assert(relative=='probe' or relative:match('^probe/[abc]$') or (leaf and prefix(leaf,relative)))
            for _,child in ipairs(names(p)) do collect(relative..'/'..child) end
            items[#items+1]={p,fs.rmdir}
        else
            local name=relative:gsub('%.next$','')
            local account=leaf and (relative==leaf..'/account.key' or relative==leaf..'/ca.conf')
            assert(records[name] or account)
            read(p,8192)
            items[#items+1]={p,fs.unlink}
        end
    end
    for _,name in ipairs(names(work)) do
        if name~='terminal' and name~='intent' then collect(name) end
    end
    if plan then collect('intent') end
    for _,item in ipairs(items) do assert(item[2](path(item[1])));sync(parent(item[1])) end
    assert(fs.unlink(path(work..'/terminal')))
    sync(work)
    assert(fs.rmdir(path(work)))
    sync(retired)
end
local function retire(work,scope,outcome)
    local terminal=get(work,'terminal')
    if not terminal then
        local f=assert(io.open('/proc/sys/kernel/random/uuid','r'))
        local token=(f:read(37) or ''):gsub('[%-\n]','')
        f:close()
        assert(hex(token,32))
        terminal={name=scope..'.'..token,outcome=outcome}
        -- A cut while writing terminal.next cannot have moved the active path.
        if exists(work..'/terminal.next') then read(work..'/terminal.next',8192);assert(fs.unlink(path(work..'/terminal.next'))) end
        save(work,'terminal',terminal)
    end
    assert(retired_scope(terminal.name)==scope and terminal.outcome==outcome)
    local destination=retired..'/'..terminal.name
    move(work,destination,false)
    sync(journal)
    sync(retired)
    clean(destination,scope)
end

local function prepare_probe(work,exchange)
    local dir=work..'/probe'
    mkdir(dir);mkdir(dir..'/a')
    move(dir..'/a',dir..'/b',false)
    if exchange then
        mkdir(dir..'/c')
        move(dir..'/b',dir..'/c',true)
        assert(fs.rmdir(path(dir..'/c')))
    end
    assert(fs.rmdir(path(dir..'/b')))
    assert(fs.rmdir(path(dir)))
    sync(work)
end

local function clear_unprepared(work)
    for _,name in ipairs(names(work)) do
        assert(name=='probe' or name=='intent.next')
        local p=work..'/'..name
        if name=='probe' then
            for _,part in ipairs(names(p)) do
                assert(part=='a' or part=='b' or part=='c')
                assert(#names(p..'/'..part)==0 and fs.rmdir(path(p..'/'..part)))
            end
            assert(fs.rmdir(path(p)))
        else
            read(p,8192);assert(fs.unlink(path(p)))
        end
    end
    sync(work)
    assert(fs.rmdir(path(work)))
    sync(journal)
end

function M.publish(binding,status)
    local scope=assert(binding.home:match('^/etc/homegate/acme/accounts/([a-z0-9%-]+)$'))
    assert(scope_directory(scope))
    if status=='existing_binding_matches' then return 'already_bound' end
    assert(status=='requires_ca_account_proof')
    local work=journal..'/'..scope
    if exists(work) then return nil,'account_import_recovery_pending' end
    local mode=fs.stat(executable)
    if not mode or mode.type~='reg' or mode.uid~=0 or mode.modedec~=755 then return nil,'atomic_publish_unavailable' end
    local first,second=leaf_paths(scope)
    local observed=binding.destination
    local leaf=observed.active and 'accounts/'..scope..'/ca/'..observed.active or first
    assert(leaf==first or leaf==second)
    local target='accounts'
    dh(target)
    for part in leaf:sub(#target+2):gmatch('[^/]+') do
        target=target..'/'..part
        if not exists(target) then break end
        dh(target)
    end
    local previous=exists(target) and empty(target) or false
    local plan={target=target,leaf=leaf,previous=previous}
    local remaining=suffix(plan,scope)
    local kid=binding.account_url
    assert(type(kid)=='string' and #kid<=2048 and kid:match('^https://[a-zA-Z0-9.%-]+/[a-zA-Z0-9_~./:%%=&%-]+$'))
    local settings="ACCOUNT_URL='"..kid.."'\nCA_KEY_HASH='"..nx.bin.b64encode(crypto.digest(binding.pem)).."'\n"
    ensure(journal)
    ensure(retired)
    if dh(journal).dev~=dh(parent(target)).dev then return nil,'atomic_publish_unavailable' end
    mkdir(work)
    sync(journal)
    if not pcall(prepare_probe,work,previous~=false) then
        clear_unprepared(work)
        return nil,'atomic_publish_unavailable'
    end
    save(work,'intent',plan)
    local incoming=work..'/incoming'
    local dest=incoming
    mkdir(dest)
    for part in remaining:gmatch('[^/]+') do dest=dest..'/'..part;mkdir(dest) end
    put(dest..'/account.key',binding.pem)
    put(dest..'/ca.conf',settings)
    while dest~=work do sync(dest);dest=parent(dest) end
    local prepared={signature=candidate(incoming,remaining)}
    save(work,'prepared',prepared)
    assert(old_present(target,previous))
    move(incoming,target,previous~=false)
    sync(parent(target));sync(work)
    assert(candidate(target,remaining)==prepared.signature and old_present(incoming,previous))
    save(work,'committed',prepared)
    retire(work,scope,'committed')
    return 'imported'
end

local function recover_one(work,scope)
    local plan,prepared,committed=get(work,'intent'),get(work,'prepared'),get(work,'committed')
    if not plan then
        assert(not prepared and not committed and not exists(work..'/incoming'))
        clear_unprepared(work)
        return 'rolled_back'
    end
    local remaining=suffix(plan,scope)
    local target,incoming=plan.target,work..'/incoming'
    local p=parent(target)
    while p~='accounts' do dh(p);p=parent(p) end
    dh(p)
    local outcome='rolled_back'
    if prepared then
        assert(hex(prepared.signature,64))
        if committed then
            assert(committed.signature==prepared.signature and candidate(target,remaining)==prepared.signature and
                old_present(incoming,plan.previous))
            outcome='committed'
        elseif old_present(target,plan.previous) then
            assert(candidate(incoming,remaining)==prepared.signature)
        else
            assert(candidate(target,remaining)==prepared.signature and old_present(incoming,plan.previous))
            move(target,incoming,plan.previous~=false)
        end
    else
        assert(not committed and old_present(target,plan.previous))
    end
    sync(parent(target));sync(work)
    retire(work,scope,outcome)
    return outcome
end

function M.recover()
    local counts={rolled_back=0,committed=0,cleaned=0}
    local acme=fs.lstat(root)
    if not acme then return counts end
    assert(acme.type=='dir' and acme.uid==0 and acme.modedec==700)
    if not exists(journal) then return counts end
    dh(journal)
    ensure(retired)
    -- A terminal rename might have completed before the directory sync.
    sync(journal);sync(retired)
    for _,name in ipairs(names(retired)) do
        local scope=assert(retired_scope(name))
        clean(retired..'/'..name,scope)
        counts.cleaned=counts.cleaned+1
    end
    for _,scope in ipairs(names(journal)) do
        if scope~='retired' then
            assert(scope_directory(scope))
            local outcome=recover_one(journal..'/'..scope,scope)
            counts[outcome]=counts[outcome]+1
        end
    end
    return counts
end

return M
