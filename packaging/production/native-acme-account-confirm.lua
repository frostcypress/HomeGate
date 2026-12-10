-- Confirm a legacy binding using only the CA's existing-account lookup.
local base=assert(arg[0]:match('^(.*)/[^/]+$'))
local codec=assert(loadfile(base..'/project/luci/lua/luasrc/model/homegate/backup.lua'))()
local strict=assert(loadfile(base..'/project/core/prototype/cloudflare-codec.lua'))('library')
local crypto=assert(loadfile(base..'/native-acme-account-crypto.lua'))()
local nx=require('nixio')
local id=arg[1]
local importing=arg[2]=='import'
local report={api_version=1,phase=importing and 'acme-legacy-account-import' or 'acme-legacy-account-confirm',
    effect='none',write_ready=false,ca_account_verified=false}

local function read_snapshot()
    local raw,code=crypto.process('ash','',8192,{base..'/native-acme-account-preflight.sh',id,'--snapshot'})
    if not raw then return nil,code end
    return strict.parse(raw),code,raw
end

local function same_origin_endpoint(url,origin)
    if type(url)~='string' or #url>2048 or url:sub(1,#origin+1)~=origin..'/' then return false end
    local path=url:sub(#origin+1)
    if not path:match('^/[a-zA-Z0-9/~_.%-]+$') or path:find('//',1,true) then return false end
    for segment in path:gmatch('[^/]+') do
        if segment=='.' or segment=='..' then return false end
    end
    return true
end

local function replay_nonce(value)
    if not value or #value>128 or not value:match('^[a-zA-Z0-9_-]+$') or #value%4==1 then return nil end
    local encoded=value:gsub('%-','+'):gsub('_','/')..string.rep('=',(4-#value%4)%4)
    local decoded=nx.bin.b64decode(encoded)
    if decoded and crypto.base64url(decoded)==value then return value end
end

local function exchange(method,url,request)
    local args={'--disable','--silent','--http1.1','--proto','=https','--proto-redir','=https','--proxy','','--noproxy','*',
        '--connect-timeout','3','--max-time','8','--cacert','/etc/ssl/certs/ca-certificates.crt','--max-filesize','16384',
        '--dump-header','-','--write-out','\nHGHTTP:%{http_code}\n','--url',url}
    if method=='HEAD' then
        args[#args+1]='--head';args[#args+1]='--output';args[#args+1]='/dev/null'
    elseif method=='POST' then
        args[#args+1]='--header';args[#args+1]='Content-Type: application/jose+json'
        args[#args+1]='--header';args[#args+1]='Expect:'
        args[#args+1]='--data-binary';args[#args+1]='@-'
    end
    local raw,exit=crypto.process('/usr/bin/curl',request or '',32768,args)
    if not raw or exit~=0 then return nil,'ca_transport_unavailable' end
    local data,status=raw:match('^(.*)\nHGHTTP:(%d%d%d)\n$')
    if not data then return nil,'ca_response_invalid' end
    local split,after=data:find('\r\n\r\n',1,true)
    if not split or split>8192 or #data-after>16384 then return nil,'ca_response_invalid' end
    local first,headers=data:sub(1,split-1):match('^([^\r\n]+)\r\n(.*)$')
    if not first or (first:match('^HTTP/1%.[01] (%d%d%d)[ %t]') or first:match('^HTTP/1%.[01] (%d%d%d)$'))~=status then
        return nil,'ca_response_invalid'
    end
    local values={}
    for line in (headers..'\r\n'):gmatch('(.-)\r\n') do
        local name,value=line:match("^([%w!#$%%&'*+.^_`|~%-]+):[ \t]*(.-)[ \t]*$")
        if not name or value:find('[%z\1-\8\10-\31\127]') then return nil,'ca_response_invalid' end
        name=name:lower()
        if name=='replay-nonce' or name=='location' or name=='content-type' then
            if values[name]~=nil then return nil,'ca_response_invalid' end
            values[name]=value
        end
    end
    return {status=tonumber(status),headers=values,body=data:sub(after+1)}
end

local function lookup(binding)
    local directory,expected=binding.directory,binding.account_url
    local origin=directory:match('^https://[^/]+')
    local reply,reason=exchange('GET',directory)
    if not reply then return reason end
    if reply.status~=200 then return 'ca_directory_unavailable' end
    local endpoints=strict.parse(reply.body)
    if not endpoints then return 'ca_response_invalid' end
    local new_nonce,new_account=endpoints.newNonce,endpoints.newAccount
    if not same_origin_endpoint(new_nonce,origin) or not same_origin_endpoint(new_account,origin) or
        new_nonce==new_account or new_nonce==directory or new_account==directory or
        new_nonce==expected or new_account==expected then return 'ca_endpoint_refused' end
    reply,reason=exchange('HEAD',new_nonce)
    if not reply then return reason end
    local nonce=replay_nonce(reply.headers['replay-nonce'])
    if (reply.status~=200 and reply.status~=204) or not nonce or reply.body~='' then return 'ca_nonce_unavailable' end

    local payload=crypto.base64url('{"onlyReturnExisting":true}')
    for attempt=1,2 do
        local protected=crypto.base64url(codec.json({alg='ES256',url=new_account,nonce=nonce,jwk=binding.jwk}))
        local signature=crypto.sign_es256(binding.pem,protected..'.'..payload)
        if not signature then return 'account_signing_unavailable' end
        reply,reason=exchange('POST',new_account,codec.json({protected=protected,payload=payload,signature=signature}))
        if not reply then return reason end
        local body=strict.parse(reply.body)
        local problem=reply.status==400 and body and body.type
        if problem=='urn:ietf:params:acme:error:badNonce' then
            local fresh=replay_nonce(reply.headers['replay-nonce'])
            if attempt==2 or not fresh or fresh==nonce then return 'ca_nonce_retry_refused' end
            nonce=fresh
        elseif problem=='urn:ietf:params:acme:error:accountDoesNotExist' then
            return 'ca_account_missing'
        else
            if reply.status~=200 then return 'ca_account_lookup_refused' end
            if reply.headers.location~=expected then return 'ca_account_url_mismatch' end
            local mime=(reply.headers['content-type'] or ''):lower():match('^([^; \t]+)')
            if mime~='application/json' or not body or body.onlyReturnExisting~=nil then return 'ca_response_invalid' end
            if body.status~='valid' then return 'ca_account_inactive' end
            return nil
        end
    end
end

local function confirm()
    assert(nx.getuid()==0 and id and #id<=64 and id:match('^[a-zA-Z0-9_-]+$') and (not arg[2] or importing) and not arg[3])
    report.certificate=id
    local before,code,raw=read_snapshot()
    if before then
        report.configuration_revision=before.configuration_revision
        report.ca=before.ca;report.environment=before.environment
    end
    if code~=0 or not before or before.ok~=true or type(before.binding)~='table' then
        return before and before.reason or 'configuration_unavailable',code==4 and 4 or 1
    end
    local reason=lookup(before.binding)
    if reason then return reason,1 end
    if importing then
        local proof=nx.bin.hexlify(crypto.digest(raw))..'\n'
        local result,rc=crypto.process('ash',proof,8192,{base..'/native-acme-account-preflight.sh',id,'--publish'})
        local published=result and strict.parse(result)
        if rc~=0 or not published or published.ok~=true then
            return published and published.reason or 'account_import_recovery_pending',4
        end
        report.effect=published.effect
        return nil,0,published.status
    end
    local after,after_code,after_raw=read_snapshot()
    if after_code==4 and after and after.reason=='configuration_busy' then return 'configuration_busy',4 end
    if after_code~=0 or not after or after_raw~=raw then return 'local_state_changed',4 end
    return nil,0
end

local ok,reason,exit,outcome=pcall(confirm)
report.ok=ok and exit==0
report.status=report.ok and (outcome or 'verified') or 'blocked'
report.ca_account_verified=report.ok
report.reason=ok and reason or (not ok and 'observation_unavailable' or nil)
io.write(codec.json(report),'\n')
os.exit(ok and exit or 1)
