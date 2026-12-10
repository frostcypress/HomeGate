-- Bounded subprocess I/O for account fingerprinting, signing and HTTPS.
local nx=require('nixio')
require('nixio.util')
local openssl='/usr/bin/openssl'
local M={}

function M.process(binary,input,limit,args,key)
    local input_read,input_write=nx.pipe()
    local output_read,output_write=nx.pipe()
    local key_read,key_write
    if key then
        key_read,key_write=nx.pipe()
        assert(key_read and key_write)
    end
    assert(input_read and input_write and output_read and output_write)
    local pid=assert(nx.fork())
    if pid==0 then
        input_write:close()
        output_read:close()
        if not nx.dup(input_read,nx.stdin) or not nx.dup(output_write,nx.stdout) then os.exit(127) end
        input_read:close()
        output_write:close()
        if key then
            key_write:close()
            args[#args+1]='-sign'
            args[#args+1]='/proc/self/fd/'..key_read:fileno()
        end
        nx.execp(binary,unpack(args))
        os.exit(127)
    end
    input_read:close()
    output_write:close()
    local key_sent=true
    if key then
        key_read:close()
        key_sent=key_write:writeall(key)==#key
        key_write:close()
    end
    local sent=key_sent and input_write:writeall(input)
    input_write:close()
    local result=output_read:readall(limit+1)
    output_read:close()
    local child,state,code=nx.waitpid(pid)
    if child~=pid or state~='exited' or sent~=#input or not result or #result>limit then return nil end
    return result,code
end

function M.command(binary,input,limit,...)
    local data,code=M.process(binary,input,limit,{...})
    if code==0 then return data end
end

function M.digest(data)
    local raw=M.command(openssl,data,32,'dgst','-sha256','-binary')
    assert(raw and #raw==32)
    return raw
end

function M.base64url(data)
    return (nx.bin.b64encode(data):gsub('%+','-'):gsub('/','_'):gsub('=+$',''))
end

function M.public_jwk(pem)
    if #pem>4096 then return nil end
    local public=M.command(openssl,pem,512,'pkey','-passin','pass:','-pubout','-outform','DER')
    local p256=nx.bin.unhexlify('3059301306072a8648ce3d020106082a8648ce3d03010703420004')
    if not public or #public~=#p256+64 or public:sub(1,#p256)~=p256 then return nil end
    return {crv='P-256',kty='EC',x=M.base64url(public:sub(-64,-33)),y=M.base64url(public:sub(-32))}
end

function M.sign_es256(pem,message)
    local der,code=M.process(openssl,message,80,{'dgst','-sha256','-passin','pass:'},pem)
    if code~=0 or not der or der:byte(1)~=48 or der:byte(2)~=#der-2 then return nil end
    local function integer(offset)
        local tag,size=der:byte(offset,offset+1)
        assert(tag==2 and size and size>=1 and size<=33)
        local value=der:sub(offset+2,offset+1+size)
        assert(#value==size and value:byte(1)<128)
        if value:byte(1)==0 then
            assert(size>1 and value:byte(2)>=128)
            value=value:sub(2)
        end
        assert(#value<=32)
        return string.rep('\0',32-#value)..value,offset+2+size
    end
    local r,n=integer(3)
    local s,last=integer(n)
    assert(last==#der+1)
    return M.base64url(r..s)
end

return M
