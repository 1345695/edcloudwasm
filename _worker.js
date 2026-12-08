// 代码基本都抄的CM和AK大佬和天书大佬的项目，在此感谢各位大佬的无私奉献。
import {TlsClient} from './TlsClient.js';
import wasmModule from './protocol.wasm';
const defaultUuid = ''; // 可在环境变量配置，变量名称为UUID，两个地方都不写为不验证uuid
const defaultPassword = ''; // 可在环境变量配置，变量名称为PASSWORD，两个地方都不写为不验证密码
const socks5AndHttpUser = ''; // 可在环境变量配置，变量名称为S5HTTPUSER，两个地方都不写为不验证密码
const socks5AndHttpPass = ''; // 可在环境变量配置，变量名称为S5HTTPPASS，两个地方都不写为不验证密码
const ssAeadPassword = ''; // 可在环境变量配置，变量名称为SSPASS
// ---------------------------------------------------------------------------------
/** 缓冲区最大大小。*/
/**- **警告**: 大小为maxChunkLen的整数倍使用率最高，不然会有空间浪费。*/
const bufferSize = 512 * 1024;         // 512KB
/** 下行发送缓冲水位，超过后暂停从TCP读取。*/
const wsHighWaterMark = 2 * 1024 * 1024; // 2MB
/** 从TCP读取的数据块最大大小，改小会成倍增加传输相同流量的cpu开销，同时会因为写满而增加数据进入缓冲区限速的概率*/
/**- **警告**: 大小必须为2的幂，设置到大于64KB后只会写满写64KB*/
/**- **警告**: 免费worker设置64KB时传输相同流量cpu开销最低。*/
const maxChunkLen = 4 * 1024;        // 4KB
/** SS AEAD加密时每批并发处理的payload分片数量，length加密开销低，会随payload一起提交。*/
const ssAeadEncryptCount = 16;
/**- **警告**: worker最大支持6，超过6没意义*/
const concurrency = 4;//socket获取并发数
const enableSniSniff = false;//域名嗅探开关(支持ss vless trojan)
const urlParamCacheLimit = 20;//URL参数解析结果缓存条数
const aiProxyip = 'hkgai.58807.de5.net';//香港地区cf cdn ai分流第三方proxyip
const dohEndpoints = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/dns-query'];
const dohNatEndpoints = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve'];
const instance = new WebAssembly.Instance(wasmModule);
const {memory, getUuidPtr, getResultPtr, getDataPtr, getHttpAuthPtr, getSocks5AuthPtr, parseProtocolWasm, parseUrlWasm, isAiDomainWasm, initCredentialsWasm, getProxyHostWasm} = instance.exports;
const wasmMem = new Uint8Array(memory.buffer), wasmRes = new Int32Array(memory.buffer, getResultPtr(), 35), dataPtr = getDataPtr();
const getProxyHost = () => {
    getProxyHostWasm();
    const p = dataPtr;
    return String.fromCharCode(
        wasmMem[p], wasmMem[p + 1], wasmMem[p + 2], wasmMem[p + 3], wasmMem[p + 4],
        wasmMem[p + 5], wasmMem[p + 6], wasmMem[p + 7], wasmMem[p + 8], wasmMem[p + 9],
        wasmMem[p + 10], wasmMem[p + 11], wasmMem[p + 12], wasmMem[p + 13], wasmMem[p + 14],
        wasmMem[p + 15], wasmMem[p + 16], wasmMem[p + 17], wasmMem[p + 18]
    );
};
const proxyHost = getProxyHost(), traceUrl = 'http://cp.cloudflare.com/cdn-cgi/trace';
let colo = null, currentColo = null, pendingPromise = null;
const getCurrentColo = () => {
    if (currentColo !== null) return currentColo;
    if (pendingPromise !== null) return pendingPromise;
    return pendingPromise = fetch(traceUrl, {signal: AbortSignal.timeout(200)}).then(r => r.text()).then(t => {
        const i = t.indexOf("colo=");
        colo = i !== -1 ? t.slice(i + 5, i + 8) : '';
        return currentColo = colo ? colo + '.' + proxyHost : proxyHost;
    }).catch(() => {
        colo = '';
        return currentColo = proxyHost;
    }).finally(() => {pendingPromise = null});
};
const textEncoder = new TextEncoder(), textDecoder = new TextDecoder();
let isInitialized = false, config = null;
const getEnv = (env) => {
    if (config) return config;
    config = {
        uuid: (env.UUID || defaultUuid).trim(),
        password: (env.PASSWORD || defaultPassword).trim(),
        user: (env.S5HTTPUSER || socks5AndHttpUser).trim(),
        pass: (env.S5HTTPPASS || socks5AndHttpPass).trim(),
        sspass: (env.SSPASS || ssAeadPassword).trim()
    };
    return config;
};
const initializeWasm = (env) => {
    wasmRes[13] = enableSniSniff ? 1 : 0;
    const {uuid, password, user, pass} = getEnv(env);
    const cleanUuid = uuid.replaceAll('-', '').match(/../g);
    if (cleanUuid.length === 32) {
        wasmRes[0] = 1;
        const uuidBytes = new Uint8Array(16);
        for (let i = 0, c; i < 16; i++) {uuidBytes[i] = (((c = cleanUuid.charCodeAt(i * 2)) > 64 ? c + 9 : c) & 0xF) << 4 | (((c = cleanUuid.charCodeAt(i * 2 + 1)) > 64 ? c + 9 : c) & 0xF)}
        wasmMem.set(uuidBytes, getUuidPtr());
    }
    if (password.length > 0) {
        wasmRes[1] = 1;
        const passBytes = textEncoder.encode(password);
        wasmMem.set(passBytes, dataPtr);
        initCredentialsWasm(passBytes.length);
    }
    if (user && pass) {
        const authBytes = textEncoder.encode(btoa(`${user}:${pass}`));
        wasmMem.set(authBytes, getHttpAuthPtr());
        wasmRes[2] = authBytes.length;
        const userBytes = textEncoder.encode(user);
        const passBytes = textEncoder.encode(pass);
        const socks5Pkg = new Uint8Array(3 + userBytes.length + passBytes.length);
        socks5Pkg[0] = 1, socks5Pkg[1] = userBytes.length, socks5Pkg.set(userBytes, 2), socks5Pkg[2 + userBytes.length] = passBytes.length, socks5Pkg.set(passBytes, 3 + userBytes.length);
        wasmMem.set(socks5Pkg, getSocks5AuthPtr());
        wasmRes[3] = socks5Pkg.length;
    }
    isInitialized = true;
};
const binaryAddrToString = (addrType, addrBytes) => {
    if (addrType === 3) return addrBytes.length <= 64 ? String.fromCharCode.apply(null, addrBytes) : textDecoder.decode(addrBytes);
    if (addrType === 1) return `${addrBytes[0]}.${addrBytes[1]}.${addrBytes[2]}.${addrBytes[3]}`;
    let ipv6 = ((addrBytes[0] << 8) | addrBytes[1]).toString(16);
    for (let i = 1; i < 8; i++) ipv6 += ':' + ((addrBytes[i * 2] << 8) | addrBytes[i * 2 + 1]).toString(16);
    return `[${ipv6}]`;
};
const emptyU8 = new Uint8Array(0), ssSubkeyInfo = textEncoder.encode('ss-subkey');
const incNonce = (nonce) => {
    for (let i = 0; i < 12; i++) {
        nonce[i] = (nonce[i] + 1) & 0xff;
        if (nonce[i] !== 0) break;
    }
};
let ssMasterKeyPromise, ssHkdfKeyPromise;
const createSsAeadCtx = async (salt = crypto.getRandomValues(new Uint8Array(16))) => {
    const hkdfKey = await (ssHkdfKeyPromise ||= (async () => {
        const masterKey = await (ssMasterKeyPromise ||= (async () => {
            const pwd = textEncoder.encode(config.sspass);
            const out = new Uint8Array(16);
            let prev = emptyU8, offset = 0;
            while (offset < 16) {
                const input = new Uint8Array(prev.length + pwd.length);
                if (prev.length) input.set(prev, 0);
                input.set(pwd, prev.length);
                prev = new Uint8Array(await crypto.subtle.digest('MD5', input));
                const copyLen = Math.min(prev.length, 16 - offset);
                out.set(prev.subarray(0, copyLen), offset);
                offset += copyLen;
            }
            return out;
        })());
        return crypto.subtle.importKey('raw', masterKey, 'HKDF', false, ['deriveKey']);
    })());
    return {
        salt,
        key: await crypto.subtle.deriveKey({name: 'HKDF', hash: 'SHA-1', salt, info: ssSubkeyInfo}, hkdfKey, {name: 'AES-GCM', length: 128}, false, ['encrypt', 'decrypt']),
        nonce: new Uint8Array(12),
        pendingBuf: new Uint8Array(0),
        pendingStart: 0,
        pendingEnd: 0,
        nextPayloadLen: -1,
        nextNeed: 0
    };
};
const ssAeadDecryptFeed = async (ctx, chunk, onPlain) => {
    if (chunk?.length) {
        const chunkLen = chunk.length;
        const pendingLen = ctx.pendingEnd - ctx.pendingStart;
        if (!pendingLen) {
            if (chunkLen > ctx.pendingBuf.length) ctx.pendingBuf = new Uint8Array(chunkLen);
            ctx.pendingBuf.set(chunk, 0);
            ctx.pendingStart = 0;
            ctx.pendingEnd = chunkLen;
        } else {
            if (ctx.pendingBuf.length - ctx.pendingEnd < chunkLen) {
                if (ctx.pendingStart > 0) {
                    ctx.pendingBuf.copyWithin(0, ctx.pendingStart, ctx.pendingEnd);
                    ctx.pendingEnd = pendingLen;
                    ctx.pendingStart = 0;
                }
                if (ctx.pendingBuf.length - ctx.pendingEnd < chunkLen) {
                    const nextCap = pendingLen + chunkLen;
                    const nextBuf = new Uint8Array(nextCap);
                    nextBuf.set(ctx.pendingBuf.subarray(ctx.pendingStart, ctx.pendingEnd), 0);
                    ctx.pendingBuf = nextBuf;
                    ctx.pendingStart = 0;
                    ctx.pendingEnd = pendingLen;
                }
            }
            ctx.pendingBuf.set(chunk, ctx.pendingEnd);
            ctx.pendingEnd += chunkLen;
        }
    }
    const out = onPlain ? null : [];
    let total = 0, pendingStart = ctx.pendingStart, pendingEnd = ctx.pendingEnd;
    const pendingBuf = ctx.pendingBuf;
    while (true) {
        const pendingLen = pendingEnd - pendingStart;
        if (ctx.nextPayloadLen < 0) {
            if (pendingLen < 18) break;
            let lenPlain;
            try {
                lenPlain = new Uint8Array(await crypto.subtle.decrypt({name: 'AES-GCM', iv: ctx.nonce, tagLength: 128}, ctx.key, pendingBuf.subarray(pendingStart, pendingStart + 18)));
            } catch {throw new Error('ss length decrypt failed')}
            incNonce(ctx.nonce);
            const payloadLen = (lenPlain[0] << 8) | lenPlain[1];
            if (payloadLen > 16383) throw new Error('ss payload too large');
            ctx.nextPayloadLen = payloadLen;
            ctx.nextNeed = 18 + payloadLen + 16;
        }
        if (pendingLen < ctx.nextNeed) break;
        let payload;
        try {
            payload = new Uint8Array(await crypto.subtle.decrypt({name: 'AES-GCM', iv: ctx.nonce, tagLength: 128}, ctx.key, pendingBuf.subarray(pendingStart + 18, pendingStart + ctx.nextNeed)));
        } catch {throw new Error('ss payload decrypt failed')}
        incNonce(ctx.nonce);
        pendingStart += ctx.nextNeed;
        ctx.nextPayloadLen = -1;
        ctx.nextNeed = 0;
        onPlain ? await onPlain(payload) : (out.push(payload), total += payload.length);
    }
    pendingStart === pendingEnd ? (ctx.pendingStart = 0, ctx.pendingEnd = 0) : (ctx.pendingStart = pendingStart, ctx.pendingEnd = pendingEnd);
    if (onPlain || out.length === 0) return emptyU8;
    if (out.length === 1) return out[0];
    const merged = new Uint8Array(total);
    for (let i = 0, o = 0; i < out.length; i++) {
        merged.set(out[i], o);
        o += out[i].length;
    }
    return merged;
};
const ssAeadEncryptChunks = async (ctx, data) => {
    if (!data?.length) return emptyU8;
    const dataLen = data.length;
    const out = new Uint8Array(dataLen + Math.ceil(dataLen / 16383) * 34);
    const {key, nonce} = ctx;
    const subtle = crypto.subtle;
    let outOffset = 0;
    for (let base = 0; base < dataLen; base += 16383 * ssAeadEncryptCount) {
        const batchEnd = Math.min(base + 16383 * ssAeadEncryptCount, dataLen);
        const tasks = [];
        for (let offset = base; offset < batchEnd; offset += 16383) {
            const end = offset + 16383 < dataLen ? offset + 16383 : dataLen;
            const p = offset === 0 && end === dataLen ? data : data.subarray(offset, end), l = end - offset;
            const lenBuf = new Uint8Array([l >> 8, l & 0xff]);
            const lenIv = nonce.slice();
            incNonce(nonce);
            const dataIv = nonce.slice();
            incNonce(nonce);
            tasks.push((async () => {
                const lenCipher = await subtle.encrypt({name: 'AES-GCM', iv: lenIv, tagLength: 128}, key, lenBuf);
                const dataCipher = await subtle.encrypt({name: 'AES-GCM', iv: dataIv, tagLength: 128}, key, p);
                return {l, lenCipher, dataCipher};
            })());
        }
        const results = await Promise.all(tasks);
        for (let i = 0; i < results.length; i++) {
            const {l, lenCipher, dataCipher} = results[i];
            out.set(new Uint8Array(lenCipher), outOffset);
            outOffset += 18;
            out.set(new Uint8Array(dataCipher), outOffset);
            outOffset += l + 16;
        }
    }
    return out;
};
const parseHostPort = (addr, defaultPort) => {
    let host = addr, port = defaultPort, idx;
    if (addr.charCodeAt(0) === 91) {
        if ((idx = addr.indexOf(']:')) !== -1) {
            host = addr.substring(0, idx + 1);
            port = addr.substring(idx + 2);
        }
    } else if ((idx = addr.indexOf('.tp')) !== -1 && addr.lastIndexOf(':') === -1) {
        port = addr.substring(idx + 3, addr.indexOf('.', idx + 3));
    } else if ((idx = addr.lastIndexOf(':')) !== -1) {
        host = addr.substring(0, idx);
        port = addr.substring(idx + 1);
    }
    return [host, (port = parseInt(port), isNaN(port) ? defaultPort : port)];
};
const parseAuthString = (authParam, defaultPort = 1080) => {
    let username, password, hostStr;
    const atIndex = authParam.lastIndexOf('@');
    if (atIndex === -1) {hostStr = authParam} else {
        const cred = authParam.substring(0, atIndex);
        hostStr = authParam.substring(atIndex + 1);
        const colonIndex = cred.indexOf(':');
        if (colonIndex === -1) {username = cred} else {
            username = cred.substring(0, colonIndex);
            password = cred.substring(colonIndex + 1);
        }
    }
    const [hostname, port] = parseHostPort(hostStr, defaultPort);
    return {username, password, hostname, port};
};
const isIPv4 = (str) => {
    const len = str.length;
    if (len > 15 || len < 7) return false;
    let part = 0, dots = 0, partLen = 0, head = 0;
    for (let i = 0; i < len; i++) {
        const charCode = str.charCodeAt(i);
        if (charCode === 46) {
            if (dots === 3 || partLen === 0 || (partLen > 1 && head === 48)) return false;
            dots++, part = 0, partLen = 0;
        } else {
            const digit = (charCode - 48) >>> 0;
            if (digit > 9) return false;
            if (partLen === 0) head = charCode;
            partLen++, part = part * 10 + digit;
            if (part > 255 || partLen > 3) return false;
        }
    }
    return dots === 3 && partLen > 0 && !(partLen > 1 && head === 48);
};
const addrTypeIs = hostname => {
    const char0 = hostname.charCodeAt(0);
    return (char0 - 48) >>> 0 > 9 ? (char0 === 91 ? 4 : 3) : isIPv4(hostname) ? 1 : 3;
};
let fetcher = null;
const createConnect = (hostname, port, socketOptions, socket = fetcher.connect({hostname, port}, socketOptions)) => socket.opened.then(() => socket);
const dohHeaders = {'content-type': 'application/dns-message', 'accept': 'application/dns-message'}, dohJsonHeaders = {headers: {'accept': 'application/dns-json'}};
const concurrentDnsResolve = async (hostname, recordType) => {
    const q = '?name=' + hostname + '&type=' + recordType;
    const res = await Promise.any([
        fetch(dohNatEndpoints[0] + q, dohJsonHeaders).then(r => r.ok ? r.json() : Promise.reject()),
        fetch(dohNatEndpoints[1] + q, dohJsonHeaders).then(r => r.ok ? r.json() : Promise.reject())
    ]).catch(() => null);
    return res?.Answer || res?.answer || null;
};
const resolveTargetIpv4 = ({addrType, host, isHttp}) => {
    if (isHttp) addrType = addrTypeIs(host);
    if (addrType === 1) return Promise.resolve(host);
    if (addrType !== 3) return Promise.resolve(null);
    return concurrentDnsResolve(host, 'A').then(a => a?.find(r => r.type === 1)?.data ?? null);
};
const raceAny = promises => {
    let settled = false;
    const len = promises.length, wrapped = new Array(len);
    for (let i = 0; i < len; i++) {
        wrapped[i] = promises[i].then(res => {
            if (!res || settled) {
                res?.close();
                throw null;
            }
            settled = true;
            return res;
        });
    }
    return Promise.any(wrapped);
};
const concurrentConnect = (hostname, port, limit = concurrency, socketOptions) => {
    if (limit <= 1) return createConnect(hostname, port, socketOptions);
    const attempts = new Array(limit);
    for (let i = 0; i < limit; i++) attempts[i] = createConnect(hostname, port, socketOptions);
    return raceAny(attempts);
};
const connectViaSocksProxy = async (targetAddrType, targetPortNum, socksAuth, addrBytes, limit) => {
    const socksSocket = await concurrentConnect(socksAuth.hostname, socksAuth.port, limit);
    const writer = socksSocket.writable.getWriter();
    const reader = socksSocket.readable.getReader();
    await writer.write(new Uint8Array([5, 2, 0, 2]));
    const {value: authResponse} = await reader.read();
    if (!authResponse || authResponse[0] !== 5 || authResponse[1] === 0xFF) return null;
    if (authResponse[1] === 2) {
        if (!socksAuth.username) return null;
        const userBytes = textEncoder.encode(socksAuth.username);
        const passBytes = textEncoder.encode(socksAuth.password || '');
        const uLen = userBytes.length, pLen = passBytes.length, authReq = new Uint8Array(3 + uLen + pLen)
        authReq[0] = 1, authReq[1] = uLen, authReq.set(userBytes, 2), authReq[2 + uLen] = pLen, authReq.set(passBytes, 3 + uLen);
        await writer.write(authReq);
        const {value: authResult} = await reader.read();
        if (!authResult || authResult[0] !== 1 || authResult[1] !== 0) return null;
    } else if (authResponse[1] !== 0) {return null}
    const isDomain = targetAddrType === 3, socksReq = new Uint8Array(6 + addrBytes.length + (isDomain ? 1 : 0));
    socksReq[0] = 5, socksReq[1] = 1, socksReq[2] = 0, socksReq[3] = targetAddrType;
    isDomain ? (socksReq[4] = addrBytes.length, socksReq.set(addrBytes, 5)) : socksReq.set(addrBytes, 4);
    socksReq[socksReq.length - 2] = targetPortNum >> 8, socksReq[socksReq.length - 1] = targetPortNum & 0xff;
    await writer.write(socksReq);
    const {value: finalResponse} = await reader.read();
    if (!finalResponse || finalResponse[1] !== 0) return null;
    writer.releaseLock(), reader.releaseLock();
    return socksSocket;
};
const tlsStreamAdapter = (tls, initial = new Uint8Array(0)) => {
    let leftOver = initial?.byteLength ? initial : null, reading = null, closed = false, tlsClosed = false;
    const close = () => {
        if (tlsClosed) return;
        tlsClosed = true, closed = true;
        try {tls.close()} catch {}
    };
    const readNext = async () => leftOver ? (d => (leftOver = null, d))(leftOver) : tls.read();
    const readable = new ReadableStream({
        type: 'bytes', autoAllocateChunkSize: 65536,
        async pull(c) {
            if (closed) return;
            try {
                reading ||= readNext().finally(() => reading = null);
                const data = await reading;
                if (!data?.byteLength) {
                    closed = true;
                    try {c.close()} catch {}
                    return void c.byobRequest?.respond(0);
                }
                const v = data instanceof Uint8Array ? data : new Uint8Array(data), req = c.byobRequest;
                if (req) {
                    const l = Math.min(v.byteLength, req.view.byteLength);
                    req.view.set(v.subarray(0, l)), leftOver = l < v.byteLength ? v.subarray(l) : null, req.respond(l);
                } else {c.enqueue(v)}
            } catch {
                closed = true;
                try {c.close()} catch {}
                close();
            }
        }, cancel: close
    }, {highWaterMark: 1048576});
    const writable = new WritableStream({write: c => tls.write(c), close, abort: close});
    return {readable, writable, close};
};
const staticHeaders = `User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\r\nProxy-Connection: Keep-Alive\r\nConnection: Keep-Alive\r\n\r\n`;
const encodedStaticHeaders = textEncoder.encode(staticHeaders);
const connectViaHttpProxy = async (httpHost, targetPortNum, httpAuth, limit, useTls = false) => {
    const {username, password, hostname, port} = httpAuth;
    let proxySocket, tlsClient = null, isCustomTls = false;
    const proxyIsIp = addrTypeIs(hostname) !== 3;
    if (useTls && proxyIsIp) {
        isCustomTls = true;
        proxySocket = await concurrentConnect(hostname, port, limit, {allowHalfOpen: false});
    } else {
        try {
            proxySocket = await concurrentConnect(hostname, port, limit, useTls ? {secureTransport: 'on', allowHalfOpen: false} : undefined);
        } catch {
            if (!useTls) return null;
            isCustomTls = true;
            proxySocket = await concurrentConnect(hostname, port, limit, {allowHalfOpen: false});
        }
    }
    if (isCustomTls) {
        try {
            tlsClient = new TlsClient(proxySocket, {serverName: proxyIsIp ? "" : hostname});
            await tlsClient.handshake();
        } catch {
            try {proxySocket.close()} catch {}
            return null;
        }
    }
    let dynamicHeaders = `CONNECT ${httpHost}:${targetPortNum} HTTP/1.1\r\nHost: ${httpHost}:${targetPortNum}\r\n`;
    if (username) dynamicHeaders += `Proxy-Authorization: Basic ${btoa(`${username}:${password || ''}`)}\r\n`;
    const fullHeaders = new Uint8Array(dynamicHeaders.length * 3 + encodedStaticHeaders.length);
    const {written} = textEncoder.encodeInto(dynamicHeaders, fullHeaders);
    fullHeaders.set(encodedStaticHeaders, written);
    const reqData = fullHeaders.subarray(0, written + encodedStaticHeaders.length);
    try {
        if (isCustomTls) {
            await tlsClient.write(reqData);
        } else {
            const writer = proxySocket.writable.getWriter();
            await writer.write(reqData);
            writer.releaseLock();
        }
    } catch {
        isCustomTls ? tlsClient.close() : proxySocket.close();
        return null;
    }
    const buffer = new Uint8Array(4096);
    let bytesRead = 0, statusChecked = false;
    const reader = isCustomTls ? null : proxySocket.readable.getReader();
    try {
        while (bytesRead < buffer.length) {
            const res = isCustomTls ? {value: await tlsClient.read()} : await reader.read();
            const value = res.value;
            if (!value) return null;
            const prevBytesRead = bytesRead;
            buffer.set(value, bytesRead);
            bytesRead += value.length;
            if (!statusChecked && bytesRead >= 12) {
                if (buffer[9] !== 50) return null;
                statusChecked = true;
            }
            let i = Math.max(15, prevBytesRead - 3);
            while ((i = buffer.indexOf(13, i)) !== -1 && i <= bytesRead - 4) {
                if (buffer[i + 1] === 10 && buffer[i + 2] === 13 && buffer[i + 3] === 10) {
                    if (!isCustomTls) reader.releaseLock();
                    return isCustomTls ? tlsStreamAdapter(tlsClient, buffer.subarray(i + 4, bytesRead)) : proxySocket;
                }
                i++;
            }
        }
    } catch {}
    isCustomTls ? tlsClient.close() : proxySocket.close();
    return null;
};
const magic = new Uint8Array([0x21, 0x12, 0xA4, 0x42]);
const cat = (...a) => {
    let len = 0, i = 0, o = 0;
    for (; i < a.length; i++) len += a[i].length;
    const r = new Uint8Array(len);
    for (i = 0; i < a.length; i++) {
        r.set(a[i], o);
        o += a[i].length;
    }
    return r;
};
const sstpEmpty = new Uint8Array(0), sstpMss = 1400, sstpTcpWindowScale = 6, sstpTcpReceiveWindow = 4 * 1024 * 1024, sstpSynOptions = new Uint8Array([2, 4, sstpMss >> 8, sstpMss & 0xff, 3, 3, sstpTcpWindowScale, 1]), sstpSendCap = 512 * 1024, sstpRto = 1500, sstpBackpressure = 2 * 1024 * 1024;
const sstpU16 = (b, o) => (b[o] << 8) | b[o + 1];
const sstpU32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const sstpRandomBytes = length => crypto.getRandomValues(new Uint8Array(length));
const sstpRandom16 = () => sstpU16(sstpRandomBytes(2), 0);
const sstpRandom32 = () => sstpU32(sstpRandomBytes(4), 0);
const sstpIpv4Bytes = ip => isIPv4(ip) ? new Uint8Array(ip.split('.').map(Number)) : null;
const sstpChecksum = (data, offset, length) => {
    let sum = 0;
    for (let i = offset; i < offset + length - 1; i += 2) sum += sstpU16(data, i);
    if (length & 1) sum += data[offset + length - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >>> 16);
    return (~sum) & 0xffff;
};
const createSstpSession = (username, password) => {
    const userBytes = textEncoder.encode(username), passBytes = textEncoder.encode(password);
    if (!userBytes.length || !passBytes.length || userBytes.length > 255 || passBytes.length > 255) throw new Error('Invalid SSTP credentials');
    let buffered = sstpEmpty, packetId = 1, socket = null, reader = null, writer = null, serverHost = '', serverPort = 443;
    let readBuffer = new ArrayBuffer(65536), writeQueue = Promise.resolve(), closed = false;
    const readMore = async () => {
        if (closed || !reader) throw new Error('SSTP socket is closed');
        const saved = buffered.length ? new Uint8Array(buffered) : null;
        const {value, done} = await reader.read(new Uint8Array(readBuffer));
        if (done || !value?.byteLength) throw new Error('SSTP socket ended');
        readBuffer = value.buffer;
        buffered = saved ? cat(saved, value) : value;
    };
    const readBytes = async length => {
        while (buffered.length < length) await readMore();
        const value = buffered.subarray(0, length);
        buffered = buffered.subarray(length);
        return value;
    };
    const readLine = async () => {
        for (; ;) {
            const index = buffered.indexOf(10);
            if (index !== -1) {
                const line = textDecoder.decode(buffered.subarray(0, index)).replace(/\r$/, '');
                buffered = buffered.subarray(index + 1);
                return line;
            }
            if (buffered.length > 16384) throw new Error('SSTP HTTP header is too large');
            await readMore();
        }
    };
    const readPacket = async (timeoutMs = 10000) => {
        let timer;
        const packet = (async () => {
            const header = await readBytes(4);
            const length = sstpU16(header, 2) & 0x0fff;
            if (header[0] !== 0x10 || length < 4) throw new Error('Invalid SSTP packet');
            return {ctrl: (header[1] & 1) !== 0, body: length === 4 ? sstpEmpty : await readBytes(length - 4)};
        })();
        try {
            return await Promise.race([packet, new Promise((_, reject) => timer = setTimeout(() => reject(new Error('SSTP read timeout')), timeoutMs))]);
        } finally {clearTimeout(timer)}
    };
    const dataPacket = frame => {
        const length = 6 + frame.length, packet = new Uint8Array(length);
        packet.set([0x10, 0, (length >> 8) & 0x0f, length & 0xff, 0xff, 0x03]);
        packet.set(frame, 6);
        return packet;
    };
    const controlPacket = (messageType, attrs = []) => {
        const attrsLength = attrs.reduce((sum, attr) => sum + 4 + attr.data.length, 0), packet = new Uint8Array(8 + attrsLength), view = new DataView(packet.buffer);
        packet[0] = 0x10, packet[1] = 1;
        view.setUint16(2, packet.length), view.setUint16(4, messageType), view.setUint16(6, attrs.length);
        attrs.reduce((offset, attr) => {
            packet[offset + 1] = attr.id;
            view.setUint16(offset + 2, 4 + attr.data.length);
            packet.set(attr.data, offset + 4);
            return offset + 4 + attr.data.length;
        }, 8);
        return packet;
    };
    const pppPacket = (protocol, code, id, options = []) => {
        const optionsLength = options.reduce((sum, option) => sum + 2 + option.data.length, 0), frame = new Uint8Array(6 + optionsLength), view = new DataView(frame.buffer);
        view.setUint16(0, protocol), frame[2] = code, frame[3] = id, view.setUint16(4, 4 + optionsLength);
        options.reduce((offset, option) => {
            frame[offset] = option.type, frame[offset + 1] = 2 + option.data.length;
            frame.set(option.data, offset + 2);
            return offset + 2 + option.data.length;
        }, 6);
        return frame;
    };
    const papPacket = id => {
        const pppLength = 6 + userBytes.length + passBytes.length, frame = new Uint8Array(2 + pppLength), view = new DataView(frame.buffer);
        view.setUint16(0, 0xc023), frame[2] = 1, frame[3] = id, view.setUint16(4, pppLength);
        frame[6] = userBytes.length, frame.set(userBytes, 7), frame[7 + userBytes.length] = passBytes.length, frame.set(passBytes, 8 + userBytes.length);
        return frame;
    };
    const parsePpp = data => {
        let offset = data.length >= 2 && data[0] === 0xff && data[1] === 3 ? 2 : 0;
        if (data.length - offset < 4) return null;
        const protocol = sstpU16(data, offset);
        if (protocol === 0x0021) return {protocol, ip: data.subarray(offset + 2)};
        return data.length - offset >= 6 ? {protocol, code: data[offset + 2], id: data[offset + 3], payload: data.subarray(offset + 6), raw: data.subarray(offset)} : null;
    };
    const parseOptions = data => {
        const options = [];
        for (let offset = 0; offset + 2 <= data.length;) {
            const type = data[offset], length = data[offset + 1];
            if (length < 2 || offset + length > data.length) break;
            options.push({type, data: data.subarray(offset + 2, offset + length)});
            offset += length;
        }
        return options;
    };
    const write = data => {
        const operation = writeQueue.then(() => {
            if (closed || !writer) throw new Error('SSTP socket is closed');
            return writer.write(data);
        });
        writeQueue = operation.catch(() => {});
        return operation;
    };
    const handleControl = async body => {
        if (body.length < 2) return;
        const messageType = sstpU16(body, 0);
        if (messageType === 8) {
            await write(controlPacket(9));
        } else if (messageType === 6) {
            await write(controlPacket(7));
            throw new Error('SSTP disconnected');
        } else if (messageType === 5 || messageType === 7) throw new Error('SSTP aborted');
    };
    const readPpp = async timeoutMs => {
        for (;;) {
            const packet = await readPacket(timeoutMs);
            if (!packet.ctrl) return parsePpp(packet.body);
            await handleControl(packet.body);
        }
    };
    const connectSstp = async (hostname, port) => {
        socket = fetcher.connect({hostname, port}, {secureTransport: 'on', allowHalfOpen: false});
        await socket.opened;
        if (closed) throw new Error('SSTP socket is closed');
        reader = socket.readable.getReader({mode: 'byob'}), writer = socket.writable.getWriter(), serverHost = hostname, serverPort = port;
    };
    const establish = async () => {
        const authority = serverPort === 443 ? serverHost : `${serverHost}:${serverPort}`;
        const http = textEncoder.encode(`SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\nHost: ${authority}\r\nContent-Length: 18446744073709551615\r\nSSTPCORRELATIONID: {${crypto.randomUUID()}}\r\n\r\n`);
        await write(cat(http, controlPacket(1, [{id: 1, data: new Uint8Array([0, 1])}]), dataPacket(pppPacket(0xc021, 1, packetId++, [{type: 1, data: new Uint8Array([5, 0xdc])}]))));
        const statusLine = await readLine();
        let headersEnded = false;
        for (let i = 0; i < 64; i++) if ((await readLine()) === '') {
            headersEnded = true;
            break;
        }
        if (!headersEnded || !/^HTTP\/1\.[01] 200(?:\s|$)/i.test(statusLine)) throw new Error('SSTP HTTP handshake failed');
        let localLcpDone = false, authSent = false, ipcpSent = false, done = false, myIp = null;
        const sendAuth = async () => {
            if (!authSent) authSent = true, await write(dataPacket(papPacket(packetId++)));
        };
        const sendIpcp = async ip => {
            ipcpSent = true;
            await write(dataPacket(pppPacket(0x8021, 1, packetId++, [{type: 3, data: ip}])));
        };
        for (let attempts = 0; attempts < 40 && !done; attempts++) {
            const ppp = await readPpp(15000);
            if (!ppp) continue;
            if (ppp.protocol === 0xc021) {
                if (ppp.code === 1) {
                    const ack = new Uint8Array(ppp.raw);
                    ack[2] = 2;
                    if (localLcpDone && !authSent) {
                        authSent = true;
                        await write(cat(dataPacket(ack), dataPacket(papPacket(packetId++))));
                    } else await write(dataPacket(ack));
                } else if (ppp.code === 2) {
                    localLcpDone = true;
                    await sendAuth();
                }
            } else if (ppp.protocol === 0xc023) {
                if (ppp.code === 2 && !ipcpSent) {
                    await sendIpcp(new Uint8Array(4));
                } else if (ppp.code === 3) throw new Error('SSTP PAP authentication failed');
            } else if (ppp.protocol === 0x8021) {
                if (ppp.code === 1) {
                    const ack = new Uint8Array(ppp.raw);
                    ack[2] = 2;
                    await write(dataPacket(ack));
                } else if (ppp.code === 3) {
                    const option = parseOptions(ppp.payload).find(item => item.type === 3 && item.data.length === 4);
                    if (option) {
                        myIp = Array.from(option.data).join('.');
                        await sendIpcp(new Uint8Array(option.data));
                    }
                } else if (ppp.code === 2) {
                    const option = parseOptions(ppp.payload).find(item => item.type === 3 && item.data.length === 4);
                    if (option) myIp = Array.from(option.data).join('.');
                    done = true;
                }
            }
        }
        if (!myIp || !sstpIpv4Bytes(myIp)) throw new Error('SSTP did not assign an IPv4 address');
        await write(controlPacket(4));
        return myIp;
    };
    const close = () => {
        if (closed) return;
        closed = true;
        try {reader?.cancel()?.catch?.(() => {})} catch {}
        try {writer?.abort?.()?.catch?.(() => {})} catch {}
        try {socket?.close()} catch {}
    };
    return {connect: connectSstp, establish, readPpp, ping: () => write(controlPacket(8)), write, close, get bufferedLength() {return buffered.length}};
};
const createSstpTcp = (sstp, sourceIp, targetIp, targetPort) => {
    const sourceBytes = sstpIpv4Bytes(sourceIp), targetBytes = sstpIpv4Bytes(targetIp);
    if (!sourceBytes || !targetBytes) throw new Error('SSTP TCP requires IPv4');
    const sourcePort = 10000 + sstpRandom16() % 50000, ipTemplate = new Uint8Array(20), pseudoHeader = new Uint8Array(12 + 20 + sstpMss);
    let sequence = sstpRandom32(), acknowledgement = 0, ipId = 0, advertisedWindow = 65535;
    let sndUnA = 0, peerScale = 0, serverWindow = 65535, rto = sstpRto, retries = 0, retransQueue = [], retransTimer = null, windowWaiters = [], tcpClosed = false;
    const seqGt = (a, b) => ((a - b) | 0) > 0, seqLe = (a, b) => ((a - b) | 0) <= 0;
    const wake = err => {const waiters = windowWaiters; windowWaiters = []; for (const resolver of waiters) resolver(err);};
    const armRto = () => {
        if (retransTimer || !retransQueue.length || tcpClosed) return;
        retransTimer = setTimeout(() => {
            retransTimer = null;
            if (tcpClosed || !retransQueue.length) return;
            if (++retries > 8) {tcpAbort(); return;}
            rto = Math.min(rto * 2, 30000);
            sstp.write(retransQueue[0].pkt).catch(() => {});
            armRto();
        }, rto);
    };
    const tcpAbort = () => {
        if (tcpClosed) return;
        tcpClosed = true;
        clearTimeout(retransTimer), retransTimer = null;
        retransQueue = [];
        wake(true);
        sstp.close();
    };
    const feed = matched => {
        if (matched.flags & 0x02) {peerScale = matched.windowScale ?? 0; sndUnA = matched.ack; serverWindow = matched.window;}
        const prevWindow = serverWindow;
        if (!(matched.flags & 0x02)) serverWindow = matched.window << peerScale;
        if ((matched.flags & 0x10) && seqGt(matched.ack, sndUnA) && seqLe(matched.ack, sequence)) {
            sndUnA = matched.ack;
            while (retransQueue.length && seqLe((retransQueue[0].seq + retransQueue[0].len) >>> 0, sndUnA)) retransQueue.shift();
            retries = 0, rto = sstpRto;
            clearTimeout(retransTimer), retransTimer = null;
            retransQueue.length && armRto();
            wake();
        } else if (serverWindow > prevWindow) wake();
    };
    const send = async data => {
        if (!data.length) return;
        if (tcpClosed) throw new Error('SSTP connection is closed');
        let offset = 0, frames = [];
        while (offset < data.length) {
            let tail = Math.min(sstpMss, data.length - offset);
            for (;;) {
                if (tcpClosed) throw new Error('SSTP connection is closed');
                const avail = Math.min(serverWindow, sstpSendCap) - ((sequence - sndUnA) >>> 0);
                if (avail >= tail) break;
                if (avail > 0) {tail = avail; break;}
                if (frames.length) {await sstp.write(frames.length === 1 ? frames[0] : cat(...frames)); frames = []; armRto();}
                await new Promise((resolve, reject) => {
                    let probeTimer = null;
                    windowWaiters.push(v => {clearTimeout(probeTimer); v ? reject(new Error('SSTP send aborted')) : resolve(false);});
                    probeTimer = setTimeout(() => {sstp.write(frame(0x18, data.subarray(offset, offset + 1))).catch(() => {}); sstp.ping().catch(() => {}); resolve(false);}, sstpRto);
                });
            }
            const seg = data.subarray(offset, offset + tail);
            frames.push(frame(0x18, seg));
            retransQueue.push({seq: sequence, len: tail, pkt: frames[frames.length - 1]});
            sequence = (sequence + tail) >>> 0;
            offset += tail;
        }
        if (frames.length) {await sstp.write(frames.length === 1 ? frames[0] : cat(...frames)); armRto();}
    };
    ipTemplate.set([0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6]), ipTemplate.set(sourceBytes, 12), ipTemplate.set(targetBytes, 16);
    pseudoHeader.set(sourceBytes), pseudoHeader.set(targetBytes, 4), pseudoHeader[9] = 6;
    const frame = (flags, payload = emptyU8) => {
        const syn = (flags & 0x02) !== 0, tcpOptions = syn ? sstpSynOptions : emptyU8;
        const tcpHeaderLength = 20 + tcpOptions.length, tcpLength = tcpHeaderLength + payload.length, ipLength = 20 + tcpLength, packetLength = 8 + ipLength, packet = new Uint8Array(packetLength), view = new DataView(packet.buffer);
        packet.set([0x10, 0, (packetLength >> 8) & 0x0f, packetLength & 0xff, 0xff, 3, 0, 0x21]), packet.set(ipTemplate, 8);
        view.setUint16(10, ipLength), view.setUint16(12, ipId = (ipId + 1) & 0xffff), view.setUint16(18, sstpChecksum(packet, 8, 20));
        view.setUint16(28, sourcePort), view.setUint16(30, targetPort), view.setUint32(32, sequence), view.setUint32(36, acknowledgement);
        packet[40] = (tcpHeaderLength / 4) << 4, packet[41] = flags;
        view.setUint16(42, syn ? 65535 : advertisedWindow);
        if (tcpOptions.length) packet.set(tcpOptions, 48);
        if (payload.length) packet.set(payload, 28 + tcpHeaderLength);
        pseudoHeader[10] = tcpLength >> 8, pseudoHeader[11] = tcpLength & 0xff, pseudoHeader.set(packet.subarray(28, 28 + tcpLength), 12);
        view.setUint16(44, sstpChecksum(pseudoHeader, 0, 12 + tcpLength));
        return packet;
    };
    const match = (ip, needOptions) => {
        if (ip.length < 40 || (ip[0] >> 4) !== 4 || ip[9] !== 6) return null;
        const ipHeaderLength = (ip[0] & 0x0f) * 4;
        if (ipHeaderLength < 20 || ip.length < ipHeaderLength + 20) return null;
        for (let i = 0; i < 4; i++) if (ip[12 + i] !== targetBytes[i] || ip[16 + i] !== sourceBytes[i]) return null;
        if (sstpU16(ip, ipHeaderLength) !== targetPort || sstpU16(ip, ipHeaderLength + 2) !== sourcePort) return null;
        const tcpHeaderLength = ((ip[ipHeaderLength + 12] >> 4) & 0x0f) * 4, dataOffset = ipHeaderLength + tcpHeaderLength;
        if (tcpHeaderLength < 20 || dataOffset > ip.length) return null;
        let windowScale = null;
        if (needOptions) for (let offset = ipHeaderLength + 20; offset < dataOffset;) {
            const type = ip[offset];
            if (type === 0) break;
            if (type === 1) {
                offset++;
                continue;
            }
            if (offset + 1 >= dataOffset) break;
            const length = ip[offset + 1];
            if (length < 2 || offset + length > dataOffset) break;
            if (type === 3 && length === 3) windowScale = Math.min(ip[offset + 2], 14);
            offset += length;
        }
        return {flags: ip[ipHeaderLength + 13], sequence: sstpU32(ip, ipHeaderLength + 4), ack: sstpU32(ip, ipHeaderLength + 8), window: sstpU16(ip, ipHeaderLength + 14), dataOffset, windowScale};
    };
    const handshake = async () => {
        await sstp.write(frame(0x02));
        sequence = (sequence + 1) >>> 0;
        for (let attempts = 0; attempts < 30; attempts++) {
            const ppp = await sstp.readPpp(15000);
            if (!ppp || ppp.protocol !== 0x0021) continue;
            const matched = match(ppp.ip, true);
            if (!matched) continue;
            if (matched.flags & 0x04) throw new Error('SSTP target reset TCP handshake');
            if ((matched.flags & 0x12) === 0x12) {
                advertisedWindow = Math.min(65535, Math.ceil(sstpTcpReceiveWindow / (1 << (matched.windowScale ?? 0))));
                feed(matched);
                acknowledgement = (matched.sequence + 1) >>> 0;
                await sstp.write(frame(0x10));
                return;
            }
        }
        throw new Error('SSTP TCP handshake timed out');
    };
    return {frame, match, handshake, feed, send, abort: tcpAbort, get acknowledgement() {return acknowledgement}, set acknowledgement(value) {acknowledgement = value}};
};
const connectViaSstpProxy = async (sstpAuth, parsedRequest) => {
    if (!sstpAuth || parsedRequest.addrType === 4) return null;
    const {hostname, port} = sstpAuth;
    if (!hostname || !(port > 0 && port <= 65535)) return null;
    let closed = false, controller = null, tcp = null;
    const sstp = createSstpSession(sstpAuth.username, sstpAuth.password), close = () => {
        if (closed) return;
        closed = true;
        tcp?.abort();
        sstp.close();
    };
    try {
        const targetIpPromise = resolveTargetIpv4(parsedRequest);
        await sstp.connect(hostname, port);
        const [sourceIp, targetIp] = await Promise.all([sstp.establish(), targetIpPromise]);
        if (!targetIp) throw new Error('SSTP target has no IPv4 address');
        tcp = createSstpTcp(sstp, sourceIp, targetIp, parsedRequest.port);
        await tcp.handshake();
        const readable = new ReadableStream({
            type: 'bytes',
            start(streamController) {controller = streamController},
            cancel: close
        });
        (async () => {
            let pending = [], pendingLength = 0;
            const flush = () => {
                if (!pendingLength || closed) return;
                controller.enqueue(pending.length === 1 ? pending[0] : cat(...pending));
                pending = [], pendingLength = 0;
                sstp.write(tcp.frame(0x10)).catch(close);
            };
            try {
                for (; ;) {
                    if (controller.desiredSize < -sstpBackpressure) await scheduler.wait(4);
                    const ppp = await sstp.readPpp(60000);
                    if (!ppp || ppp.protocol !== 0x0021) continue;
                    const matched = tcp.match(ppp.ip);
                    if (!matched) continue;
                    tcp.feed(matched);
                    if (matched.flags & 0x04) throw new Error('SSTP target reset connection');
                    if (matched.dataOffset < ppp.ip.length) {
                        const data = ppp.ip.subarray(matched.dataOffset);
                        if (data.length) {
                            tcp.acknowledgement = (matched.sequence + data.length) >>> 0;
                            pending.push(new Uint8Array(data)), pendingLength += data.length;
                        }
                    }
                    if (matched.flags & 0x01) {
                        flush();
                        tcp.acknowledgement = (tcp.acknowledgement + 1) >>> 0;
                        await sstp.write(tcp.frame(0x11));
                        return;
                    }
                    if (sstp.bufferedLength < 4 || pendingLength >= 32768) flush();
                }
            } catch {
                try {controller.error(new Error('SSTP connection failed'))} catch {}
            } finally {
                try {pendingLength && flush()} catch {}
                try {controller.close()} catch {}
                tcp.abort();
                close();
            }
        })();
        const writable = new WritableStream({
            async write(chunk) {
                if (closed) throw new Error('SSTP connection is closed');
                await tcp.send(chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk));
            },
            close() {return closed ? undefined : sstp.write(tcp.frame(0x11)).catch(close)},
            abort: close
        });
        return {readable, writable, close};
    } catch {
        close();
        return null;
    }
};
const stunAttr = (t, v) => {
    const l = v.length, b = new Uint8Array(4 + l + (4 - l % 4) % 4);
    b[0] = t >> 8, b[1] = t & 0xff, b[2] = l >> 8, b[3] = l & 0xff, b.set(v, 4);
    return b;
};
const stunMsg = (t, tid, a) => {
    const bd = cat(...a), l = bd.length, h = new Uint8Array(20 + l);
    h[0] = t >> 8, h[1] = t & 0xff, h[2] = l >> 8, h[3] = l & 0xff, h.set(magic, 4), h.set(tid, 8), h.set(bd, 20);
    return h;
};
const xorPeer = (ip, port) => {
    const b = new Uint8Array(8);
    b[1] = 1;
    const xp = port ^ 0x2112;
    b[2] = xp >> 8, b[3] = xp & 0xff;
    let p = 0, num = 0;
    for (let i = 0; i < ip.length; i++) {
        const c = ip.charCodeAt(i);
        if (c === 46) {
            b[4 + p] = num ^ magic[p++];
            num = 0;
        } else {num = num * 10 + (c - 48)}
    }
    b[4 + p] = num ^ magic[p];
    return b;
};
const parseStun = d => {
    if (d.length < 20 || magic.some((v, i) => d[4 + i] !== v)) return null;
    const ml = (d[2] << 8) | d[3], attrs = {};
    for (let o = 20; o + 4 <= 20 + ml;) {
        const t = (d[o] << 8) | d[o + 1], l = (d[o + 2] << 8) | d[o + 3];
        if (o + 4 + l > d.length) break;
        attrs[t] = d.subarray(o + 4, o + 4 + l);
        o += 4 + l + (4 - l % 4) % 4;
    }
    return {type: (d[0] << 8) | d[1], attrs, tid: d.slice(8, 20)};
};
const parseErr = d => d?.length >= 4 ? (d[2] & 7) * 100 + d[3] : 0;
const addIntegrity = async (m, cryptoKey) => {
    const l = m.length, c = new Uint8Array(l + 24);
    c.set(m);
    const nl = (m[2] << 8 | m[3]) + 24;
    c[2] = nl >> 8, c[3] = nl & 0xff;
    const sig = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, c.subarray(0, l)));
    c[l] = 0x00, c[l + 1] = 0x08, c[l + 2] = 0x00, c[l + 3] = 0x14, c.set(sig, l + 4);
    return c;
};
const readStun = async (rd, buf) => {
    let chunks = buf && buf.length ? [buf] : [];
    let total = buf ? buf.length : 0;
    const pull = async () => {
        const {done, value} = await rd.read();
        if (done) throw new Error();
        chunks.push(value);
        total += value.length;
    };
    const getB = () => {
        if (chunks.length === 1) return chunks[0];
        const b = new Uint8Array(total);
        let o = 0;
        for (let i = 0; i < chunks.length; i++) {
            b.set(chunks[i], o);
            o += chunks[i].length;
        }
        chunks = [b];
        return b;
    };
    try {
        while (total < 20) await pull();
        let b = getB();
        if (b[4] !== 0x21 || b[5] !== 0x12 || b[6] !== 0xA4 || b[7] !== 0x42) return null;
        const n = 20 + ((b[2] << 8) | b[3]);
        if (n > 8192) return null;
        while (total < n) await pull();
        b = getB();
        return [parseStun(b.subarray(0, n)), total > n ? b.subarray(n) : null];
    } catch {return null}
};
const md5 = async s => new Uint8Array(await crypto.subtle.digest('MD5', textEncoder.encode(s)));
const connectViaTurnProxy = async ({hostname, port, username, password}, {addrType, port: targetPort, host, isHttp}, useTls = false) => {
    if (addrType === 4 || (isHttp && addrTypeIs(host) === 4)) return null;
    const targetIp = resolveTargetIpv4({addrType, host, isHttp});
    let ctrl = null, data = null, dataPromise = null, ctrlTls = null, dataTls = null, cw = null, cr = null, ctrlExtra = null, closed = false, refreshTimer = null;
    const proxyIsIp = addrTypeIs(hostname) !== 3;
    const close = () => {
        closed = true;
        if (refreshTimer !== null) clearTimeout(refreshTimer), refreshTimer = null;
        [ctrl, data, ctrlTls, dataTls].forEach(s => {try {s?.close()} catch {}});
        [cr, cw].forEach(lock => {try {lock?.releaseLock()} catch {}});
    };
    const createConn = async () => {
        let sock = null, tls = null, isCustom = false;
        try {
            if (useTls && proxyIsIp) {
                isCustom = true;
                sock = await concurrentConnect(hostname, port, 2, {allowHalfOpen: false});
            } else {
                try {
                    sock = await concurrentConnect(hostname, port, 2, useTls ? {secureTransport: 'on', allowHalfOpen: false} : undefined);
                } catch {
                    if (!useTls) throw new Error();
                    isCustom = true;
                    sock = await concurrentConnect(hostname, port, 2, {allowHalfOpen: false});
                }
            }
            if (isCustom) {
                tls = new TlsClient(sock, {serverName: proxyIsIp ? "" : hostname});
                await tls.handshake();
            }
            return {sock, tls, isCustom};
        } catch (e) {
            try {await tls?.close()} catch {}
            try {sock?.close()} catch {}
            throw e;
        }
    };
    const newTid = () => crypto.getRandomValues(new Uint8Array(12));
    const sameTid = (a, b) => a?.length === b?.length && a.every((v, i) => v === b[i]);
    const tidKey = tid => {
        let key = '';
        for (let i = 0; i < tid.length; i++) key += tid[i].toString(16).padStart(2, '0');
        return key;
    };
    const readMatching = async (rd, expectedTid, buffered = null, pending = null) => {
        const expectedKey = tidKey(expectedTid), cached = pending?.get(expectedKey);
        if (cached) {
            pending.delete(expectedKey);
            return [cached, buffered];
        }
        let extra = buffered;
        for (; ;) {
            const result = await readStun(rd, extra);
            if (!result) throw new Error();
            const [msg, next] = result;
            extra = next;
            if (sameTid(msg.tid, expectedTid)) return [msg, extra];
            if (pending) pending.set(tidKey(msg.tid), msg);
        }
    };
    const ctrlPending = new Map();
    const readControl = async expectedTid => {
        const [msg, extra] = await readMatching(cr, expectedTid, ctrlExtra, ctrlPending);
        ctrlExtra = extra;
        return msg;
    };
    const u32 = value => new Uint8Array([(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255]);
    const readU32 = value => value?.length >= 4 ? value[0] * 0x1000000 + value[1] * 0x10000 + value[2] * 0x100 + value[3] : 0;
    let cryptoKey = null, aa = [], authRealm = '';
    const sign = m => cryptoKey ? addIntegrity(m, cryptoKey) : m;
    const updateAuth = async response => {
        const nonce = response?.attrs?.[0x015]?.slice();
        if (!username || !nonce?.length) return false;
        const realm = response.attrs?.[0x014]?.length ? textDecoder.decode(response.attrs[0x014]) : authRealm;
        if (!realm) return false;
        if (realm !== authRealm || !cryptoKey) {
            const keyBytes = await md5(`${username}:${realm}:${password}`);
            cryptoKey = await crypto.subtle.importKey('raw', keyBytes, {name: 'HMAC', hash: 'SHA-1'}, false, ['sign']);
        }
        authRealm = realm, aa = [stunAttr(0x006, textEncoder.encode(username)), stunAttr(0x014, textEncoder.encode(authRealm)), stunAttr(0x015, nonce)];
        return true;
    };
    const controlRequest = async (type, attrs, expectedType) => {
        for (let attempt = 0; attempt < 2; attempt++) {
            if (closed) throw new Error();
            const tid = newTid();
            await cw.write(await sign(stunMsg(type, tid, [...attrs, ...aa])));
            const response = await readControl(tid);
            if (response?.type === expectedType) return response;
            const errCode = parseErr(response?.attrs?.[0x009]);
            if ((errCode === 401 || errCode === 438) && await updateAuth(response)) continue;
            throw new Error();
        }
        throw new Error();
    };
    try {
        const ctrlPromise = createConn();
        dataPromise = createConn().then(res => {
            data = res.sock, dataTls = res.tls;
            if (closed) {
                try {res.tls?.close()} catch {}
                try {res.sock?.close()} catch {}
            }
            return res;
        });
        dataPromise.catch(() => {});
        const cRes = await ctrlPromise;
        ctrl = cRes.sock, ctrlTls = cRes.tls;
        const cIsCustom = cRes.isCustom;
        cw = cIsCustom ? {write: c => ctrlTls.write(c), releaseLock: () => {}} : ctrl.writable.getWriter();
        cr = cIsCustom ? {
            read: async () => {
                const v = await ctrlTls.read();
                return v ? {value: v, done: false} : {done: true};
            },
            releaseLock: () => {}
        } : ctrl.readable.getReader();
        let tid = newTid();
        await cw.write(stunMsg(0x003, tid, [stunAttr(0x019, new Uint8Array([6, 0, 0, 0]))]));
        let r = await readControl(tid);
        if (!r) throw new Error();
        const targetAddress = await targetIp;
        if (!targetAddress) throw new Error();
        const peer = stunAttr(0x012, xorPeer(targetAddress, targetPort));
        let permissionTid = null, connectTid = null, pm = null, cm = null;
        if (r.type === 0x113 && username && parseErr(r.attrs[0x009]) === 401) {
            const realm = textDecoder.decode(r.attrs[0x014] ?? []), nonce = r.attrs[0x015] ?? [], keyBytes = await md5(`${username}:${realm}:${password}`);
            cryptoKey = await crypto.subtle.importKey('raw', keyBytes, {name: 'HMAC', hash: 'SHA-1'}, false, ['sign']), authRealm = realm;
            aa = [stunAttr(0x006, textEncoder.encode(username)), stunAttr(0x014, textEncoder.encode(realm)), stunAttr(0x015, nonce)];
            const allocateTid = newTid();
            permissionTid = newTid(), connectTid = newTid();
            const [am, permissionMsg, connectMsg] = await Promise.all([sign(stunMsg(0x003, allocateTid, [stunAttr(0x019, new Uint8Array([6, 0, 0, 0])), ...aa])), sign(stunMsg(0x008, permissionTid, [peer, ...aa])), sign(stunMsg(0x00A, connectTid, [peer, ...aa]))]);
            pm = permissionMsg, cm = connectMsg;
            await cw.write(cat(am, pm, cm));
            r = await readControl(allocateTid);
        } else if (r.type === 0x103) {
            permissionTid = newTid(), connectTid = newTid();
            [pm, cm] = await Promise.all([sign(stunMsg(0x008, permissionTid, [peer, ...aa])), sign(stunMsg(0x00A, connectTid, [peer, ...aa]))]);
            await cw.write(cat(pm, cm));
        } else {throw new Error()}
        if (r?.type !== 0x103) throw new Error();
        let allocTtl = readU32(r.attrs?.[0x00D]) || 600;
        r = await readControl(permissionTid);
        if (r?.type !== 0x108) throw new Error();
        r = await readControl(connectTid);
        if (r?.type !== 0x10A || !r.attrs[0x02A]) throw new Error();
        const dRes = await dataPromise, dIsCustom = dRes.isCustom, dw = dIsCustom ? {write: c => dataTls.write(c), releaseLock: () => {}} : data.writable.getWriter();
        const dr = dIsCustom ? {
            read: async () => {
                const v = await dataTls.read();
                return v ? {value: v, done: false} : {done: true};
            },
            releaseLock: () => {}
        } : data.readable.getReader();
        tid = newTid();
        await dw.write(await sign(stunMsg(0x00B, tid, [stunAttr(0x02A, r.attrs[0x02A]), ...aa])));
        let extra;
        [r, extra] = await readMatching(dr, tid);
        if (r?.type !== 0x10B) throw new Error();
        if (!dIsCustom) dr.releaseLock(), dw.releaseLock();
        const tlsStream = dIsCustom ? tlsStreamAdapter(dataTls) : null, readable = tlsStream ? tlsStream.readable : data.readable, writable = tlsStream ? tlsStream.writable : data.writable;
        let retryCount = 0;
        const renew = async () => {
            if (closed) return;
            try {
                const refreshRes = await controlRequest(0x004, [stunAttr(0x00D, u32(allocTtl))], 0x104), newAllocTtl = readU32(refreshRes.attrs?.[0x00D]);
                if (newAllocTtl === 0) throw new Error();
                if (newAllocTtl > 0) allocTtl = newAllocTtl;
                retryCount = 0;
                if (!closed) refreshTimer = setTimeout(renew, Math.min(300000, Math.max(5000, Math.floor(allocTtl * 500))));
            } catch {
                if (closed) return;
                retryCount++, retryCount <= 3 ? refreshTimer = setTimeout(renew, retryCount * 2000) : close();
            }
        };
        if (!closed) refreshTimer = setTimeout(renew, Math.min(300000, Math.max(5000, Math.floor(allocTtl * 500))));
        return {readable, writable, close, extra};
    } catch {
        close();
        return null;
    }
};
const extractSniBytes = (data) => {
    if (!data || data.length === 0) return null;
    if (data[0] !== 0x16) return null;
    if (data.length < 5) return {needMore: true};
    const recordLen = (data[3] << 8) | data[4];
    if (data.length < 5 + recordLen) return {needMore: true};
    if (data[5] !== 0x01) return null;
    let offset = 43;
    if (offset >= data.length) return {needMore: true};
    offset += 1 + data[offset];
    if (offset + 2 > data.length) return {needMore: true};
    offset += 2 + ((data[offset] << 8) | data[offset + 1]);
    if (offset >= data.length) return {needMore: true};
    offset += 1 + data[offset];
    if (offset + 2 > data.length) return null;
    const extLen = (data[offset] << 8) | data[offset + 1];
    offset += 2;
    const extEnd = offset + extLen;
    if (extEnd > data.length) return {needMore: true};
    while (offset + 4 <= extEnd) {
        const extType = (data[offset] << 8) | data[offset + 1], len = (data[offset + 2] << 8) | data[offset + 3];
        offset += 4;
        if (extType === 0x0000) {
            let sniOffset = offset + 2;
            const sniEnd = offset + len;
            while (sniOffset + 3 <= sniEnd) {
                const nameType = data[sniOffset], nameLen = (data[sniOffset + 1] << 8) | data[sniOffset + 2];
                sniOffset += 3;
                if (nameType === 0x00) {
                    if (sniOffset + nameLen <= sniEnd) return {offset: sniOffset, len: nameLen};
                    return {needMore: true};
                }
                sniOffset += nameLen;
            }
        }
        offset += len;
    }
    return null;
};
const ipv4ToNat64Ipv6 = (ipv4Address, nat64Prefixes) => {
    const parts = ipv4Address.split('.');
    let hexStr = "";
    for (let i = 0; i < 4; i++) {
        let h = (parts[i] | 0).toString(16);
        hexStr += (h.length === 1 ? "0" + h : h);
        if (i === 1) hexStr += ":";
    }
    return `[${nat64Prefixes}${hexStr}]`;
};
const dohDnsHandler = async (payload) => {
    if (payload.byteLength < 2) return null;
    const dnsQueryData = payload.subarray(2);
    const resp = await Promise.any(dohEndpoints.map(endpoint =>
        fetch(endpoint, {method: 'POST', headers: dohHeaders, body: dnsQueryData}).then(response => {
            if (!response.ok) throw new Error();
            return response;
        })
    ));
    const dnsQueryResult = await resp.arrayBuffer();
    const udpSize = dnsQueryResult.byteLength;
    const packet = new Uint8Array(2 + udpSize);
    packet[0] = (udpSize >> 8) & 0xff, packet[1] = udpSize & 0xff;
    packet.set(new Uint8Array(dnsQueryResult), 2);
    return packet;
};
const createDnsWriter = (state, writable, close, closeAfterResponse) => {
    let pending = emptyU8, closed = false;
    const sendDnsResponse = async (dnsPack) => {
        if (state.ssOutbound) {
            if (state.ssResponseSalt) {
                writable.send(state.ssResponseSalt);
                state.ssResponseSalt = null;
            }
            const encryptedDns = await ssAeadEncryptChunks(state.ssOutbound, dnsPack);
            if (encryptedDns.byteLength) writable.send(encryptedDns);
        } else {
            writable.send(dnsPack);
        }
    };
    return async (chunk) => {
        if (closed || !chunk?.byteLength) return;
        chunk = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        let buf = chunk;
        if (pending.byteLength) {
            buf = new Uint8Array(pending.byteLength + chunk.byteLength);
            buf.set(pending);
            buf.set(chunk, pending.byteLength);
            pending = emptyU8;
        }
        let offset = 0;
        while (buf.byteLength - offset >= 2) {
            const dnsLen = (buf[offset] << 8) | buf[offset + 1];
            const end = offset + 2 + dnsLen;
            if (buf.byteLength < end) break;
            const dnsPack = await dohDnsHandler(buf.subarray(offset, end));
            if (dnsPack?.byteLength) await sendDnsResponse(dnsPack);
            offset = end;
            if (closeAfterResponse) {
                closed = true;
                close();
                return;
            }
        }
        if (offset < buf.byteLength) pending = buf.slice(offset);
    };
};
const connectNat64 = async (addrType, hostname, port, nat64Auth, proxyAll, limit, isHttp) => {
    const nat64Prefixes = nat64Auth.charCodeAt(0) === 91 ? nat64Auth.slice(1, -1) : nat64Auth;
    if (!proxyAll) return concurrentConnect(`[${nat64Prefixes}6815:3598]`, port, limit);
    const ip = await resolveTargetIpv4({addrType, host: hostname, isHttp});
    if (ip) return concurrentConnect(ipv4ToNat64Ipv6(ip, nat64Prefixes), port, limit);
    if (addrType === 4 || (isHttp && addrTypeIs(hostname) === 4)) return concurrentConnect(hostname, port, limit);
    return null;
};
const txtdnsResult = async (txtdns) => {
    const answer = await concurrentDnsResolve(txtdns, 'TXT');
    if (!answer) return null;
    let txtData, i = 0, len = answer.length;
    for (; i < len; i++) if (answer[i].type === 16) {
        txtData = answer[i].data;
        break;
    }
    if (!txtData) return null;
    if (txtData.charCodeAt(0) === 34 && txtData.charCodeAt(txtData.length - 1) === 34) txtData = txtData.slice(1, -1);
    const raw = txtData.split(/,|\\010|\n/), prefixes = [];
    for (i = 0, len = raw.length; i < len; i++) {
        const s = raw[i].trim();
        if (s) prefixes.push(s);
    }
    return prefixes.length ? prefixes : null;
};
const proxyIpRegex = /william|fxpip/i;
const connectProxyIp = async (param, limit, txt) => {
    if (param === undefined) param = await getCurrentColo() || proxyHost;
    if (txt || proxyIpRegex.test(param)) {
        let resolvedIps = await txtdnsResult(param);
        if (!resolvedIps || resolvedIps.length === 0) return null;
        if (resolvedIps.length > limit) {
            for (let i = resolvedIps.length - 1; i > 0; i--) {
                const j = (Math.random() * (i + 1)) | 0;
                [resolvedIps[i], resolvedIps[j]] = [resolvedIps[j], resolvedIps[i]];
            }
            resolvedIps = resolvedIps.slice(0, limit);
        }
        const connectionPromises = resolvedIps.map(ip => {
            const [host, port] = parseHostPort(ip, 443);
            return createConnect(host, port);
        });
        return raceAny(connectionPromises).catch(() => null);
    }
    const [host, port] = parseHostPort(param, 443);
    return concurrentConnect(host, port, limit);
};
const strategyExecutorMap = new Map([
    [0, (req, _param, limit) => concurrentConnect(req.host, req.port, limit)],
    [1, async (req, param, limit, _txt) => connectViaSocksProxy(req.addrType, req.port, param, req.addrBytes, limit)],
    [2, async (req, param, limit, _txt) => connectViaHttpProxy(req.host, req.port, param, limit)],
    [6, async (req, param, limit, _txt) => connectViaHttpProxy(req.host, req.port, param, limit, true)],
    [3, async (_req, param, limit, txt) => connectProxyIp(param, limit, txt)],
    [4, async (req, param, limit, _txt) => connectNat64(req.addrType, req.host, req.port, param.nat64Auth, param.proxyAll, limit, req.isHttp)],
    [5, async (req, param, _limit, _txt) => connectViaTurnProxy(param, req)],
    [7, async (req, param, _limit, _txt) => connectViaTurnProxy(param, req, true)],
    [8, async (req, param, _limit, _txt) => connectViaSstpProxy(param, req)]
]);
const concurrentStrategyExec = (parsedRequest, params, exec, limit, txt) => {
    const attempts = params.map(param => Promise.resolve().then(() => exec(parsedRequest, param, limit, txt)));
    return raceAny(attempts);
};
const getUrlParam = (offset, len) => {
    if (len <= 0) return null;
    const sub = wasmMem.subarray(dataPtr + offset, dataPtr + offset + len);
    return len <= 64 ? String.fromCharCode.apply(null, sub) : textDecoder.decode(sub);
};
const urlListCacheDict = new Map(), urlListCacheKeys = new Array(urlParamCacheLimit), directFailTable = new Set();
let urlListCacheIndex = 0;
const portMap = {1: 1080, 2: 80, 5: 3478, 6: 443, 7: 5349};
const establishTcpConnection = async (parsedRequest, request) => {
    let u = request.url, clean = u.slice(u.indexOf('/', 10) + 1), list = [];
    const c = clean.charCodeAt(clean.length - 1);
    if (c === 47 || c === 61) clean = clean.slice(0, -1);
    let cachedResult = urlListCacheDict.get(clean);
    if (cachedResult !== undefined) {
        list = cachedResult.list;
        if (cachedResult.aiList && parsedRequest.isAiDomain) {
            if (colo === null) await getCurrentColo();
            if (colo === 'HKG') list = cachedResult.aiList;
        }
    } else {
        let normalList = [], aiList = null;
        if (clean.length < 6 || clean.length > 2048) {
            normalList.push({type: 0}, {type: 3}, {type: 3, param: proxyHost});
            aiList = [{type: 3, param: aiProxyip}, {type: 3}, {type: 3, param: proxyHost}];
        } else {
            const urlBytes = textEncoder.encode(clean);
            wasmMem.set(urlBytes, dataPtr);
            parseUrlWasm(urlBytes.length);
            const r = wasmRes;
            const ipParam = getUrlParam(r[21], r[22]), txtIpParam = getUrlParam(r[28], r[29]);
            const proxyAll = r[23] === 1;
            const proxyItems = [];
            const add = (targetList, v, t, txt) => {
                if (!v) return;
                const parts = decodeURIComponent(v).split(',').filter(Boolean);
                if (txt) {
                    for (let i = 0; i < parts.length; i++) targetList.push({type: t, param: parts[i], txt});
                } else if (parts.length) {
                    const parsedParams = parts.map(part => {
                        if (t === 4) return {nat64Auth: part, proxyAll};
                        if (t === 8) {
                            const auth = parseAuthString(part, 443);
                            return auth.username && auth.password ? auth : {...auth, username: 'vpn', password: 'vpn'};
                        }
                        if (portMap[t]) return parseAuthString(part, portMap[t]);
                        return part;
                    });
                    targetList.push({type: t, param: parsedParams, concurrent: true});
                }
            };
            add(proxyItems, getUrlParam(r[15], r[16]), 1);
            add(proxyItems, getUrlParam(r[17], r[18]), 2);
            add(proxyItems, getUrlParam(r[26], r[27]), 6);
            add(proxyItems, getUrlParam(r[32], r[33]), 8);
            add(proxyItems, getUrlParam(r[24], r[25]), 5);
            add(proxyItems, getUrlParam(r[30], r[31]), 7);
            add(proxyItems, getUrlParam(r[19], r[20]), 4);
            if (proxyAll) {
                normalList.push(...proxyItems);
                if (!normalList.length) normalList.push({type: 0});
                aiList = null;
            } else {
                normalList.push({type: 0}, ...proxyItems), add(normalList, ipParam, 3), add(normalList, txtIpParam, 3, true);
                normalList.push({type: 3}, {type: 3, param: proxyHost}), aiList = [...proxyItems];
                add(aiList, ipParam || aiProxyip, 3), add(aiList, txtIpParam, 3, true), aiList.push({type: 3}, {type: 3, param: proxyHost});
            }
        }
        const oldKey = urlListCacheKeys[urlListCacheIndex];
        if (oldKey !== undefined) urlListCacheDict.delete(oldKey);
        urlListCacheKeys[urlListCacheIndex] = clean;
        urlListCacheDict.set(clean, {list: normalList, aiList});
        urlListCacheIndex = (urlListCacheIndex + 1) % urlParamCacheLimit;
        list = normalList;
        if (aiList && parsedRequest.isAiDomain) {
            if (colo === null) await getCurrentColo();
            if (colo === 'HKG') list = aiList;
        }
    }
    const skipDirect = list.length > 1 && (parsedRequest.isAiDomain || directFailTable.has(parsedRequest.host));
    for (const {type, concurrent, param, txt} of list) {
        if (type === 0 && skipDirect) continue;
        try {
            const exec = strategyExecutorMap.get(type);
            const sub = (concurrent && Array.isArray(param)) ? Math.max(1, Math.floor(concurrency / (param.length || 1))) : undefined;
            const socket = await (sub ? concurrentStrategyExec(parsedRequest, param, exec, sub, txt) : exec(parsedRequest, param, undefined, txt));
            if (socket) return {socket};
        } catch {}
        if (type === 0) (directFailTable.add(parsedRequest.host), directFailTable.size > 200 && directFailTable.delete(directFailTable.values().next().value));
    }
    return null;
};
const manualPipe = async (readable, writable, close) => {
    const safeBufferSize = bufferSize - maxChunkLen, checkInterval = wsHighWaterMark >> 1;
    let bufferView = new Uint8Array(bufferSize), spareBuffer = new ArrayBuffer(maxChunkLen);
    let offset = 0, transferred = checkInterval, timerId = null, isReading = false, needsFlush = false, protectFlush = false, waitMs = 4, chunkLen = 0, done, value;
    const flushBuffer = () => {
        if (isReading) return needsFlush = true;
        if (offset > 0) (writable.send(bufferView.subarray(0, offset)), transferred += offset, offset = 0);
        needsFlush = false, protectFlush = false, timerId && (clearTimeout(timerId), timerId = null);
    };
    const reader = readable.getReader({mode: 'byob'});
    try {
        while (true) {
            if (offset > 0 && protectFlush) {
                ({done, value} = await reader.read(new Uint8Array(spareBuffer, 0, maxChunkLen)));
                bufferView.set(value, offset), spareBuffer = value.buffer;
            } else {
                isReading = offset > 0;
                ({done, value} = await reader.read(new Uint8Array(bufferView.buffer, offset, maxChunkLen)));
                isReading = false, bufferView = new Uint8Array(value.buffer);
            }
            if (done) break;
            chunkLen = value.byteLength, chunkLen < maxChunkLen && (waitMs = 4), offset += chunkLen;
            needsFlush || offset > safeBufferSize ? flushBuffer() : (protectFlush = chunkLen < maxChunkLen, timerId ||= setTimeout(flushBuffer, waitMs >> 2));
            if (transferred >= checkInterval) {
                if (writable.bufferedAmount > wsHighWaterMark) {
                    do {
                        if (writable.readyState !== 1) throw new Error("socket closed");
                        await scheduler.wait(waitMs), waitMs < 256 && (waitMs <<= 1);
                    } while (writable.bufferedAmount > checkInterval);
                }
                transferred = 0, waitMs > 4 && (waitMs >>= 1);
            }
        }
    } catch {offset = 0, close?.()} finally {isReading = false, flushBuffer()}
};
const createBufferedTcpWriter = (tcpWriter, close) => {
    const buffer = new Uint8Array(32768);
    let offset = 0, timerId = null, closed = false;
    const closeWriter = () => {
        if (closed) return;
        closed = true, timerId && (clearTimeout(timerId), timerId = null), close?.();
    };
    const flush = () => {
        timerId && (clearTimeout(timerId), timerId = null);
        if (!offset || closed) return;
        const len = offset;
        offset = 0;
        try {tcpWriter.write(buffer.subarray(0, len))} catch {closeWriter()}
    };
    return chunk => {
        if (closed) return;
        const data = chunk.constructor === Uint8Array ? chunk : new Uint8Array(chunk), len = data.byteLength;
        if (!len) return;
        offset + len > 32768 && flush(), buffer.set(data, offset), offset += len, offset === 32768 ? flush() : (timerId ||= setTimeout(flush, 1));
    };
};
const createAsyncMicrotaskQueue = (consume, close) => {
    const queue = new Array(256).fill(null);
    let head = 0, tail = 0, size = 0, drainActive = false, closed = false;
    const closeQueue = () => {
        if (closed) return;
        closed = true;
        for (let i = 0; i < 256; i++) queue[i] = null;
        close?.();
    };
    const drainQueue = async () => {
        if (closed) return;
        try {
            while (size > 0 && !closed) {
                const chunk = queue[head];
                queue[head] = null, head = (head + 1) & 255, size--;
                await consume(chunk);
            }
        } catch {closeQueue()} finally {drainActive = false}
    };
    return chunk => {
        if (closed) return;
        if (size === 256) return closeQueue();
        queue[tail] = chunk, tail = (tail + 1) & 255, size++;
        if (!drainActive) drainActive = true, queueMicrotask(drainQueue);
    };
};
const handleSession = async (chunk, state, request, writable, close, isEarlyData = false) => {
    const allowNeedMore = state.allowNeedMore === true;
    if (allowNeedMore) state.needMore = false;
    let parsedRequest, payload, isSs = false;
    const ssEnabled = !state.disableSsAead && !!config?.sspass && !state.tcpWriter && state.socks5State === 0, parseLen = Math.min(chunk.length, 2048);
    wasmMem.set(chunk.subarray(0, parseLen), dataPtr);
    const success = parseProtocolWasm(parseLen, state.socks5State), r = wasmRes, hLen = r[12];
    if (hLen > 0) {
        const handshake = wasmMem.slice(dataPtr, dataPtr + hLen);
        writable.send(handshake);
    }
    if (allowNeedMore && r[14] === 1) return state.needMore = true;
    if (!success) {
        if (r[4] > 0) return state.socks5State = r[4];
        if (ssEnabled && chunk.length >= 34) {
            try {
                const decryptCtx = await createSsAeadCtx(chunk.subarray(0, 16)), plain = await ssAeadDecryptFeed(decryptCtx, chunk.subarray(16)), plainLen = plain.length;
                if (plainLen > 0) {
                    let addrType = plain[0];
                    let addrLen = addrType === 3 ? (plainLen > 1 ? plain[1] : null) : addrType === 1 ? 4 : addrType === 4 ? 16 : -1;
                    if (addrLen !== null && addrLen > 0) {
                        let addrOffset = addrType === 3 ? 2 : 1;
                        const dataOffset = addrOffset + addrLen + 2;
                        if (plainLen >= dataOffset) {
                            const portOffset = dataOffset - 2, port = (plain[portOffset] << 8) | plain[portOffset + 1];
                            payload = plain.subarray(dataOffset);
                            if (enableSniSniff && addrType !== 3 && payload.length > 0) {
                                const sniRes = extractSniBytes(payload);
                                sniRes?.len && (addrType = 3, addrOffset = dataOffset + sniRes.offset, addrLen = sniRes.len);
                            }
                            const addrBytes = plain.subarray(addrOffset, addrOffset + addrLen);
                            wasmMem.set(addrBytes, dataPtr);
                            parsedRequest = {addrType, addrBytes, host: binaryAddrToString(addrType, addrBytes), dataOffset, port, isDns: port === 53, isAiDomain: isAiDomainWasm(addrType, addrLen)};
                            const encryptCtx = await createSsAeadCtx();
                            isSs = true, state.ssInbound = decryptCtx, state.ssOutbound = encryptCtx, state.ssResponseSalt = encryptCtx.salt;
                        }
                    }
                }
            } catch {}
        }
        if (!isSs) return close();
    } else {
        state.socks5State = 0, parsedRequest = {addrType: r[5], port: r[6], dataOffset: r[7], isDns: r[8] === 1, addrBytes: chunk.subarray(r[9], r[9] + r[10]), isHttp: r[11] === 3, isAiDomain: r[34] === 1}, parsedRequest.host = binaryAddrToString(parsedRequest.addrType, parsedRequest.addrBytes), payload = chunk.subarray(parsedRequest.dataOffset);
    }
    if (parsedRequest.isDns) {
        const dnsWriter = createDnsWriter(state, writable, close, !(isEarlyData && payload.byteLength));
        state.tcpWriter = (isSs || state.ssOutbound) ? async (c) => {
            await ssAeadDecryptFeed(state.ssInbound, c instanceof Uint8Array ? c : new Uint8Array(c), dnsWriter);
        } : dnsWriter;
        return await dnsWriter(payload);
    } else {
        const tcpResult = await establishTcpConnection(parsedRequest, request);
        if (!tcpResult) return close();
        state.tcpSocket = tcpResult.socket;
        const tcpWriter = state.tcpSocket.writable.getWriter();
        state.rawTcpWriter = tcpWriter;
        const bufferedTcpWriter = state.xwebPipeTo ? (chunk) => tcpWriter.write(chunk) : createBufferedTcpWriter(tcpWriter, close);
        if (payload.byteLength) tcpWriter.write(payload);
        if (isSs || state.ssOutbound) {
            state.tcpWriter = async (c) => {
                await ssAeadDecryptFeed(state.ssInbound, c instanceof Uint8Array ? c : new Uint8Array(c), async plain => {
                    if (plain.byteLength) bufferedTcpWriter(plain);
                });
            };
            state.ssResponseSalt?.length && writable.send(state.ssResponseSalt), state.ssResponseSalt = null;
            let pendingBytes = 0, ssClosed = false;
            const isOpen = () => writable.readyState === undefined || writable.readyState === 1;
            const closeAll = () => {
                if (ssClosed) return;
                ssClosed = true, pendingBytes = 0;
                try {state.tcpSocket?.close?.()} catch {}
                close();
            };
            const ssSendQueue = createAsyncMicrotaskQueue(async (chunk) => {
                const plainLen = chunk.byteLength;
                try {
                    const encrypted = await ssAeadEncryptChunks(state.ssOutbound, chunk);
                    encrypted.byteLength && isOpen() && writable.send(encrypted);
                } finally {
                    ssClosed || (pendingBytes -= plainLen);
                }
            }, closeAll);
            const ssWritable = {
                get readyState() {return ssClosed ? 3 : writable.readyState},
                get bufferedAmount() {
                    return ssClosed ? Number.MAX_SAFE_INTEGER : (writable.bufferedAmount || 0) + pendingBytes;
                },
                send(chunk) {
                    if (ssClosed) return;
                    if (!isOpen()) return closeAll();
                    const len = chunk.byteLength;
                    if (!len) return;
                    pendingBytes += len, ssSendQueue(chunk.slice());
                }
            };
            state.tcpSocket.extra?.length && (pendingBytes += state.tcpSocket.extra.byteLength, ssSendQueue(state.tcpSocket.extra));
            manualPipe(state.tcpSocket.readable, ssWritable, closeAll).catch(closeAll);
        } else {
            if (state.tcpSocket.extra?.length) await writable.send(state.tcpSocket.extra);
            state.tcpWriter = bufferedTcpWriter;
            if (state.xwebPipeTo) return;
            manualPipe(state.tcpSocket.readable, writable, close);
        }
    }
};
const handleWebSocketConn = async (webSocket, request) => {
    const refererHeader = request.headers.get("Referer");
    const protocolHeader = refererHeader || request.headers.get("sec-websocket-protocol");
    let earlyDataHeader = null;
    if (refererHeader) {earlyDataHeader = protocolHeader.slice(request.headers.get("host").length)} else if (protocolHeader) {earlyDataHeader = protocolHeader}
    const earlyData = earlyDataHeader ? Uint8Array.fromBase64(earlyDataHeader, {alphabet: "base64url"}) : null;
    const state = {socks5State: 0, tcpWriter: null, tcpSocket: null, ssInbound: null, ssOutbound: null, ssResponseSalt: null};
    let processingQueue = null;
    const close = () => {webSocket.close(1011, 'WebSocket is closed')};
    const process = (chunk) => {
        if (state.tcpWriter) return state.tcpWriter(chunk);
        return handleSession(chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk), state, request, webSocket, close, earlyData !== null);
    };
    processingQueue = createAsyncMicrotaskQueue(process, close);
    if (earlyData) processingQueue(earlyData);
    webSocket.addEventListener("message", event => (state.tcpWriter || processingQueue)(event.data));
    webSocket.addEventListener("error", close);
};
const xwebHeaders = {'Content-Type': 'application/octet-stream', 'grpc-status': '0', 'X-Accel-Buffering': 'no', 'Cache-Control': 'no-store'};
const handleXwebPost = async (request) => {
    const reader = request.body?.getReader({mode: 'byob'});
    if (!reader) return new Response(null, {status: 400});
    const state = {socks5State: 0, tcpWriter: null, tcpSocket: null, needMore: false, allowNeedMore: true, disableSsAead: true, xwebPipeTo: true};
    const bridge = new IdentityTransformStream({highWaterMark: 1024 * 1024}), upBridge = new IdentityTransformStream({highWaterMark: 1024 * 1024 * 1024}), responseWriter = bridge.writable.getWriter();
    const close = () => {if (state.xwebPipeTo) state.xwebPipeTo = false, reader.cancel().catch(() => {}), responseWriter.close().catch(() => {})};
    const writable = {send(chunk) {if (chunk?.byteLength) return responseWriter.write(chunk)}};
    (async () => {
        let bufferView = new Uint8Array(32768), spareBuffer = new ArrayBuffer(8192), used = 0, uploaded = 0, timerId = null, isReading = false, needsFlush = false, protectFlush = false, done, value;
        const flush = () => {
            if (isReading) return needsFlush = true;
            if (used > 0 && state.tcpWriter && bufferView) (state.tcpWriter(bufferView.subarray(0, used)), used = 0);
            needsFlush = false, protectFlush = false, timerId && (clearTimeout(timerId), timerId = null);
        };
        try {
            while (true) {
                if (used > 0 && protectFlush) {
                    ({done, value} = await reader.read(new Uint8Array(spareBuffer, 0, 8192)));
                    bufferView.set(value, used), spareBuffer = value.buffer;
                } else {
                    isReading = used > 0;
                    ({done, value} = await reader.read(new Uint8Array(bufferView.buffer, used, 8192)));
                    isReading = false, bufferView = new Uint8Array(value.buffer);
                }
                if (done) break;
                const chunkLen = value.byteLength;
                if (!chunkLen) continue;
                used += chunkLen;
                if (state.tcpWriter) {
                    if (++uploaded >= 8000) {
                        flush();
                        await state.rawTcpWriter.ready;
                        reader.releaseLock(), state.rawTcpWriter.releaseLock(), state.xwebPipeTo = false, bufferView = null, spareBuffer = null;
                        request.body.pipeThrough(upBridge).pipeTo(state.tcpSocket.writable);
                        break;
                    }
                    needsFlush || used > 24576 ? flush() : (protectFlush = chunkLen < 8192, timerId ||= setTimeout(flush, 1));
                } else {
                    state.needMore = false;
                    await handleSession(bufferView.subarray(0, used), state, request, writable, close);
                    if (state.tcpSocket && state.xwebPipeTo && !state.downstreamPiped) {
                        state.downstreamPiped = true, responseWriter.releaseLock();
                        state.tcpSocket.readable.pipeTo(bridge.writable);
                    }
                    if (!state.needMore) used = 0;
                }
            }
        } catch {used = 0, close()} finally {isReading = false, flush()}
    })().catch(close);
    return new Response(bridge.readable, {headers: xwebHeaders});
};
export default {
    async fetch(request, env) {
        if (!fetcher) fetcher = request.fetcher;
        if (!isInitialized) initializeWasm(env);
        if (request.method === 'POST' && request.headers.get('content-type')?.startsWith('application/grpc')) return handleXwebPost(request);
        if (request.headers.get('Upgrade') === 'websocket') {
            const {0: clientSocket, 1: webSocket} = new WebSocketPair();
            webSocket.accept(), webSocket.binaryType = "arraybuffer";
            handleWebSocketConn(webSocket, request);
            return new Response(null, {status: 101, webSocket: clientSocket});
        }
        return new Response(null, {status: 404});
    }
};
