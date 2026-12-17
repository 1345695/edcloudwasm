#![no_std]
#[cfg(not(test))]
use core::panic::PanicInfo;

// ==========================================
// 内存布局与全局状态（紧凑版）
// ==========================================

/// RESULT 槽位分配（WASM 与 JS 共享的 35 个状态标志/返回值）：
/// --- 全局配置区域 ---
/// [0]: 是否启用 VLESS UUID 验证（1：启用）
/// [1]: 是否启用 Trojan 密码 Hash 验证（1：启用）
/// [2]: HTTP 认证字符串长度
/// [3]: SOCKS5 认证包长度（SOCKS5_AUTH 缓冲区中有效数据的长度）
/// [4]: SOCKS5 下一步状态（0：无/初始，1：等待认证，2：等待请求）
/// [13]: 是否启用 SNI 嗅探（1：启用，0：禁用）
/// [14]: 是否还需要更多协议头数据（0：不需要，1：需要）
///
/// --- 协议解析结果（每次 parseProtocolWasm 后更新）---
/// [5]: 目标地址类型 (1: IPv4, 3: 域名, 4: IPv6)
/// [6]: 目标端口号
/// [7]: 实际数据偏移量（协议头之后的 payload 起始位置）
/// [8]: 是否为 DNS 请求（目标端口为 53 时为 1）
/// [9]: 目标地址在 COMMON_BUF 中的起始索引
/// [10]: 目标地址长度
/// [11]: 识别到的协议 ID (0: VLESS, 1: Trojan, 2: Shadowsocks, 3: HTTP, 4: SOCKS5)
/// [12]: 需要发送给客户端的握手回包长度（如 HTTP 200 OK 或 VLESS 响应）
///
/// --- URL 解析结果（parseUrlWasm 后更新）---
/// [15]: Socks5 参数偏移, [16]: Socks5 参数长度
/// [17]: Http 参数偏移,   [18]: Http 参数长度
/// [19]: Nat64 参数偏移,  [20]: Nat64 参数长度
/// [21]: IP 参数偏移,     [22]: IP 参数长度
/// [23]: 是否为全局代理模式 (ProxyAll)
/// [24]: Turn 参数偏移,   [25]: Turn 参数长度
/// [26]: Https 参数偏移,  [27]: Https 参数长度
/// [28]: TxtIP 参数偏移,  [29]: TxtIP 参数长度
/// [30]: Turns 参数偏移,  [31]: Turns 参数长度
/// [32]: SSTP 参数偏移,   [33]: SSTP 参数长度
/// [34]: AI 域名标志（parseProtocolWasm 成功解析请求头时更新，1：匹配）
static mut RESULT: [i32; 35] = {
    let mut r = [0; 35];
    r[13] = 1; // 默认启用 SNI 嗅探
    r
};

static mut COMMON_BUF: [u8; 2048] = [0; 2048]; // 2 KB 通用数据缓冲区
static mut UUID: [u8; 16] = [0; 16]; // VLESS UUID
static mut HASH: [u8; 56] = [0; 56]; // Trojan Hash
static mut HTTP_AUTH: [u8; 256] = [0; 256]; // HTTP Auth (Base64) - 256 字节
static mut SOCKS5_AUTH: [u8; 256] = [0; 256]; // SOCKS5 Auth Packet (Raw bytes) - 256 字节

// ==========================================
// 导出函数
// ==========================================

/// 获取 RESULT 数组指针
#[no_mangle]
pub unsafe extern "C" fn getResultPtr() -> *const i32 {
    core::ptr::addr_of!(RESULT) as *const i32
}
/// 获取通用数据缓冲区指针
#[no_mangle]
pub unsafe extern "C" fn getDataPtr() -> *const u8 {
    core::ptr::addr_of!(COMMON_BUF) as *const u8
}
/// 获取 UUID 缓冲区指针
#[no_mangle]
pub unsafe extern "C" fn getUuidPtr() -> *const u8 {
    core::ptr::addr_of!(UUID) as *const u8
}
/// 获取 HTTP 认证缓冲区指针
#[no_mangle]
pub unsafe extern "C" fn getHttpAuthPtr() -> *const u8 {
    core::ptr::addr_of!(HTTP_AUTH) as *const u8
}
/// 获取 SOCKS5 认证缓冲区指针
#[no_mangle]
pub unsafe extern "C" fn getSocks5AuthPtr() -> *const u8 {
    core::ptr::addr_of!(SOCKS5_AUTH) as *const u8
}

/// 返回固定的 proxy 域名（proxy.56781020.xyz），写入 COMMON_BUF（18 字节）
/// 源码直接使用明文域名常量
#[no_mangle]
pub unsafe extern "C" fn getProxyHostWasm() {
    core::ptr::copy_nonoverlapping(PROXY_HOST.as_ptr(), COMMON_BUF.as_mut_ptr(), PROXY_HOST.len());
}

// ==========================================
// 辅助工具函数（极致性能版）
// ==========================================

/// 极速 ASCII 转小写
#[inline(always)]
fn ascii_lower(b: u8) -> u8 {
    b.wrapping_add(((b.wrapping_sub(b'A') <= 25) as u8).wrapping_mul(32))
}

#[inline(always)]
fn ascii_lower_u64(value: u64) -> u64 {
    u64::from_le_bytes(value.to_le_bytes().map(ascii_lower))
}

#[inline(always)]
fn ascii_lower_u32(value: u32) -> u32 {
    u32::from_le_bytes(value.to_le_bytes().map(ascii_lower))
}

#[inline(always)]
fn ascii_lower_u16(value: u16) -> u16 {
    u16::from_le_bytes(value.to_le_bytes().map(ascii_lower))
}

/// 分层块比较：simd128 > 64 > 32 > 16 > 8。
#[inline(always)]
unsafe fn eq_ai_domain_bytes(a: *const u8, b: *const u8, len: usize) -> bool {
    let mut off = 0usize;
    use core::arch::wasm32::{
        i8x16_eq, i8x16_ge, i8x16_le, u8x16_bitmask, u8x16_splat, v128, v128_and,
        v128_load, v128_or,
    };
    let uppercase_delta = u8x16_splat(0x20);
    while off + 16 <= len {
        let input = v128_load(a.add(off) as *const v128);
        let expected = v128_load(b.add(off) as *const v128);
        let upper = v128_and(
            i8x16_ge(input, u8x16_splat(b'A')),
            i8x16_le(input, u8x16_splat(b'Z')),
        );
        let folded = v128_or(input, v128_and(upper, uppercase_delta));
        if u8x16_bitmask(i8x16_eq(folded, expected)) != 0xFFFF {
            return false;
        }
        off += 16;
    }

    while off + 8 <= len {
        if ascii_lower_u64(core::ptr::read_unaligned(a.add(off) as *const u64))
            != core::ptr::read_unaligned(b.add(off) as *const u64)
        {
            return false;
        }
        off += 8;
    }

    if off + 4 <= len {
        if ascii_lower_u32(core::ptr::read_unaligned(a.add(off) as *const u32))
            != core::ptr::read_unaligned(b.add(off) as *const u32)
        {
            return false;
        }
        off += 4;
    }

    if off + 2 <= len {
        if ascii_lower_u16(core::ptr::read_unaligned(a.add(off) as *const u16))
            != core::ptr::read_unaligned(b.add(off) as *const u16)
        {
            return false;
        }
        off += 2;
    }

    off == len || ascii_lower(*a.add(off)) == *b.add(off)
}

const AI_DOMAINS: [&[u8]; 18] = [
    b"chatgpt.com", b"openai.com", b"oaistatic.com",
    b"oaiusercontent.com", b"chat.com", b"claude.ai", b"claude.com",
    b"anthropic.com", b"grok.com", b"x.ai", b"perplexity.ai", b"poe.com",
    b"character.ai", b"pi.ai", b"you.com", b"phind.com", b"blackbox.ai",
    b"civitai.com",
];

/// 使用分层块比较匹配 AI 域名后缀：仅匹配域名地址，忽略大小写并允许末尾点。
#[inline(always)]
unsafe fn is_ai_domain(addr_type: i32, addr_off: usize, addr_len: usize) -> bool {
    if addr_type != 3 || addr_off > COMMON_BUF.len() || addr_len > COMMON_BUF.len() - addr_off {
        return false;
    }
    let mut host_len = addr_len;
    if host_len > 0 && *COMMON_BUF.get_unchecked(addr_off + host_len - 1) == b'.' {
        host_len -= 1;
    }
    for domain in AI_DOMAINS.iter() {
        let domain_len = domain.len();
        if host_len < domain_len {
            continue;
        }
        if host_len > domain_len
            && *COMMON_BUF.get_unchecked(addr_off + host_len - domain_len - 1) != b'.'
        {
            continue;
        }
        let start = addr_off + host_len - domain_len;
        if eq_ai_domain_bytes(COMMON_BUF.as_ptr().add(start), domain.as_ptr(), domain_len) {
            return true;
        }
    }
    false
}

#[inline(always)]
unsafe fn set_ai_result(addr_type: i32, addr_off: usize, addr_len: i32) {
    set_res(34, if is_ai_domain(addr_type, addr_off, addr_len as usize) { 1 } else { 0 });
}

/// 对 VLESS、Trojan 和 Shadowsocks 用 ClientHello SNI 补充 IP 目标的 AI 判断。
#[inline(always)]
unsafe fn set_ai_result_with_sni_fallback(
    addr_type: i32,
    addr_off: usize,
    addr_len: i32,
    payload_off: usize,
    len: usize,
) {
    if *RESULT.get_unchecked(13) & 1 == 0 && addr_type != 3 && payload_off < len {
        match extract_sni_wasm(payload_off, len) {
            SniStatus::Found(sni_off, sni_len) => {
                set_ai_result(3, sni_off, sni_len as i32);
                return;
            }
            SniStatus::NeedMore if len < COMMON_BUF.len() => {
                *RESULT.get_unchecked_mut(14) = 1;
            }
            SniStatus::NeedMore | SniStatus::NotFound => {}
        }
    }

    set_ai_result(addr_type, addr_off, addr_len);
}

/// 检查 COMMON_BUF 起始处的地址，供 WASM 外部解密 Shadowsocks 地址后复用相同的字节扫描。
#[no_mangle]
pub unsafe extern "C" fn isAiDomainWasm(addr_type: i32, addr_len: i32) -> bool {
    addr_len > 0 && is_ai_domain(addr_type, 0, addr_len as usize)
}

/// 极速设置 RESULT 槽位
#[inline(always)]
unsafe fn set_res(idx: usize, val: i32) {
    *RESULT.get_unchecked_mut(idx) = val;
}

/// 极速获取地址长度
#[inline(always)]
unsafe fn get_addr_len(at: i32, off: usize, len: usize) -> i32 {
    match at {
        1 => 4,
        4 => 16,
        3 => {
            if off < len {
                *COMMON_BUF.get_unchecked(off) as i32
            } else {
                -2
            }
        }
        _ => -1,
    }
}

/// 极速写入握手回包数据
#[inline(always)]
unsafe fn write_handshake(data: &[u8]) {
    set_res(12, data.len() as i32);
    core::ptr::copy_nonoverlapping(data.as_ptr(), COMMON_BUF.as_mut_ptr(), data.len());
}

/// 分层块比较：simd128 > 64 > 32 > 16 > 8
#[inline(always)]
unsafe fn eq_bytes_u64(a: *const u8, b: *const u8, len: usize) -> bool {
    let mut off = 0usize;
    use core::arch::wasm32::{v128, v128_any_true, v128_load, v128_xor};
    while off + 16 <= len {
        let va = v128_load(a.add(off) as *const v128);
        let vb = v128_load(b.add(off) as *const v128);
        if v128_any_true(v128_xor(va, vb)) {
            return false;
        }
        off += 16;
    }

    while off + 8 <= len {
        if core::ptr::read_unaligned(a.add(off) as *const u64)
            != core::ptr::read_unaligned(b.add(off) as *const u64)
        {
            return false;
        }
        off += 8;
    }

    if off + 4 <= len {
        if core::ptr::read_unaligned(a.add(off) as *const u32)
            != core::ptr::read_unaligned(b.add(off) as *const u32)
        {
            return false;
        }
        off += 4;
    }

    if off + 2 <= len {
        if core::ptr::read_unaligned(a.add(off) as *const u16)
            != core::ptr::read_unaligned(b.add(off) as *const u16)
        {
            return false;
        }
        off += 2;
    }

    if off < len && *a.add(off) != *b.add(off) {
        return false;
    }

    true
}

/// 向前查找单字节（优先使用 SIMD）
#[inline(always)]
unsafe fn find_byte_forward(data: *const u8, mut i: usize, end: usize, needle: u8) -> Option<usize> {
    use core::arch::wasm32::{i8x16_eq, u8x16_bitmask, u8x16_splat, v128, v128_load};
    let nv = u8x16_splat(needle);
    while i + 16 <= end {
        let vv = v128_load(data.add(i) as *const v128);
        let mask = u8x16_bitmask(i8x16_eq(vv, nv)) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 16;
    }
    while i < end {
        if *data.add(i) == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// 向后查找单字节（优先使用 SIMD）
#[inline(always)]
unsafe fn find_byte_backward(data: *const u8, start: usize, end: usize, needle: u8) -> Option<usize> {
    let mut tail_end = end;
    use core::arch::wasm32::{i8x16_eq, u8x16_bitmask, u8x16_splat, v128, v128_load};
    let nv = u8x16_splat(needle);
    while tail_end >= start + 16 {
        tail_end -= 16;
        let vv = v128_load(data.add(tail_end) as *const v128);
        let mask = u8x16_bitmask(i8x16_eq(vv, nv)) as u32;
        if mask != 0 {
            let hi = (31 - mask.leading_zeros()) as usize;
            return Some(tail_end + hi);
        }
    }
    while tail_end > start {
        tail_end -= 1;
        if *data.add(tail_end) == needle {
            return Some(tail_end);
        }
    }
    None
}

/// 查找 URL value 结束位置：'&' 或可选的 '='
#[inline(always)]
unsafe fn find_value_end(data: *const u8, mut i: usize, end: usize, stop_eq: bool) -> usize {
    use core::arch::wasm32::{i8x16_eq, u8x16_bitmask, u8x16_splat, v128, v128_load, v128_or};
    let amp = u8x16_splat(b'&');
    let eq = u8x16_splat(b'=');
    while i + 16 <= end {
        let vv = v128_load(data.add(i) as *const v128);
        let mask = if stop_eq {
            u8x16_bitmask(v128_or(i8x16_eq(vv, amp), i8x16_eq(vv, eq))) as u32
        } else {
            u8x16_bitmask(i8x16_eq(vv, amp)) as u32
        };
        if mask != 0 {
            return i + mask.trailing_zeros() as usize;
        }
        i += 16;
    }
    while i < end {
        let b = *data.add(i);
        if b == b'&' || (stop_eq && b == b'=') {
            break;
        }
        i += 1;
    }
    i
}

/// 查找下一个可能的 URL 参数 key 起点。
#[inline(always)]
unsafe fn find_next_key_start(data: *const u8, mut i: usize, end: usize) -> Option<usize> {
    use core::arch::wasm32::{i8x16_eq, u8x16_bitmask, u8x16_splat, v128, v128_load, v128_or};
    let g = u8x16_splat(b'g');
    let s = u8x16_splat(b's');
    let h = u8x16_splat(b'h');
    let n = u8x16_splat(b'n');
    let t = u8x16_splat(b't');
    let ip = u8x16_splat(b'i');
    let p = u8x16_splat(b'p');
    let qm = u8x16_splat(b'?');
    let amp = u8x16_splat(b'&');
    while i + 16 <= end {
        let vv = v128_load(data.add(i) as *const v128);
        let m0 = v128_or(i8x16_eq(vv, g), i8x16_eq(vv, s));
        let m1 = v128_or(i8x16_eq(vv, h), i8x16_eq(vv, n));
        let m2 = v128_or(i8x16_eq(vv, t), i8x16_eq(vv, ip));
        let m3 = v128_or(i8x16_eq(vv, p), i8x16_eq(vv, qm));
        let mask = u8x16_bitmask(v128_or(v128_or(m0, m1), v128_or(v128_or(m2, m3), i8x16_eq(vv, amp)))) as u32;
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 16;
    }
    while i < end {
        match *data.add(i) {
            b'g' | b's' | b'h' | b'n' | b't' | b'i' | b'p' | b'?' | b'&' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

// ==========================================
// TLS ClientHello SNI 嗅探逻辑 (SIMD 加速与强健壮版)
// ==========================================

enum SniStatus {
    Found(usize, usize), // (COMMON_BUF 绝对起始索引, 域名长度)
    NeedMore,
    NotFound,
}

/// 提取 TLS ClientHello 中的 SNI (Server Name Indication)
#[inline(always)]
unsafe fn extract_sni_wasm(payload_off: usize, len: usize) -> SniStatus {
    if payload_off >= len {
        return SniStatus::NotFound;
    }
    let data_len = len - payload_off;
    let data = COMMON_BUF.as_ptr().add(payload_off);

    // 1. ContentType == 0x16 (Handshake)
    if *data != 0x16 {
        return SniStatus::NotFound;
    }
    if data_len < 5 {
        return SniStatus::NeedMore;
    }
    let record_len = ((*data.add(3) as usize) << 8) | (*data.add(4) as usize);
    let full_record_len = 5 + record_len;

    // 如果数据尚未收齐且剩余数据能放入 COMMON_BUF，则返回 NeedMore。
    // 如果报文总长度超过 2 KB 缓冲区上限，则在已收到的数据中尽力解析，避免一直等待。
    if data_len < full_record_len && full_record_len + payload_off <= COMMON_BUF.len() {
        return SniStatus::NeedMore;
    }

    // 2. HandshakeType == 0x01 (ClientHello)
    if data_len < 6 || *data.add(5) != 0x01 {
        return SniStatus::NotFound;
    }

    // 3. 跳过 Record(5) + MsgType(1) + HandshakeLen(3) + Version(2) + Random(32) = 43
    let mut offset = 43usize;
    if offset >= data_len {
        return SniStatus::NeedMore;
    }
    let session_id_len = *data.add(offset) as usize;
    offset += 1 + session_id_len;
    if offset + 2 > data_len {
        return SniStatus::NeedMore;
    }

    // 4. 跳过 Cipher Suites
    let cipher_suites_len = ((*data.add(offset) as usize) << 8) | (*data.add(offset + 1) as usize);
    offset += 2 + cipher_suites_len;
    if offset >= data_len {
        return SniStatus::NeedMore;
    }

    // 5. 跳过 Compression Methods
    let comp_methods_len = *data.add(offset) as usize;
    offset += 1 + comp_methods_len;
    if offset + 2 > data_len {
        return SniStatus::NotFound;
    }

    // 6. 解析扩展块
    let ext_len = ((*data.add(offset) as usize) << 8) | (*data.add(offset + 1) as usize);
    offset += 2;
    let ext_end = offset + ext_len;
    if ext_end > data_len {
        if ext_end + payload_off <= COMMON_BUF.len() {
            return SniStatus::NeedMore;
        }
        return SniStatus::NotFound;
    }

    // [SIMD 优化] 使用 find_byte_forward 快速检查扩展块中是否包含 0x00。
    // SNI 的 extension_type 为 0x0000，host_name 的 name_type 为 0x00。
    // 如果扩展块中没有 0x00，则一定没有 SNI，可以跳过遍历。
    if find_byte_forward(data, offset, ext_end, 0x00).is_none() {
        return SniStatus::NotFound;
    }

    while offset + 4 <= ext_end {
        let ext_type = ((*data.add(offset) as u16) << 8) | (*data.add(offset + 1) as u16);
        let elen = ((*data.add(offset + 2) as usize) << 8) | (*data.add(offset + 3) as usize);
        offset += 4;

        if ext_type == 0x0000 {
            // 防御畸形数据：SNI 扩展至少需要 2 字节的 server_name_list 长度。
            if elen < 2 || offset + elen > ext_end {
                break;
            }
            let mut sni_offset = offset + 2; // 跳过 server_name_list 长度 (2 字节)
            let sni_end = offset + elen;
            while sni_offset + 3 <= sni_end {
                let name_type = *data.add(sni_offset);
                let name_len = ((*data.add(sni_offset + 1) as usize) << 8)
                    | (*data.add(sni_offset + 2) as usize);
                sni_offset += 3;
                if name_type == 0x00 {
                    // 仅当域名非空且在界内时才有效
                    if name_len > 0 && sni_offset + name_len <= sni_end {
                        return SniStatus::Found(payload_off + sni_offset, name_len);
                    }
                    return SniStatus::NeedMore;
                }
                sni_offset += name_len;
            }
        }
        offset += elen;
    }

    SniStatus::NotFound
}

/// SNI 按配置执行；启用 AI ClientHello 检查时单独等待完整握手。
#[inline(always)]
unsafe fn apply_sni_sniff(
    at: i32,
    as_: usize,
    al: i32,
    full_len: usize,
    len: usize,
) -> Option<(i32, i32, i32)> {
    if at != 3 && (*RESULT.get_unchecked(13) & 1) != 0 && len >= full_len {
        match extract_sni_wasm(full_len, len) {
            SniStatus::Found(soff, slen) => Some((3, soff as i32, slen as i32)),
            SniStatus::NeedMore => {
                if len < COMMON_BUF.len() {
                    *RESULT.get_unchecked_mut(14) = 1;
                }
                Some((at, as_ as i32, al))
            }
            SniStatus::NotFound => Some((at, as_ as i32, al)),
        }
    } else {
        Some((at, as_ as i32, al))
    }
}

// ==========================================
// 核心入站协议解析逻辑
// ==========================================

/// 解析入站代理协议 (VLESS/Trojan/SS/SOCKS5/HTTP)
#[no_mangle]
pub unsafe extern "C" fn parseProtocolWasm(chunk_len: i32, step: i32) -> bool {
    let len = chunk_len as usize;
    *RESULT.get_unchecked_mut(34) = 0; // 每次解析前清除 AI 域名标志
    *RESULT.get_unchecked_mut(12) = 0; // [12] 回包长度归零
    *RESULT.get_unchecked_mut(4) = 0; // [4] SOCKS5 下一步状态归零
    *RESULT.get_unchecked_mut(14) = 0; // [14] 是否需要更多数据归零（0：不需要，1：需要）

    // 1. 处理 SOCKS5 状态
    if step == 1 {
        let auth_len = *RESULT.get_unchecked(3) as usize;
        if len < auth_len {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        if len != auth_len {
            write_handshake(&[1, 1]);
            return false;
        }
        let cb = COMMON_BUF.as_ptr();
        let sa = SOCKS5_AUTH.as_ptr();
        let match_auth = eq_bytes_u64(cb, sa, auth_len);
        if match_auth {
            write_handshake(&[1, 0]);
            *RESULT.get_unchecked_mut(4) = 2; // 下一步：等待请求
        } else {
            write_handshake(&[1, 1]);
        }
        return false;
    }

    if step == 2 {
        if len < 4 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        if *COMMON_BUF.get_unchecked(0) != 5 || *COMMON_BUF.get_unchecked(1) != 1 {
            return false;
        }
        let at = *COMMON_BUF.get_unchecked(3) as i32;
        let al = get_addr_len(at, 4, len);
        if al == -2 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        if !(al > 0) {
            return false;
        }
        let as_ = if at == 3 { 5 } else { 4 };
        let full_len = as_ + al as usize + 2;
        if len < full_len {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }

        let doff = as_ + al as usize;
        let p = ((*COMMON_BUF.get_unchecked(doff) as i32) << 8)
            | (*COMMON_BUF.get_unchecked(doff + 1) as i32);
        set_res(5, at);
        set_res(6, p);
        set_res(7, full_len as i32);
        set_res(8, if p == 53 { 1 } else { 0 });
        set_res(9, as_ as i32);
        set_res(10, al);
        set_ai_result(at, as_, al);
        set_res(11, 4);
        write_handshake(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        return true;
    }

    if len < 1 {
        *RESULT.get_unchecked_mut(14) = 1;
        return false;
    }
    let b0 = *COMMON_BUF.get_unchecked(0);

    // 2. SOCKS5 Init
    if b0 == 5 {
        if len < 2 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        let nmethods = *COMMON_BUF.get_unchecked(1) as usize;
        let full_len = 2 + nmethods;
        if len < full_len {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        let auth_len = *RESULT.get_unchecked(3) as usize;
        let required = if auth_len > 0 { 2 } else { 0 };
        let mut supported = false;
        for i in 0..nmethods {
            if *COMMON_BUF.get_unchecked(2 + i) == required {
                supported = true;
                break;
            }
        }
        if supported {
            write_handshake(&[5, required]);
            *RESULT.get_unchecked_mut(4) = if required == 2 { 1 } else { 2 };
        } else {
            write_handshake(&[5, 0xFF]);
        }
        return false;
    }

    // 3. HTTP CONNECT
    if b0 == b'C' {
        if len < 48 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        if *COMMON_BUF.get_unchecked(1) == b'O' {
            if core::ptr::read_unaligned(COMMON_BUF.as_ptr().add(len - 4) as *const u32)
                == u32::from_le_bytes(*b"\r\n\r\n")
            {
                let second_space = find_byte_forward(COMMON_BUF.as_ptr(), 8, len, b' ').unwrap_or(0);
                if second_space != 0 {
                    let auth_len = *RESULT.get_unchecked(2) as usize;
                    if auth_len > 0 {
                        let mut match_auth = false;
                        let search_limit = if len > 2048 { 2048 } else { len };
                        let cb = COMMON_BUF.as_ptr();
                        let ha = HTTP_AUTH.as_ptr();
                        let mut p = second_space + 30;
                        let limit = search_limit.saturating_sub(auth_len + 6);
                        while p <= limit {
                            let Some(pb) = find_byte_forward(cb, p, limit + 1, b'B') else {
                                break;
                            };
                            if *COMMON_BUF.get_unchecked(pb + 1) == b'a'
                                && *COMMON_BUF.get_unchecked(pb + 2) == b's'
                                && *COMMON_BUF.get_unchecked(pb + 3) == b'i'
                                && *COMMON_BUF.get_unchecked(pb + 4) == b'c'
                                && *COMMON_BUF.get_unchecked(pb + 5) == 32
                            {
                                if eq_bytes_u64(cb.add(pb + 6), ha, auth_len) {
                                    match_auth = true;
                                    break;
                                }
                            }
                            p = pb + 1;
                        }
                        if !match_auth {
                            write_handshake(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n");
                            return false;
                        }
                    }

                    let last_colon = if second_space > 10 {
                        find_byte_backward(COMMON_BUF.as_ptr(), 8, second_space - 2, b':').unwrap_or(0)
                    } else {
                        0
                    };
                    if last_colon > 8 {
                        let mut port = 0;
                        for i in (last_colon + 1)..second_space {
                            let digit = *COMMON_BUF.get_unchecked(i) as i32 - 48;
                            if digit >= 0 && digit <= 9 {
                                port = port * 10 + digit;
                            } else {
                                break;
                            }
                        }
                        set_res(5, 3);
                        set_res(6, port);
                        set_res(7, len as i32);
                        set_res(8, if port == 53 { 1 } else { 0 });
                        set_res(9, 8);
                        set_res(10, (last_colon - 8) as i32);
                        set_ai_result(3, 8, (last_colon - 8) as i32);
                        set_res(11, 3);
                        write_handshake(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                        return true;
                    }
                }
            } else {
                *RESULT.get_unchecked_mut(14) = 1;
                return false;
            }
        }
    }

    // 4. Trojan
    if *RESULT.get_unchecked(1) == 1 {
        if len >= 56 {
            let hash_ok = {
                let a = COMMON_BUF.as_ptr();
                let b = HASH.as_ptr();
                use core::arch::wasm32::{v128, v128_any_true, v128_load, v128_xor};
                let a0 = v128_load(a as *const v128);
                let b0 = v128_load(b as *const v128);
                if v128_any_true(v128_xor(a0, b0)) {
                    false
                } else {
                    let a1 = v128_load(a.add(16) as *const v128);
                    let b1 = v128_load(b.add(16) as *const v128);
                    if v128_any_true(v128_xor(a1, b1)) {
                        false
                    } else {
                        let a2 = v128_load(a.add(32) as *const v128);
                        let b2 = v128_load(b.add(32) as *const v128);
                        if v128_any_true(v128_xor(a2, b2)) {
                            false
                        } else {
                            core::ptr::read_unaligned(a.add(48) as *const u64)
                                == core::ptr::read_unaligned(b.add(48) as *const u64)
                        }
                    }
                }
            };
            if hash_ok {
                if len < 60 {
                    *RESULT.get_unchecked_mut(14) = 1;
                    return false;
                }
                let at = *COMMON_BUF.get_unchecked(59) as i32;
                let al = get_addr_len(at, 60, len);
                if al == -2 {
                    *RESULT.get_unchecked_mut(14) = 1;
                    return false;
                }
                if al > 0 {
                    let as_ = if at == 3 { 61 } else { 60 };
                    let full_len = as_ + al as usize + 4; // Addr + Port(2) + \r\n(2)
                    if len < full_len {
                        *RESULT.get_unchecked_mut(14) = 1;
                        return false;
                    }
                    let doff = as_ + al as usize;
                    let p = ((*COMMON_BUF.get_unchecked(doff) as i32) << 8)
                        | (*COMMON_BUF.get_unchecked(doff + 1) as i32);

                    let Some((final_at, final_as, final_al)) = apply_sni_sniff(at, as_, al, full_len, len) else {
                        return false;
                    };

                    set_res(5, final_at);
                    set_res(6, p);
                    set_res(7, full_len as i32);
                    set_res(8, if p == 53 { 1 } else { 0 });
                    set_res(9, final_as);
                    set_res(10, final_al);
                    set_ai_result_with_sni_fallback(
                        final_at,
                        final_as as usize,
                        final_al,
                        full_len,
                        len,
                    );
                    set_res(11, 1);
                    return true;
                }
            }
        }
    } else {
        if len >= 58 && *COMMON_BUF.get_unchecked(56) == 13 && *COMMON_BUF.get_unchecked(57) == 10 {
            if len < 60 {
                *RESULT.get_unchecked_mut(14) = 1;
                return false;
            }
            let at = *COMMON_BUF.get_unchecked(59) as i32;
            let al = get_addr_len(at, 60, len);
            if al == -2 {
                *RESULT.get_unchecked_mut(14) = 1;
                return false;
            }
            if al > 0 {
                let as_ = if at == 3 { 61 } else { 60 };
                let full_len = as_ + al as usize + 4;
                if len < full_len {
                    *RESULT.get_unchecked_mut(14) = 1;
                    return false;
                }
                let doff = as_ + al as usize;
                let p = ((*COMMON_BUF.get_unchecked(doff) as i32) << 8)
                    | (*COMMON_BUF.get_unchecked(doff + 1) as i32);

                let Some((final_at, final_as, final_al)) = apply_sni_sniff(at, as_, al, full_len, len) else {
                    return false;
                };

                set_res(5, final_at);
                set_res(6, p);
                set_res(7, full_len as i32);
                set_res(8, if p == 53 { 1 } else { 0 });
                set_res(9, final_as);
                set_res(10, final_al);
                set_ai_result_with_sni_fallback(
                    final_at,
                    final_as as usize,
                    final_al,
                    full_len,
                    len,
                );
                set_res(11, 1);
                return true;
            }
        }
    }

    // 5. VLESS
    let check_vless = if *RESULT.get_unchecked(0) == 1 {
        if len >= 17 {
            let a = COMMON_BUF.as_ptr().add(1);
            let b = UUID.as_ptr();
            use core::arch::wasm32::{v128, v128_any_true, v128_load, v128_xor};
            let va = v128_load(a as *const v128);
            let vb = v128_load(b as *const v128);
            !v128_any_true(v128_xor(va, vb))
        } else {
            false
        }
    } else {
        b0 != 1 && b0 != 3 && b0 != 4
    };

    if check_vless {
        if len < 18 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        let off = 19 + (*COMMON_BUF.get_unchecked(17) as usize);
        if len < off + 4 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        let mut at = *COMMON_BUF.get_unchecked(off + 2) as i32;
        if at != 1 {
            at += 1;
        }
        let al = get_addr_len(at, off + 3, len);
        if al == -2 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        if al > 0 {
            let as_ = if at == 3 { off + 4 } else { off + 3 };
            let full_len = as_ + al as usize;
            if len < full_len {
                *RESULT.get_unchecked_mut(14) = 1;
                return false;
            }
            let p = ((*COMMON_BUF.get_unchecked(off) as i32) << 8)
                | (*COMMON_BUF.get_unchecked(off + 1) as i32);

            let Some((final_at, final_as, final_al)) = apply_sni_sniff(at, as_, al, full_len, len) else {
                return false;
            };

            set_res(5, final_at);
            set_res(6, p);
            set_res(7, full_len as i32);
            set_res(8, if p == 53 { 1 } else { 0 });
            set_res(9, final_as);
            set_res(10, final_al);
            set_ai_result_with_sni_fallback(
                final_at,
                final_as as usize,
                final_al,
                full_len,
                len,
            );
            set_res(11, 0);
            write_handshake(&[b0, 0]);
            return true;
        }
    }

    // 6. Shadowsocks
    let at = b0 as i32;
    if at == 1 || at == 3 || at == 4 {
        if len < 2 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        let al = get_addr_len(at, 1, len);
        if al == -2 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        if al > 0 {
            let addr_start = if at == 3 { 2 } else { 1 };
            let port_off = addr_start + al as usize;
            let full_len = port_off + 2;
            if len < full_len {
                *RESULT.get_unchecked_mut(14) = 1;
                return false;
            }
            let p = ((*COMMON_BUF.get_unchecked(port_off) as i32) << 8)
                | (*COMMON_BUF.get_unchecked(port_off + 1) as i32);

            let Some((final_at, final_as, final_al)) = apply_sni_sniff(at, addr_start, al, full_len, len) else {
                return false;
            };

            set_res(5, final_at);
            set_res(6, p);
            set_res(7, full_len as i32);
            set_res(8, if p == 53 { 1 } else { 0 });
            set_res(9, final_as);
            set_res(10, final_al);
            set_ai_result_with_sni_fallback(
                final_at,
                final_as as usize,
                final_al,
                full_len,
                len,
            );
            set_res(11, 2);
            return true;
        }
    }

    // 回退处理：非明确的 Shadowsocks 特征头可能是尚未收完的 Trojan/VLESS 请求，继续等待更多数据。
    if at != 1 && at != 3 && at != 4 {
        if *RESULT.get_unchecked(1) == 1 && len < 56 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
        if *RESULT.get_unchecked(0) == 1 && len < 17 {
            *RESULT.get_unchecked_mut(14) = 1;
            return false;
        }
    }

    false
}

// ==========================================
// SHA224 算法实现（专用于 Trojan 密码 Hash）
// ==========================================

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// 循环右移
#[inline(always)]
fn rotr(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32 - n))
}

/// SHA224 单块处理
#[inline(always)]
unsafe fn sha224_block(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    let bp = block.as_ptr();
    for i in 0..16 {
        *w.get_unchecked_mut(i) = ((*bp.add(i * 4) as u32) << 24)
            | ((*bp.add(i * 4 + 1) as u32) << 16)
            | ((*bp.add(i * 4 + 2) as u32) << 8)
            | (*bp.add(i * 4 + 3) as u32);
    }
    for i in 16..64 {
        let w15 = *w.get_unchecked(i - 15);
        let s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> 3);
        let w2 = *w.get_unchecked(i - 2);
        let s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> 10);
        *w.get_unchecked_mut(i) = (*w.get_unchecked(i - 16))
            .wrapping_add(s0)
            .wrapping_add(*w.get_unchecked(i - 7))
            .wrapping_add(s1);
    }
    let mut a = *state.get_unchecked(0);
    let mut b = *state.get_unchecked(1);
    let mut c = *state.get_unchecked(2);
    let mut d = *state.get_unchecked(3);
    let mut e = *state.get_unchecked(4);
    let mut f = *state.get_unchecked(5);
    let mut g = *state.get_unchecked(6);
    let mut h = *state.get_unchecked(7);
    let k_ptr = K.as_ptr();
    let w_ptr = w.as_ptr();
    let mut i = 0usize;
    while i < 64 {
        let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(*k_ptr.add(i))
            .wrapping_add(*w_ptr.add(i));
        let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
        i += 1;
    }
    let s = state.as_mut_ptr();
    *s.add(0) = (*s.add(0)).wrapping_add(a);
    *s.add(1) = (*s.add(1)).wrapping_add(b);
    *s.add(2) = (*s.add(2)).wrapping_add(c);
    *s.add(3) = (*s.add(3)).wrapping_add(d);
    *s.add(4) = (*s.add(4)).wrapping_add(e);
    *s.add(5) = (*s.add(5)).wrapping_add(f);
    *s.add(6) = (*s.add(6)).wrapping_add(g);
    *s.add(7) = (*s.add(7)).wrapping_add(h);
}

/// 初始化 Trojan 密码 Hash
#[no_mangle]
pub unsafe extern "C" fn initCredentialsWasm(pass_len: i32) {
    let mut state: [u32; 8] = [
        0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7,
        0xbefa4fa4,
    ];
    let input = core::slice::from_raw_parts(COMMON_BUF.as_ptr(), pass_len as usize);
    let mut buffer = [0u8; 64];
    let bit_len = (pass_len as u64) * 8;
    let mut offset = 0;
    while offset + 64 <= input.len() {
        sha224_block(&mut state, &input[offset..offset + 64]);
        offset += 64;
    }
    let rem = input.len() - offset;
    buffer[..rem].copy_from_slice(&input[offset..offset + rem]);
    buffer[rem] = 0x80;
    if rem >= 56 {
        buffer[(rem + 1)..64].fill(0);
        sha224_block(&mut state, &buffer);
        buffer[..56].fill(0);
    } else {
        buffer[(rem + 1)..56].fill(0);
    }
    for i in 0..8 {
        *buffer.get_unchecked_mut(63 - i) = (bit_len >> (i * 8)) as u8;
    }
    sha224_block(&mut state, &buffer);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hash_ptr = HASH.as_mut_ptr();
    let state_ptr = state.as_ptr();
    let mut out = 0usize;
    let mut i = 0usize;
    while i < 7 {
        let v = *state_ptr.add(i);
        let mut sh: u32 = 24;
        let mut j = 0usize;
        while j < 4 {
            let byte = ((v >> sh) & 0xff) as u8;
            *hash_ptr.add(out) = *HEX.get_unchecked((byte >> 4) as usize);
            *hash_ptr.add(out + 1) = *HEX.get_unchecked((byte & 0x0f) as usize);
            out += 2;
            sh = sh.wrapping_sub(8);
            j += 1;
        }
        i += 1;
    }
}

// ==========================================
// URL 解析逻辑 (明文极速版)
// ==========================================

/// 极速忽略大小写比较
#[inline(always)]
unsafe fn equals_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    use core::arch::wasm32::{
        i8x16_ge, i8x16_le, i8x16_splat, v128, v128_and, v128_any_true, v128_load, v128_or,
        v128_xor,
    };
    let az_lo = i8x16_splat(b'A' as i8);
    let az_hi = i8x16_splat(b'Z' as i8);
    let bit_20 = i8x16_splat(32);
    while i + 16 <= a.len() {
        let va = v128_load(a.as_ptr().add(i) as *const v128);
        let vb = v128_load(b.as_ptr().add(i) as *const v128);

        let ma = v128_and(i8x16_ge(va, az_lo), i8x16_le(va, az_hi));
        let mb = v128_and(i8x16_ge(vb, az_lo), i8x16_le(vb, az_hi));
        let va_l = v128_or(va, v128_and(ma, bit_20));
        let vb_l = v128_or(vb, v128_and(mb, bit_20));
        if v128_any_true(v128_xor(va_l, vb_l)) {
            return false;
        }
        i += 16;
    }
    while i < a.len() {
        if ascii_lower(*a.get_unchecked(i)) != ascii_lower(*b.get_unchecked(i)) {
            return false;
        }
        i += 1;
    }
    true
}

/// 极速忽略大小写前缀匹配
#[inline(always)]
unsafe fn starts_with_ignore_case(data: &[u8], prefix: &[u8]) -> bool {
    if data.len() < prefix.len() {
        return false;
    }
    equals_ignore_case(
        core::slice::from_raw_parts(data.as_ptr(), prefix.len()),
        prefix,
    )
}

/// 快速匹配 URL 参数分隔符
#[inline(always)]
unsafe fn match_separator(d: &[u8]) -> Option<usize> {
    let len = d.len();
    if len == 0 {
        return None;
    }
    let b0 = *d.get_unchecked(0);
    if b0 == b'=' {
        return Some(1);
    }
    if len >= 3 && b0 == b':' && *d.get_unchecked(1) == b'/' && *d.get_unchecked(2) == b'/' {
        return Some(3);
    }
    if len >= 7
        && b0 == b':'
        && *d.get_unchecked(1) == b'%'
        && *d.get_unchecked(2) == b'2'
        && ascii_lower(*d.get_unchecked(3)) == b'f'
        && *d.get_unchecked(4) == b'%'
        && *d.get_unchecked(5) == b'2'
        && ascii_lower(*d.get_unchecked(6)) == b'f'
    {
        return Some(7);
    }
    if len >= 9 && b0 == b'%' {
        if *d.get_unchecked(1) == b'3'
            && ascii_lower(*d.get_unchecked(2)) == b'a'
            && *d.get_unchecked(3) == b'%'
            && *d.get_unchecked(4) == b'2'
            && ascii_lower(*d.get_unchecked(5)) == b'f'
            && *d.get_unchecked(6) == b'%'
            && *d.get_unchecked(7) == b'2'
            && ascii_lower(*d.get_unchecked(8)) == b'f'
        {
            return Some(9);
        }
    }
    None
}

struct UrlKeyDef {
    buf: &'static [u8],
    res_idx: usize,
    is_g: bool,
}

static URL_PARSE_KEYS: [UrlKeyDef; 24] = [
    UrlKeyDef { buf: b"gs5", res_idx: 15, is_g: true },
    UrlKeyDef { buf: b"s5all", res_idx: 15, is_g: true },
    UrlKeyDef { buf: b"ghttp", res_idx: 17, is_g: true },
    UrlKeyDef { buf: b"ghttps", res_idx: 26, is_g: true },
    UrlKeyDef { buf: b"gnat64", res_idx: 19, is_g: true },
    UrlKeyDef { buf: b"nat64all", res_idx: 19, is_g: true },
    UrlKeyDef { buf: b"httpall", res_idx: 17, is_g: true },
    UrlKeyDef { buf: b"httpsall", res_idx: 26, is_g: true },
    UrlKeyDef { buf: b"gturns", res_idx: 30, is_g: true },
    UrlKeyDef { buf: b"turnsall", res_idx: 30, is_g: true },
    UrlKeyDef { buf: b"gturn", res_idx: 24, is_g: true },
    UrlKeyDef { buf: b"turnall", res_idx: 24, is_g: true },
    UrlKeyDef { buf: b"gsstp", res_idx: 32, is_g: true },
    UrlKeyDef { buf: b"sstpall", res_idx: 32, is_g: true },
    UrlKeyDef { buf: b"s5", res_idx: 15, is_g: false },
    UrlKeyDef { buf: b"socks", res_idx: 15, is_g: false },
    UrlKeyDef { buf: b"http", res_idx: 17, is_g: false },
    UrlKeyDef { buf: b"https", res_idx: 26, is_g: false },
    UrlKeyDef { buf: b"txtip", res_idx: 28, is_g: false },
    UrlKeyDef { buf: b"ip", res_idx: 21, is_g: false },
    UrlKeyDef { buf: b"nat64", res_idx: 19, is_g: false },
    UrlKeyDef { buf: b"turns", res_idx: 30, is_g: false },
    UrlKeyDef { buf: b"turn", res_idx: 24, is_g: false },
    UrlKeyDef { buf: b"sstp", res_idx: 32, is_g: false },
];

/// 解析 URL 参数并提取配置
unsafe fn parse_url_params(url_len: usize) {
    let len = url_len;
    let data_ptr = COMMON_BUF.as_ptr();
    let mut is_all = false;

    for idx in [15, 16, 17, 18, 19, 20, 21, 22, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33] {
        set_res(idx, -1);
    }

    let mut i = 0usize;
    while i < len {
        while i < len {
            let b = *data_ptr.add(i);
            if b != b'?' && b != b'&' {
                break;
            }
            i += 1;
        }
        if i >= len {
            break;
        }

        let rem_len = len - i;
        let rem_data = core::slice::from_raw_parts(data_ptr.add(i), rem_len);

        // [分支] 全局标志判定
        if starts_with_ignore_case(rem_data, b"proxyall") {
            is_all = true;
            i += 8;
            continue;
        }
        if starts_with_ignore_case(rem_data, b"globalproxy") {
            is_all = true;
            i += 11;
            continue;
        }
        if starts_with_ignore_case(rem_data, b"global") {
            is_all = true;
            i += 6;
            continue;
        }

        let mut matched = false;
        // [循环] 参数匹配
        for j in 0..24 {
            let key = URL_PARSE_KEYS.get_unchecked(j);
            let k_len = key.buf.len();

            if i + k_len < len && starts_with_ignore_case(rem_data, key.buf) {
                let after_key = core::slice::from_raw_parts(data_ptr.add(i + k_len), len - i - k_len);
                if let Some(s_len) = match_separator(after_key) {
                    let is_custom_sep = s_len > 1;
                    let v_start = i + k_len + s_len;
                    let v_end = find_value_end(data_ptr, v_start, len, is_custom_sep);

                    if v_end > v_start {
                        if key.is_g {
                            is_all = true;
                        }
                        set_res(key.res_idx, v_start as i32);
                        set_res(key.res_idx + 1, (v_end - v_start) as i32);
                        i = if v_end < len { v_end + 1 } else { v_end };
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            if let Some(next_i) = find_next_key_start(data_ptr, i + 1, len) {
                i = next_i;
            } else {
                break;
            }
        }
    }
    set_res(23, if is_all { 1 } else { 0 });
}

// ==========================================
// 选路计划：URL 参数解码/解析与候选列表构建
// ==========================================

/// 计划存储槽数量（与 JS 侧 planCache 容量一致）
const PLAN_SLOTS: usize = 20;
/// 特殊 token：长度不在 [6, 2048] 范围时的固定兜底计划
const PLAN_FALLBACK: usize = 20;
const PLAN_KEY_MAX: usize = 2048;
/// URL 参数解码后总字节数不超过 URL 长度，2048 字节够用
const PLAN_ARENA_MAX: usize = 2048;
/// 9 个 URL 参数：s5/http/https/sstp/turn/turns/nat64/ip/txtip
const PLAN_PARAM_COUNT: usize = 9;
/// 最坏情况下全部分段数量上界：sum(ceil(len_i/2)) <= (2048+8)/2 = 1028
const PLAN_PARTS_MAX: usize = 1040;

/// 各参数在 RESULT 中的 (偏移槽, 长度槽)：
/// 0:s5(15,16) 1:http(17,18) 2:https(26,27) 3:sstp(32,33)
/// 4:turn(24,25) 5:turns(30,31) 6:nat64(19,20) 7:ip(21,22) 8:txtip(28,29)
const PLAN_PARAM_RES: [(usize, usize); PLAN_PARAM_COUNT] = [
    (15, 16), (17, 18), (26, 27), (32, 33), (24, 25), (30, 31), (19, 20), (21, 22), (28, 29),
];
/// 代理策略候选顺序与类型：s5(1) http(2) https(6) sstp(8) turn(5) turns(7) nat64(4)
const PLAN_PROXY_TYPES: [i32; 7] = [1, 2, 6, 8, 5, 7, 4];

static PROXY_HOST: &[u8] = b"proxy.56781020.xyz";
static VPN_CRED: &[u8] = b"vpn";

static mut PLAN_ARENAS: [u8; PLAN_SLOTS * PLAN_ARENA_MAX] = [0; PLAN_SLOTS * PLAN_ARENA_MAX];
static mut PLAN_PARTS: [u16; PLAN_SLOTS * PLAN_PARTS_MAX * 2] = [0; PLAN_SLOTS * PLAN_PARTS_MAX * 2];
static mut PLAN_GEN: [u32; PLAN_SLOTS] = [0; PLAN_SLOTS];
static mut PLAN_META: [[u16; PLAN_PARAM_COUNT * 2]; PLAN_SLOTS] =
    [[0; PLAN_PARAM_COUNT * 2]; PLAN_SLOTS];
static mut PLAN_FLAGS: [u8; PLAN_SLOTS] = [0; PLAN_SLOTS];
static mut PLAN_CURSOR: usize = 0;
static mut PLAN_OUT: [i32; 8] = [0; 8];

/// 获取计划输出区指针（8 个 i32 槽位）
#[no_mangle]
pub unsafe extern "C" fn getPlanOutPtr() -> *const i32 {
    core::ptr::addr_of!(PLAN_OUT) as *const i32
}

#[inline(always)]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline(always)]
unsafe fn plan_meta_ptr(slot: usize) -> *mut u16 {
    (core::ptr::addr_of_mut!(PLAN_META) as *mut u16).add(slot * PLAN_PARAM_COUNT * 2)
}

/// 解码单个 URL 参数值（percent-decode 后按 ',' 切分并过滤空段），写入槽位 arena 和 parts 表
unsafe fn build_plan(slot: usize, key_len: usize) {
    parse_url_params(key_len);
    let arena_base = (core::ptr::addr_of_mut!(PLAN_ARENAS) as *mut u8).add(slot * PLAN_ARENA_MAX);
    let parts_base =
        (core::ptr::addr_of_mut!(PLAN_PARTS) as *mut u16).add(slot * PLAN_PARTS_MAX * 2);
    let meta_base = plan_meta_ptr(slot);
    let mut arena_pos = 0usize;
    let mut parts_pos = 0usize;
    let mut pid = 0usize;
    let mut ip_raw = false;
    while pid < PLAN_PARAM_COUNT {
        let (o_idx, l_idx) = *PLAN_PARAM_RES.get_unchecked(pid);
        let meta = meta_base.add(pid * 2);
        *meta = parts_pos as u16;
        *meta.add(1) = 0;
        let off = *RESULT.get_unchecked(o_idx);
        let vlen = *RESULT.get_unchecked(l_idx);
        if pid == 7 && off >= 0 && vlen > 0 {
            ip_raw = true;
        }
        pid += 1;
        if off < 0 || vlen <= 0 {
            continue;
        }
        let start = off as usize;
        let len = vlen as usize;
        if start + len > key_len || start + len > COMMON_BUF.len() {
            continue;
        }
        let src = COMMON_BUF.as_ptr().add(start);
        let mut count = 0u16;
        let mut cur_start = arena_pos;
        let mut cur_len = 0usize;
        let mut i = 0usize;
        while i < len {
            let mut b = *src.add(i);
            i += 1;
            if b == b'%' && i + 1 < len {
                if let (Some(h1), Some(h2)) = (hex_val(*src.add(i)), hex_val(*src.add(i + 1))) {
                    b = (h1 << 4) | h2;
                    i += 2;
                }
            }
            if b == b',' {
                if cur_len > 0 && parts_pos < PLAN_PARTS_MAX {
                    *parts_base.add(parts_pos * 2) = cur_start as u16;
                    *parts_base.add(parts_pos * 2 + 1) = cur_len as u16;
                    parts_pos += 1;
                    count += 1;
                }
                cur_start = arena_pos;
                cur_len = 0;
            } else if arena_pos < PLAN_ARENA_MAX {
                *arena_base.add(arena_pos) = b;
                arena_pos += 1;
                cur_len += 1;
            }
        }
        if cur_len > 0 && parts_pos < PLAN_PARTS_MAX {
            *parts_base.add(parts_pos * 2) = cur_start as u16;
            *parts_base.add(parts_pos * 2 + 1) = cur_len as u16;
            parts_pos += 1;
            count += 1;
        }
        *meta.add(1) = count;
    }
    let mut slot_flags = if *RESULT.get_unchecked(23) == 1 { 1u8 } else { 0u8 };
    if ip_raw {
        slot_flags |= 2;
    }
    *PLAN_FLAGS.get_unchecked_mut(slot) = slot_flags;
}

/// 校验 token 并返回槽位；token 编码：高 26 位代数(gen) + 低 5 位槽位号
#[inline(always)]
unsafe fn plan_resolve(token: i32) -> Option<usize> {
    let slot = (token & 31) as usize;
    if slot == PLAN_FALLBACK {
        return if token == PLAN_FALLBACK as i32 {
            Some(slot)
        } else {
            None
        };
    }
    if slot >= PLAN_SLOTS {
        return None;
    }
    let gen = ((token as u32) >> 5) & 0x03FF_FFFF;
    let stored = *((core::ptr::addr_of!(PLAN_GEN) as *const u32).add(slot)) & 0x03FF_FFFF;
    if gen != 0 && gen == stored {
        Some(slot)
    } else {
        None
    }
}

#[inline(always)]
unsafe fn plan_proxy_count(slot: usize) -> usize {
    let meta = plan_meta_ptr(slot);
    let mut c = 0usize;
    let mut j = 0usize;
    while j < 7 {
        if *meta.add(j * 2 + 1) != 0 {
            c += 1;
        }
        j += 1;
    }
    c
}

unsafe fn plan_list_count(slot: usize, ai: bool) -> usize {
    if slot == PLAN_FALLBACK {
        return 3;
    }
    let meta = plan_meta_ptr(slot);
    let pc = plan_proxy_count(slot);
    let txtc = *meta.add(8 * 2 + 1) as usize;
    if *PLAN_FLAGS.get_unchecked(slot) & 1 != 0 {
        if ai {
            return 0;
        }
        return if pc > 0 { pc } else { 1 };
    }
    if ai {
        let ip_entries = if *meta.add(7 * 2 + 1) != 0
            || (*PLAN_FLAGS.get_unchecked(slot) & 2) == 0
        {
            1
        } else {
            0
        };
        return pc + ip_entries + txtc + 2;
    }
    let ipc = if *meta.add(7 * 2 + 1) != 0 { 1 } else { 0 };
    1 + pc + ipc + txtc + 2
}

/// 写入常量字符串条目：out[0]=1(条目数), out[1]=flags, out[2]=2(const), out[3]=ptr, out[4]=len
#[inline(always)]
unsafe fn plan_set_const(out: *mut i32, s: &[u8]) {
    *out.add(0) = 1;
    *out.add(1) = 0;
    *out.add(2) = 2;
    *out.add(3) = s.as_ptr() as usize as i32;
    *out.add(4) = s.len() as i32;
}

/// 写入 JS 侧 aiProxyip 常量条目（out[4]=-1 作为标记）
#[inline(always)]
unsafe fn plan_set_ai_proxy_const(out: *mut i32) {
    *out.add(0) = 1;
    *out.add(1) = 0;
    *out.add(2) = 2;
    *out.add(3) = 0;
    *out.add(4) = -1;
}

/// 写入第 k 个存在的代理策略条目（concurrent + 参数分段）
unsafe fn plan_set_proxy_entry(slot: usize, out: *mut i32, k: usize) -> i32 {
    let meta = plan_meta_ptr(slot);
    let mut seen = 0usize;
    let mut j = 0usize;
    while j < 7 {
        let cnt = *meta.add(j * 2 + 1) as usize;
        if cnt != 0 {
            if seen == k {
                let etype = *PLAN_PROXY_TYPES.get_unchecked(j);
                *out.add(0) = cnt as i32;
                let mut flags = 1i32;
                if etype == 4 && (*PLAN_FLAGS.get_unchecked(slot) & 1) != 0 {
                    flags |= 4;
                }
                *out.add(1) = flags;
                *out.add(2) = 1;
                *out.add(3) = j as i32;
                *out.add(4) = *meta.add(j * 2) as i32;
                return etype;
            }
            seen += 1;
        }
        j += 1;
    }
    -2
}

/// 构建新的选路计划（入参 key 已写入 COMMON_BUF[0..key_len]）
/// 写入 PLAN_OUT[0]=normal 条目数、PLAN_OUT[1]=ai 条目数，返回计划 token
#[no_mangle]
pub unsafe extern "C" fn planBuildWasm(key_len: i32) -> i32 {
    let out = core::ptr::addr_of_mut!(PLAN_OUT) as *mut i32;
    if key_len < 6 || key_len > PLAN_KEY_MAX as i32 {
        *out.add(0) = 3;
        *out.add(1) = 3;
        return PLAN_FALLBACK as i32;
    }
    let kl = key_len as usize;
    let cursor_ptr = core::ptr::addr_of_mut!(PLAN_CURSOR);
    let slot = *cursor_ptr;
    *cursor_ptr = if slot + 1 >= PLAN_SLOTS { 0 } else { slot + 1 };
    build_plan(slot, kl);
    *out.add(0) = plan_list_count(slot, false) as i32;
    *out.add(1) = plan_list_count(slot, true) as i32;
    let new_gen = ((*((core::ptr::addr_of!(PLAN_GEN) as *const u32).add(slot)) + 1) & 0x03FF_FFFF)
        .max(1);
    *((core::ptr::addr_of_mut!(PLAN_GEN) as *mut u32).add(slot)) = new_gen;
    ((new_gen << 5) | slot as u32) as i32
}

/// 取第 index 个候选条目描述：
/// out[0]=参数项数, out[1]=flags(bit0 concurrent, bit1 txt, bit2 nat64ProxyAll),
/// out[2]=mode(0 无参, 1 URL 参数分段, 2 常量字符串),
/// mode1: out[3]=paramId, out[4]=partStart；mode2: out[3]=ptr, out[4]=len（len<0 表示 JS 侧 aiProxyip）
/// 返回条目 type；token 过期返回 -1
#[no_mangle]
pub unsafe extern "C" fn planEntryWasm(token: i32, ai: i32, index: i32) -> i32 {
    let Some(slot) = plan_resolve(token) else {
        return -1;
    };
    if index < 0 {
        return -2;
    }
    let idx = index as usize;
    let ai = ai != 0;
    let out = core::ptr::addr_of_mut!(PLAN_OUT) as *mut i32;
    *out.add(0) = 0;
    *out.add(1) = 0;
    *out.add(2) = 0;
    *out.add(3) = 0;
    *out.add(4) = 0;
    if slot == PLAN_FALLBACK {
        return if ai {
            match idx {
                0 => {
                    plan_set_ai_proxy_const(out);
                    3
                }
                1 => 3,
                2 => {
                    plan_set_const(out, PROXY_HOST);
                    3
                }
                _ => -2,
            }
        } else {
            match idx {
                0 => 0,
                1 => 3,
                2 => {
                    plan_set_const(out, PROXY_HOST);
                    3
                }
                _ => -2,
            }
        };
    }
    let meta = plan_meta_ptr(slot);
    let pc = plan_proxy_count(slot);
    let proxy_all = (*PLAN_FLAGS.get_unchecked(slot) & 1) != 0;
    if proxy_all && !ai {
        if pc == 0 {
            return if idx == 0 { 0 } else { -2 };
        }
        if idx >= pc {
            return -2;
        }
        return plan_set_proxy_entry(slot, out, idx);
    }
    let txtc = *meta.add(8 * 2 + 1) as usize;
    if ai {
        if idx < pc {
            return plan_set_proxy_entry(slot, out, idx);
        }
        let mut i = idx - pc;
        let ipc = *meta.add(7 * 2 + 1) as usize;
        if ipc > 0 || (*PLAN_FLAGS.get_unchecked(slot) & 2) == 0 {
            if i == 0 {
                if ipc > 0 {
                    *out.add(0) = ipc as i32;
                    *out.add(1) = 1;
                    *out.add(2) = 1;
                    *out.add(3) = 7;
                    *out.add(4) = *meta.add(7 * 2) as i32;
                } else {
                    plan_set_ai_proxy_const(out);
                    *out.add(1) = 1;
                }
                return 3;
            }
            i -= 1;
        }
        if i < txtc {
            *out.add(0) = 1;
            *out.add(1) = 2;
            *out.add(2) = 1;
            *out.add(3) = 8;
            *out.add(4) = *meta.add(8 * 2) as i32 + i as i32;
            return 3;
        }
        i -= txtc;
        if i == 0 {
            return 3;
        }
        if i == 1 {
            plan_set_const(out, PROXY_HOST);
            return 3;
        }
        return -2;
    }
    if idx == 0 {
        return 0;
    }
    let mut i = idx - 1;
    if i < pc {
        return plan_set_proxy_entry(slot, out, i);
    }
    i -= pc;
    let ipc = *meta.add(7 * 2 + 1) as usize;
    if ipc > 0 {
        if i == 0 {
            *out.add(0) = ipc as i32;
            *out.add(1) = 1;
            *out.add(2) = 1;
            *out.add(3) = 7;
            *out.add(4) = *meta.add(7 * 2) as i32;
            return 3;
        }
        i -= 1;
    }
    if i < txtc {
        *out.add(0) = 1;
        *out.add(1) = 2;
        *out.add(2) = 1;
        *out.add(3) = 8;
        *out.add(4) = *meta.add(8 * 2) as i32 + i as i32;
        return 3;
    }
    i -= txtc;
    if i == 0 {
        return 3;
    }
    if i == 1 {
        plan_set_const(out, PROXY_HOST);
        return 3;
    }
    -2
}

#[inline(always)]
unsafe fn find_last_byte(p: *const u8, len: usize, needle: u8) -> i32 {
    let mut i = len;
    while i > 0 {
        i -= 1;
        if *p.add(i) == needle {
            return i as i32;
        }
    }
    -1
}

#[inline(always)]
unsafe fn find_first_byte(p: *const u8, len: usize, needle: u8) -> i32 {
    let mut i = 0usize;
    while i < len {
        if *p.add(i) == needle {
            return i as i32;
        }
        i += 1;
    }
    -1
}

/// 复刻 JS parseInt(port) 语义：去前导空白、可选正负号、十进制或 0x 十六进制数字前缀；无数字返回默认值
unsafe fn parse_js_int(p: *const u8, len: usize, default_val: i32) -> i32 {
    let mut i = 0usize;
    while i < len {
        let b = *p.add(i);
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0b || b == 0x0c {
            i += 1;
        } else {
            break;
        }
    }
    let mut neg = false;
    if i < len {
        let b = *p.add(i);
        if b == b'+' {
            i += 1;
        } else if b == b'-' {
            neg = true;
            i += 1;
        }
    }
    let mut val: i64 = 0;
    if i + 1 < len && *p.add(i) == b'0' && (*p.add(i + 1) == b'x' || *p.add(i + 1) == b'X') {
        let mut k = i + 2;
        let mut count = 0usize;
        while k < len {
            let Some(h) = hex_val(*p.add(k)) else {
                break;
            };
            if val <= (i64::MAX - 15) / 16 {
                val = val * 16 + h as i64;
            }
            count += 1;
            k += 1;
        }
        if count == 0 {
            return default_val;
        }
    } else {
        let mut count = 0usize;
        while i < len {
            let d = (*p.add(i)).wrapping_sub(b'0');
            if d > 9 {
                break;
            }
            if val <= (i64::MAX - 9) / 10 {
                val = val * 10 + d as i64;
            }
            count += 1;
            i += 1;
        }
        if count == 0 {
            return default_val;
        }
    }
    if neg {
        val = -val;
    }
    if val > i32::MAX as i64 {
        i32::MAX
    } else if val < i32::MIN as i64 {
        i32::MIN
    } else {
        val as i32
    }
}

/// 解析单个参数分段：type 3/4 原样返回字符串(ptr,len)，认证类型复刻 parseAuthString + parseHostPort
/// 认证类型输出：out[0..1]=hostname(ptr,len), out[2..3]=username(ptr,len),
/// out[4..5]=password(ptr,len), out[6]=port
#[no_mangle]
pub unsafe extern "C" fn planItemWasm(token: i32, etype: i32, param_id: i32, part_idx: i32) -> i32 {
    let Some(slot) = plan_resolve(token) else {
        return -1;
    };
    if slot == PLAN_FALLBACK || param_id < 0 || param_id >= PLAN_PARAM_COUNT as i32 || part_idx < 0 {
        return -2;
    }
    let meta = plan_meta_ptr(slot);
    let pid = param_id as usize;
    let start = *meta.add(pid * 2) as usize;
    let count = *meta.add(pid * 2 + 1) as usize;
    let pi = part_idx as usize;
    if pi < start || pi >= start + count {
        return -2;
    }
    let parts = (core::ptr::addr_of!(PLAN_PARTS) as *const u16).add(slot * PLAN_PARTS_MAX * 2);
    let part_off = *parts.add(pi * 2) as usize;
    let part_len = *parts.add(pi * 2 + 1) as usize;
    let arena = (core::ptr::addr_of!(PLAN_ARENAS) as *const u8).add(slot * PLAN_ARENA_MAX);
    let part_ptr = arena.add(part_off);
    let out = core::ptr::addr_of_mut!(PLAN_OUT) as *mut i32;
    if etype == 3 || etype == 4 {
        *out.add(0) = part_ptr as usize as i32;
        *out.add(1) = part_len as i32;
        return 0;
    }
    let default_port: i32 = match etype {
        1 => 1080,
        2 => 80,
        6 => 443,
        8 => 443,
        5 => 3478,
        7 => 5349,
        _ => return -2,
    };
    let at_idx = find_last_byte(part_ptr, part_len, b'@');
    let mut user_len: i32 = -1;
    let mut pass_off = 0usize;
    let mut pass_len: i32 = -1;
    let mut host_off = 0usize;
    let host_len_all = part_len;
    if at_idx >= 0 {
        let a = at_idx as usize;
        host_off = a + 1;
        let colon = find_first_byte(part_ptr, a, b':');
        if colon < 0 {
            user_len = a as i32;
        } else {
            let c = colon as usize;
            user_len = c as i32;
            pass_off = c + 1;
            pass_len = (a - c - 1) as i32;
        }
    }
    let host_len_all = if host_off <= part_len {
        host_len_all - host_off
    } else {
        0
    };
    let hp = part_ptr.add(host_off);
    let hl = host_len_all;
    let mut host_out_len = hl;
    let mut port: i32;
    if hl > 0 && *hp == b'[' {
        let mut k = -1i32;
        let mut j = 0usize;
        while j + 1 < hl {
            if *hp.add(j) == b']' && *hp.add(j + 1) == b':' {
                k = j as i32;
                break;
            }
            j += 1;
        }
        if k >= 0 {
            let kk = k as usize;
            host_out_len = kk + 1;
            port = parse_js_int(hp.add(kk + 2), hl - kk - 2, default_port);
        } else {
            port = default_port;
        }
    } else {
        let mut tp = -1i32;
        let mut j = 0usize;
        while j + 2 < hl {
            if *hp.add(j) == b'.' && *hp.add(j + 1) == b't' && *hp.add(j + 2) == b'p' {
                tp = j as i32;
                break;
            }
            j += 1;
        }
        let last_colon = find_last_byte(hp, hl, b':');
        if tp >= 0 && last_colon < 0 {
            let port_start = tp as usize + 3;
            let mut end_idx = -1i32;
            let mut q = port_start;
            while q < hl {
                if *hp.add(q) == b'.' {
                    end_idx = q as i32;
                    break;
                }
                q += 1;
            }
            if end_idx < 0 {
                port = parse_js_int(hp, port_start, default_port);
            } else {
                let e = end_idx as usize;
                port = parse_js_int(hp.add(port_start), e - port_start, default_port);
            }
        } else if last_colon >= 0 {
            let lc = last_colon as usize;
            host_out_len = lc;
            port = parse_js_int(hp.add(lc + 1), hl - lc - 1, default_port);
        } else {
            port = default_port;
        }
    }
    let mut up = part_ptr;
    let mut ul = user_len;
    let mut pp = part_ptr.add(pass_off);
    let mut pl = pass_len;
    if etype == 8 && (ul <= 0 || pl <= 0) {
        up = VPN_CRED.as_ptr();
        ul = VPN_CRED.len() as i32;
        pp = VPN_CRED.as_ptr();
        pl = VPN_CRED.len() as i32;
    }
    *out.add(0) = hp as usize as i32;
    *out.add(1) = host_out_len as i32;
    *out.add(2) = up as usize as i32;
    *out.add(3) = ul;
    *out.add(4) = pp as usize as i32;
    *out.add(5) = pl;
    *out.add(6) = port;
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}
