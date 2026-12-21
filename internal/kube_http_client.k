namespace kube_http_client;

import std;
import net;
import os;
import .kube_crypto_tls;

inline fn deliver(body: const u8[:], limit: i64, out: u8[>..]&) -> bool {
    if body.len > limit { return false; } out.append(body); return true;
}
fn send(sock: i64, host: const u8[:], target: const u8[:], limit: i64, timeout: i32, out: u8[>..]&) -> i64 {
    return request(sock, host, "GET", target, "", "", limit, timeout, out);
}
fn request(sock: i64, host: const u8[:], method: const u8[:], target: const u8[:], media: const u8[:], data: const u8[:], limit: i64, timeout: i32, out: u8[>..]&) -> i64 {
    return exchange(sock, host, method, target, media, data, limit, timeout, out, false, "", "", "", 0);
}
fn exchange(sock: i64, host: const u8[:], method: const u8[:], target: const u8[:], media: const u8[:], data: const u8[:], limit: i64, timeout: i32, out: u8[>..]&, secure: bool, trust: const u8[:], leaf: const u8[:], seed: const u8[:], utc: i64) -> i64 {
    defer net::close(sock);
    if host.len == 0 || host.len > 260 || data.len > 16384 || (method != "GET" && method != "PATCH" && method != "POST" && !(secure && (method == "DELETE" || method == "PUT"))) { return -1; }
    for c in media { if c <= 32 || c >= 127 { return -1; } }
    let scrape = secure && method == "GET" && target == "/metrics";
    let ceiling = if scrape { 8388608 } else { 1048576 };
    if limit < 0 || limit > ceiling || timeout <= 0 || !starts_with(target, "/") { return -1; }
    for c in host { if c <= 32 || c == 127 { return -1; } } for c in target { if c <= 32 || c == 127 { return -1; } }
    if !net::set_timeout(sock, timeout, timeout) { return -1; }
    let accept = if scrape { "text/plain; version=0.0.4" } else { "application/json" };
    var req = str(method, " ", target, " HTTP/1.1\r\nHost: ", host, "\r\nConnection: close\r\nAccept: ", accept, "\r\n");
    if method != "GET" { req.append(str("Content-Type: ", media, "\r\nContent-Length: ", data.len, "\r\n")); }
    req.append("\r\n"); req.append(data);
    var channel = kube_crypto_tls::Channel { .. };
    defer kube_crypto_tls::reset(channel);
    if secure {
        if !kube_crypto_tls::mutual(sock, host, trust, utc, leaf, seed, channel) { return -7; }
        if !kube_crypto_tls::send(sock, channel, req) { return -1; }
    } else if !net::write_all(sock, req) { return -1; }
    return read_response(sock, secure, channel, timeout, limit, out);
}
fn read_response(sock: i64, secure: bool, channel: kube_crypto_tls::Channel&, timeout: i32, limit: i64, out: u8[>..]&) -> i64 {
    var buf: u8[>..] = []; var offset = -1; var len = -1; var status = -1;
    var chunked = false; var decoded = str(""); var pending = -1;
    let start = clock_ns();
    loop {
        let left = timeout - (clock_ns() - start) / 1000000;
        if left <= 0 || net::poll_read(sock, left as! i32) <= 0 { return -3; }
        if secure {
            if !kube_crypto_tls::receive(sock, channel, buf) { return -1; }
        } else if net::read(sock, buf, 4096) <= 0 { return -1; }
        if offset < 0 {
            let end = find(buf, "\r\n\r\n"); if end < 0 { if buf.len > 16384 { return -1; } continue; }
            if end > 16384 { return -1; }
            offset = end + 4; let rows = split(buf[..end], "\r\n");
            let fields = split(rows[0], ' '); if fields.len < 2 || !starts_with(fields[0], "HTTP/1.") { return -1; }
            let code, ok = parse_int(fields[1]); if !ok || code < 100 || code > 599 { return -1; } status = code;
            for j in 1..rows.len { let key, v, has = split_once(rows[j], ':'); if !has { return -1; }
                var lower: u8[>..] = []; for c in key { lower.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
                if lower == "transfer-encoding" {
                    var coding = str(""); for c in trim(v) { coding.push(if c >= 65 && c <= 90 { c + 32 } else { c }); }
                    if chunked || coding[..] != "chunked" { return -1; } chunked = true;
                }
                if lower == "content-length" { if len >= 0 { return -1; } let n, good = parse_int(trim(v)); if !good || n < 0 { return -1; } len = n; }
            }
            if (len >= 0) == chunked { return -1; } if len > limit { return -2; }
        }
        if chunked {
            if buf.len > limit + 131072 { return -2; }
            loop {
                if pending < 0 {
                    let eol = find(buf[offset..], "\r\n");
                    if eol < 0 { if buf.len - offset > 9 { return -1; } break; }
                    if eol == 0 || eol > 8 { return -1; }
                    pending = 0;
                    for c in buf[offset..offset + eol] {
                        let digit = if c >= 48 && c <= 57 { (c as i64) - 48 } else if c >= 65 && c <= 70 { (c as i64) - 55 } else if c >= 97 && c <= 102 { (c as i64) - 87 } else { -1 };
                        if digit < 0 { return -1; } pending = pending * 16 + digit;
                    }
                    if pending > limit - decoded.len { return -2; }
                    offset += eol + 2;
                }
                if buf.len - offset < pending + 2 { break; }
                if buf[offset + pending..offset + pending + 2] != "\r\n" { return -1; }
                if pending == 0 {
                    if buf.len != offset + 2 { return -1; }
                    out.append(decoded); return status;
                }
                decoded.append(buf[offset..offset + pending]); offset += pending + 2; pending = -1;
            }
            continue;
        }
        if buf.len - offset >= len { if buf.len - offset != len || !deliver(buf[offset..], limit, out) { return -2; } return status; }
    }
}
