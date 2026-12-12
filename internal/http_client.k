namespace http_client;

import std;
import net;
import os;

fn deliver(body: const u8[:], limit: i64, out: u8[>..]&) -> bool {
    if body.len > limit { return false; } out.append(body); return true;
}
fn send(sock: i64, host: const u8[:], target: const u8[:], limit: i64, timeout: i32, out: u8[>..]&) -> i64 {
    defer net::close(sock);
    if limit < 0 || timeout <= 0 || !starts_with(target, "/") { return -1; }
    for c in host { if c <= 32 || c == 127 { return -1; } } for c in target { if c <= 32 || c == 127 { return -1; } }
    if !net::set_timeout(sock, timeout, timeout) { return -1; }
    let req = str("GET ", target, " HTTP/1.1\r\nHost: ", host, "\r\nConnection: close\r\n\r\n");
    if net::write(sock, req) != req.len { return -1; }
    var buf: u8[>..] = []; var offset = -1; var len = -1; var status = -1;
    let start = clock_ns();
    loop {
        let left = timeout - (clock_ns() - start) / 1000000;
        if left <= 0 || net::poll_read(sock, left as! i32) <= 0 { return -3; }
        if net::read(sock, buf, 4096) <= 0 { return -1; }
        if offset < 0 {
            let end = find(buf, "\r\n\r\n"); if end < 0 { if buf.len > 16384 { return -1; } continue; }
            if end > 16384 { return -1; }
            offset = end + 4; let rows = split(buf[..end], "\r\n");
            let fields = split(rows[0], ' '); if fields.len < 2 || !starts_with(fields[0], "HTTP/1.") { return -1; }
            let code, ok = parse_int(fields[1]); if !ok || code < 100 || code > 599 { return -1; } status = code;
            for j in 1..rows.len { let key, v, has = split_once(rows[j], ':'); if !has { return -1; }
                var lower: u8[>..] = []; for c in key { lower.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c }); }
                if lower == "transfer-encoding" { return -1; }
                if lower == "content-length" { if len >= 0 { return -1; } let n, good = parse_int(trim(v)); if !good || n < 0 { return -1; } len = n; }
            }
            if len < 0 { return -1; } if len > limit { return -2; }
        }
        if buf.len - offset >= len { if buf.len - offset != len || !deliver(buf[offset..], limit, out) { return -2; } return status; }
    }
}
