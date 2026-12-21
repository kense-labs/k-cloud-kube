namespace kube_node_stamp;

import std;

inline fn digits(s: const u8[:]) -> i64 { var v = 0; for c in s { if !ascii::is_digit(c) { return -1; } v = v * 10 + (c - '0'); } return v; }
fn parse_timestamp(s: const u8[:]) -> i64, i64, bool {
    if s.len < 20 || s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != 't') || s[13] != ':' || s[16] != ':' { return 0, 0, false; }
    let y = digits(s[..4]); let m = digits(s[5..7]); let d = digits(s[8..10]); let h = digits(s[11..13]); let mi = digits(s[14..16]); let sec = digits(s[17..19]);
    if y < 1 || m < 1 || m > 12 || h < 0 || h >= 24 || mi < 0 || mi >= 60 || sec < 0 || sec >= 60 { return 0, 0, false; }
    var days: i64[12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) { days[1] = 29; }
    if d <= 0 || d > days[m - 1] { return 0, 0, false; }
    let z = y - 1; var n = z * 365 + z / 4 - z / 100 + z / 400 + d - 1 - 719162; for k in 0..m - 1 { n += days[k]; }
    var ns = 0; var i = 19; if s[i] == '.' { i += 1; let a = i; while i < s.len && ascii::is_digit(s[i]) { i += 1; } if i == a || i - a > 9 { return 0, 0, false; } ns = digits(s[a..i]); for j in i - a..9 { ns *= 10; } }
    var off = 0;
    if s[i..] != "Z" && s[i..] != "z" {
        if s.len - i != 6 || (s[i] != '+' && s[i] != '-') || s[i + 3] != ':' { return 0, 0, false; }
        let hh = digits(s[i + 1..i + 3]); let mm = digits(s[i + 4..]); if hh < 0 || hh >= 24 || mm < 0 || mm >= 60 { return 0, 0, false; }
        off = (hh * 60 + mm) * 60; if s[i] == '-' { off = -off; }
    }
    return n * 86400 + h * 3600 + mi * 60 + sec - off, ns, true;
}
