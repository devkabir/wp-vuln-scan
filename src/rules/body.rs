use regex::Regex;

/// The `{…}` body of the function/closure whose header starts at byte `start`.
/// None for bodiless declarations (`abstract function m();`, interfaces).
pub fn body_at(src: &str, start: usize) -> Option<&str> {
    let b = src.as_bytes();
    let mut i = start;
    while i < b.len() && b[i] != b'{' {
        if b[i] == b';' {
            return None;
        }
        i += 1;
    }
    let open = i;
    let mut depth = 0i32;
    while i < b.len() {
        match b[i] {
            q @ (b'\'' | b'"') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 1;
            }
            b'#' | b'/' if b[i] == b'#' || b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&src[open..=i]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    src.get(open..)
}

/// Bodies of every `function <name>(` in `s`.
fn bodies_of<'a>(def: &Regex, s: &'a str) -> Vec<&'a str> {
    def.find_iter(s).filter_map(|m| body_at(s, m.end())).collect()
}

/// Code to search for the nonce/cap check: only the handler's own body.
/// Looks in the registering file first (`array( $this, 'm' )`), then in all files.
/// Falls back to the whole current file when the handler is not in the scanned code.
pub fn handler_bodies<'a>(name: &str, src: &'a str, all: &'a [(String, String)]) -> Vec<&'a str> {
    let def = Regex::new(&format!(r"function\s+&?{}\s*\(", regex::escape(name))).unwrap();
    let mut found = bodies_of(&def, src);
    if found.is_empty() {
        found = all.iter().flat_map(|(_, s)| bodies_of(&def, s)).collect();
    }
    if found.is_empty() {
        found.push(src);
    }
    found
}
