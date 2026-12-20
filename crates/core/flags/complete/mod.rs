/*!
Modules for generating completions for various shells.
*/

static ENCODINGS: &'static str = include_str!("encodings.sh");

pub(super) fn expanded_encodings() -> String {
    fn expand_braces(token: &str) -> Vec<String> {
        let bytes = token.as_bytes();
        let Some(open) = bytes.iter().position(|&b| b == b'{') else {
            return vec![token.to_owned()];
        };
        let mut depth = 0usize;
        let mut commas = Vec::new();
        let mut close_opt = None;
        for (idx, &b) in bytes[open..].iter().enumerate() {
            let pos = open + idx;
            match b {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        close_opt = Some(pos);
                        break;
                    }
                }
                b',' if depth == 1 => commas.push(pos),
                _ => {}
            }
        }
        let Some(close) = close_opt else {
            return vec![token.to_owned()];
        };
        let prefix = &token[..open];
        let suffix = &token[(close + 1)..];
        let mut parts = Vec::with_capacity(commas.len() + 1);
        let mut prev = open + 1;
        for c in commas {
            parts.push(&token[prev..c]);
            prev = c + 1;
        }
        parts.push(&token[prev..close]);
        let mut out = Vec::new();
        for part in parts {
            let combined = format!("{prefix}{part}{suffix}");
            out.extend(expand_braces(&combined));
        }
        out
    }

    let mut all = Vec::new();
    for line in ENCODINGS.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for tok in trimmed.split_whitespace() {
            all.extend(expand_braces(tok));
        }
    }
    all.join(" ")
}

pub(super) mod bash;
pub(super) mod fish;
pub(super) mod nushell;
pub(super) mod powershell;
pub(super) mod zsh;
