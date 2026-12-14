//! Zone-file text to entries: one per record or directive, its tokens
//! taken across the lines its parentheses span.

use super::{LineError, MAX_ERRORS};

/// A token as written: escapes kept, quotes dropped.
#[derive(Debug)]
pub(super) struct Token {
    pub text: String,
    /// Whether any part of it was quoted.
    pub quoted: bool,
}

/// A record or directive.
#[derive(Debug)]
pub(super) struct Entry {
    /// The line it starts on.
    pub line: usize,
    /// Whether its first line starts with a blank: no owner, the previous
    /// one's.
    pub blank_owner: bool,
    pub tokens: Vec<Token>,
    /// Its text could not be split; an error was reported.
    pub bad: bool,
}

struct Lexer {
    out: Vec<Entry>,
    entry: Option<Entry>,
    tok: Option<(Vec<u8>, bool)>,
    line: usize,
    line_blank: bool,
}

impl Lexer {
    fn entry(&mut self) -> &mut Entry {
        let (line, blank_owner) = (self.line, self.line_blank);
        self.entry.get_or_insert_with(|| Entry {
            line,
            blank_owner,
            tokens: Vec::new(),
            bad: false,
        })
    }

    fn tok(&mut self) -> &mut (Vec<u8>, bool) {
        self.entry();
        self.tok.get_or_insert_with(|| (Vec::new(), false))
    }

    fn flush(&mut self) {
        if let Some((text, quoted)) = self.tok.take() {
            // Split only at ASCII bytes, so still UTF-8.
            let text = String::from_utf8(text)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            self.entry().tokens.push(Token { text, quoted });
        }
    }

    fn finish(&mut self) {
        if let Some(e) = self.entry.take()
            && (e.bad || !e.tokens.is_empty())
        {
            self.out.push(e);
        }
    }

    fn error(&mut self, errors: &mut Vec<LineError>, message: &str) {
        let line = self.line;
        self.entry().bad = true;
        // The parser reports more than MAX_ERRORS as one "too many"; the
        // one beyond the limit tells it so, the rest are not kept.
        if errors.len() <= MAX_ERRORS {
            errors.push(LineError {
                line,
                message: message.into(),
            });
        }
    }
}

/// Splits `text` into entries. Errors go to `errors`; the entries they are
/// in are marked bad.
pub(super) fn entries(text: &str, errors: &mut Vec<LineError>) -> Vec<Entry> {
    let b = text.as_bytes();
    let mut lx = Lexer {
        out: Vec::new(),
        entry: None,
        tok: None,
        line: 1,
        line_blank: matches!(b.first(), Some(b' ' | b'\t')),
    };
    let mut depth = 0usize;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\n' => {
                lx.flush();
                if depth == 0 {
                    lx.finish();
                }
                lx.line += 1;
                lx.line_blank = matches!(b.get(i + 1), Some(b' ' | b'\t'));
                i += 1;
            }
            b' ' | b'\t' | b'\r' => {
                lx.flush();
                i += 1;
            }
            b';' => {
                lx.flush();
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'(' => {
                lx.flush();
                lx.entry();
                depth += 1;
                i += 1;
            }
            b')' => {
                lx.flush();
                if depth == 0 {
                    lx.error(errors, "')' without '('");
                } else {
                    depth -= 1;
                }
                i += 1;
            }
            b'"' => {
                lx.tok().1 = true;
                i += 1;
                loop {
                    match b.get(i) {
                        None | Some(b'\n') => {
                            lx.error(errors, "quoted string not closed on its line");
                            break;
                        }
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(b'\\') if b.get(i + 1).is_some_and(|&c| c != b'\n') => {
                            lx.tok().0.extend_from_slice(&b[i..i + 2]);
                            i += 2;
                        }
                        Some(&c) => {
                            lx.tok().0.push(c);
                            i += 1;
                        }
                    }
                }
            }
            b'\\' => {
                if b.get(i + 1).is_some_and(|&c| c != b'\n' && c != b'\r') {
                    lx.tok().0.extend_from_slice(&b[i..i + 2]);
                    i += 2;
                } else {
                    lx.error(errors, "backslash at the end of a line");
                    i += 1;
                }
            }
            c => {
                lx.tok().0.push(c);
                i += 1;
            }
        }
    }
    lx.flush();
    if depth > 0 {
        if let Some(e) = lx.entry.take() {
            errors.push(LineError {
                line: e.line,
                message: "'(' not closed".into(),
            });
        }
    } else {
        lx.finish();
    }
    lx.out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_not_collected_without_limit() {
        let text = ")".repeat(4 << 20);
        let mut errors = Vec::new();
        entries(&text, &mut errors);
        assert_eq!(errors.len(), MAX_ERRORS + 1);

        let e = super::super::parse("example.com", &text, Default::default()).unwrap_err();
        assert_eq!(e.len(), MAX_ERRORS + 1);
        assert_eq!(e[MAX_ERRORS].line, 0);
        assert!(e[MAX_ERRORS].message.contains("more than"));
    }
}
