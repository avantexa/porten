//! Splits a Proxyfile into tokens, tracking line and column for error messages.

use super::ConfigError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pos {
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Word(String),
    Open,
    Close,
    Newline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: Kind,
    pub pos: Pos,
}

/// Tokens are separated by whitespace. `{` and `}` are braces only when they
/// stand alone; `#` starts a comment only at the start of a token.
pub fn lex(src: &str) -> Result<Vec<Token>, ConfigError> {
    let mut tokens = Vec::new();
    let mut chars = src.chars().peekable();
    let (mut line, mut col) = (1, 1);

    while let Some(&c) = chars.peek() {
        let pos = Pos { line, col };
        match c {
            '\n' => {
                chars.next();
                tokens.push(Token {
                    kind: Kind::Newline,
                    pos,
                });
                line += 1;
                col = 1;
            }
            c if c.is_whitespace() => {
                chars.next();
                col += 1;
            }
            '#' => {
                while chars.peek().is_some_and(|&c| c != '\n') {
                    chars.next();
                }
            }
            '"' => {
                chars.next();
                col += 1;
                let mut word = String::new();
                loop {
                    let Some(c) = chars.next() else {
                        return Err(ConfigError::at(pos, "unterminated quoted string"));
                    };
                    col += 1;
                    match c {
                        '"' => break,
                        '\n' => return Err(ConfigError::at(pos, "unterminated quoted string")),
                        '\\' => match chars.next() {
                            Some(e @ ('"' | '\\')) => {
                                col += 1;
                                word.push(e);
                            }
                            _ => {
                                return Err(ConfigError::at(
                                    Pos { line, col },
                                    "only \\\" and \\\\ escapes are supported in quoted strings",
                                ));
                            }
                        },
                        c => word.push(c),
                    }
                }
                tokens.push(Token {
                    kind: Kind::Word(word),
                    pos,
                });
            }
            _ => {
                let mut word = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() {
                        break;
                    }
                    word.push(c);
                    chars.next();
                    col += 1;
                }
                let kind = match word.as_str() {
                    "{" => Kind::Open,
                    "}" => Kind::Close,
                    _ => Kind::Word(word),
                };
                tokens.push(Token { kind, pos });
            }
        }
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<Kind> {
        lex(src).unwrap().into_iter().map(|t| t.kind).collect()
    }

    fn w(s: &str) -> Kind {
        Kind::Word(s.into())
    }

    #[test]
    fn words_braces_newlines() {
        assert_eq!(
            kinds("a.com {\n  proxy :80\n}"),
            vec![
                w("a.com"),
                Kind::Open,
                Kind::Newline,
                w("proxy"),
                w(":80"),
                Kind::Newline,
                Kind::Close
            ]
        );
    }

    #[test]
    fn comments_and_quotes() {
        assert_eq!(
            kinds("root \"/my dir\" # trailing\n# full line\nx#y"),
            vec![
                w("root"),
                w("/my dir"),
                Kind::Newline,
                Kind::Newline,
                w("x#y")
            ]
        );
        assert_eq!(kinds(r#""a\"b\\""#), vec![w(r#"a"b\"#)]);
    }

    #[test]
    fn positions() {
        let t = lex("a\n  bb c").unwrap();
        assert_eq!(t[2].pos, Pos { line: 2, col: 3 });
        assert_eq!(t[3].pos, Pos { line: 2, col: 6 });
    }

    #[test]
    fn unterminated_string() {
        let e = lex("root \"abc\n").unwrap_err();
        assert_eq!(e.to_string(), "1:6: unterminated quoted string");
    }
}
