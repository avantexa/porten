//! Turns tokens into a syntax tree. Knows the shape of the file (blocks and
//! directives) but nothing about what any directive means.

use super::ConfigError;
use super::lexer::{Kind, Pos, Token, lex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub text: String,
    pub pos: Pos,
}

/// A line of words, optionally followed by a `{ ... }` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub name: Word,
    pub args: Vec<Word>,
    pub block: Option<Vec<Directive>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteBlock {
    pub addresses: Vec<Word>,
    pub directives: Vec<Directive>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct File {
    pub global: Vec<Directive>,
    pub sites: Vec<SiteBlock>,
}

pub fn parse(src: &str) -> Result<File, ConfigError> {
    let mut p = Parser {
        tokens: lex(src)?,
        i: 0,
    };
    let mut file = File::default();
    let mut first = true;

    loop {
        p.skip_newlines();
        let Some(tok) = p.peek().cloned() else { break };
        match tok.kind {
            Kind::Open if first => {
                p.i += 1;
                file.global = p.block(tok.pos)?;
            }
            Kind::Open => {
                return Err(ConfigError::at(
                    tok.pos,
                    "expected a site address before '{' (only the first block may be the global options block)",
                ));
            }
            Kind::Close => return Err(ConfigError::at(tok.pos, "unexpected '}'")),
            Kind::Word(_) => {
                let addresses = p.words();
                match p.peek().cloned() {
                    Some(Token {
                        kind: Kind::Open,
                        pos,
                    }) => {
                        p.i += 1;
                        let directives = p.block(pos)?;
                        file.sites.push(SiteBlock {
                            addresses,
                            directives,
                        });
                    }
                    _ => {
                        let last = addresses.last().expect("at least one word");
                        return Err(ConfigError::at(
                            last.pos,
                            glued_brace_hint(last, "site address"),
                        ));
                    }
                }
            }
            Kind::Newline => unreachable!("newlines were skipped"),
        }
        first = false;
    }
    Ok(file)
}

fn glued_brace_hint(last: &Word, what: &str) -> String {
    if last.text.len() > 1 && last.text.ends_with('{') {
        format!("put a space before '{{' in \"{}\"", last.text)
    } else {
        format!("expected '{{' after {what}")
    }
}

/// How deep blocks may be nested.
const MAX_DEPTH: usize = 16;

struct Parser {
    tokens: Vec<Token>,
    i: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.i)
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek(), Some(t) if t.kind == Kind::Newline) {
            self.i += 1;
        }
    }

    /// Consumes consecutive words on the current line.
    fn words(&mut self) -> Vec<Word> {
        let mut out = Vec::new();
        while let Some(Token {
            kind: Kind::Word(text),
            pos,
        }) = self.peek()
        {
            out.push(Word {
                text: text.clone(),
                pos: *pos,
            });
            self.i += 1;
        }
        out
    }

    /// Parses directives up to and including the closing brace. `open` is the
    /// position of the brace that started the block.
    fn block(&mut self, open: Pos) -> Result<Vec<Directive>, ConfigError> {
        self.nested(open, 1)
    }

    /// `block`, `depth` blocks deep. No directive has a block more than two
    /// or three deep; a file with thousands inside each other would have
    /// this function call itself until the stack ran out, which ends the
    /// whole proxy where a mistake in a config is to be reported.
    fn nested(&mut self, open: Pos, depth: usize) -> Result<Vec<Directive>, ConfigError> {
        if depth > MAX_DEPTH {
            let deep = format!("blocks are nested more than {MAX_DEPTH} deep");
            return Err(ConfigError::at(open, deep));
        }
        let mut directives = Vec::new();
        loop {
            self.skip_newlines();
            let Some(tok) = self.peek().cloned() else {
                return Err(ConfigError::at(open, "this '{' is never closed"));
            };
            match tok.kind {
                Kind::Close => {
                    self.i += 1;
                    return Ok(directives);
                }
                Kind::Open => {
                    return Err(ConfigError::at(
                        tok.pos,
                        "unexpected '{': a block must follow a directive on the same line",
                    ));
                }
                Kind::Word(_) => {
                    let mut words = self.words();
                    let name = words.remove(0);
                    let block = match self.peek().cloned() {
                        Some(Token {
                            kind: Kind::Open,
                            pos,
                        }) => {
                            self.i += 1;
                            Some(self.nested(pos, depth + 1)?)
                        }
                        _ => None,
                    };
                    let last = words.last().unwrap_or(&name);
                    if block.is_none() && last.text.ends_with('{') {
                        return Err(ConfigError::at(
                            last.pos,
                            glued_brace_hint(last, "directive"),
                        ));
                    }
                    directives.push(Directive {
                        name,
                        args: words,
                        block,
                    });
                }
                Kind::Newline => unreachable!("newlines were skipped"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(src: &str) -> String {
        parse(src).unwrap_err().to_string()
    }

    #[test]
    fn global_and_sites() {
        let f = parse(
            "{\n  email a@b.c\n}\n\na.com, b.com {\n  reverse_proxy /v1/* :1 :2 {\n    health_check /up\n  }\n  tls off\n}\n:8080 {\n}\n",
        )
        .unwrap();
        assert_eq!(f.global.len(), 1);
        assert_eq!(f.global[0].name.text, "email");
        assert_eq!(f.sites.len(), 2);
        let site = &f.sites[0];
        assert_eq!(site.addresses.len(), 2);
        assert_eq!(site.directives.len(), 2);
        let rp = &site.directives[0];
        assert_eq!(rp.args.len(), 3);
        assert_eq!(rp.block.as_ref().unwrap()[0].name.text, "health_check");
        assert!(site.directives[1].block.is_none());
    }

    #[test]
    fn one_line_block() {
        let f = parse(":80 {\n file_server { root ./public }\n}").unwrap();
        let d = &f.sites[0].directives[0];
        assert_eq!(d.block.as_ref().unwrap()[0].args[0].text, "./public");
    }

    #[test]
    fn empty_file() {
        assert_eq!(parse("\n# nothing\n").unwrap(), File::default());
    }

    #[test]
    fn errors() {
        assert_eq!(err("a.com {\n x\n"), "1:7: this '{' is never closed");
        assert_eq!(err("a.com\n"), "1:1: expected '{' after site address");
        assert_eq!(
            err("a.com{\n}"),
            "1:1: put a space before '{' in \"a.com{\""
        );
        assert_eq!(err("}"), "1:1: unexpected '}'");
        assert_eq!(
            err("a.com {\n file_server{\n }\n}"),
            "2:2: put a space before '{' in \"file_server{\""
        );
        assert_eq!(
            err("a.com {\n file_server /x{\n}"),
            "2:14: put a space before '{' in \"/x{\""
        );
        assert!(err("a.com {\n}\n{\n}").starts_with("3:1: expected a site address"));
        assert!(err("a.com {\n {\n }\n}").starts_with("2:2: unexpected '{'"));
    }
}
