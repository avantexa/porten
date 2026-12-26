//! Snippets: named blocks of directives, written once as `(name) { ... }`
//! at the top level and pulled into sites with `import name`. Words given
//! after the name replace `{args[0]}`, `{args[1]}` and so on in the block.

use std::collections::HashMap;

use super::ConfigError;
use super::parser::{Directive, File, Word};

/// Snippets inside snippets, to stop one that imports itself.
const MAX_DEPTH: usize = 10;

type Snippets = HashMap<String, Vec<Directive>>;

/// Removes the snippet definitions from `file` and replaces every `import`
/// of one with its directives.
pub fn expand(file: File) -> Result<File, ConfigError> {
    let mut snippets = Snippets::new();
    let mut sites = Vec::new();
    for block in file.sites {
        let first = &block.addresses[0];
        if !first.text.starts_with('(') {
            sites.push(block);
            continue;
        }
        let name = first
            .text
            .strip_prefix('(')
            .and_then(|t| t.strip_suffix(')'))
            .filter(|n| valid_name(n));
        let (Some(name), 1) = (name, block.addresses.len()) else {
            return Err(ConfigError::at(
                first.pos,
                "a snippet is defined as (name) { ... }, with letters, digits, - and _ in the name",
            ));
        };
        if snippets.contains_key(name) {
            return Err(ConfigError::at(
                first.pos,
                format!("snippet \"{name}\" is defined twice"),
            ));
        }
        snippets.insert(name.to_string(), block.directives);
    }
    let global = expand_list(file.global, &snippets, 0)?;
    for site in &mut sites {
        site.directives = expand_list(std::mem::take(&mut site.directives), &snippets, 0)?;
    }
    Ok(File { global, sites })
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn expand_list(
    list: Vec<Directive>,
    snippets: &Snippets,
    depth: usize,
) -> Result<Vec<Directive>, ConfigError> {
    let mut out = Vec::new();
    for mut d in list {
        if d.name.text != "import" {
            if let Some(block) = d.block.take() {
                d.block = Some(expand_list(block, snippets, depth)?);
            }
            out.push(d);
            continue;
        }
        let (Some((name, args)), None) = (d.args.split_first(), &d.block) else {
            return Err(ConfigError::at(
                d.name.pos,
                "usage: import <snippet> [arguments]",
            ));
        };
        let Some(body) = snippets.get(&name.text) else {
            return Err(ConfigError::at(
                name.pos,
                format!(
                    "no snippet named \"{0}\" (define it as ({0}) {{ ... }} outside the sites)",
                    name.text
                ),
            ));
        };
        if depth == MAX_DEPTH {
            return Err(ConfigError::at(
                d.name.pos,
                format!(
                    "snippets are nested more than {MAX_DEPTH} deep; does \"{}\" import itself?",
                    name.text
                ),
            ));
        }
        let wanted = body.iter().map(wanted).max().unwrap_or(0);
        if args.len() != wanted {
            return Err(ConfigError::at(
                d.name.pos,
                format!(
                    "snippet \"{}\" takes {wanted} argument(s), but {} given",
                    name.text,
                    args.len()
                ),
            ));
        }
        let body = body.iter().map(|d| filled(d, args)).collect();
        out.extend(expand_list(body, snippets, depth + 1)?);
    }
    Ok(out)
}

/// The numbers of the `{args[N]}` placeholders in `text`, with where each
/// placeholder starts and ends.
fn placeholders(text: &str) -> Vec<(usize, usize, usize)> {
    const OPEN: &str = "{args[";
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(start) = text[from..].find(OPEN).map(|i| i + from) {
        let digits = start + OPEN.len();
        let Some(close) = text[digits..].find("]}").map(|i| i + digits) else {
            break;
        };
        let number = &text[digits..close];
        if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            from = digits;
            continue;
        }
        // A number too large to count is still one, and asks for more
        // arguments than can be given: it is not left in as text, whatever
        // the width of a number on the machine.
        let n = number.parse::<usize>().unwrap_or(usize::MAX);
        found.push((n, start, close + 2));
        from = close + 2;
    }
    found
}

/// How many arguments a directive of a snippet asks for.
/// How many arguments a snippet of these directives takes.
pub fn arguments(body: &[Directive]) -> usize {
    body.iter().map(wanted).max().unwrap_or(0)
}

fn wanted(d: &Directive) -> usize {
    let words = std::iter::once(&d.name).chain(&d.args);
    let own = words
        .flat_map(|w| placeholders(&w.text))
        .map(|(n, ..)| n.saturating_add(1))
        .max()
        .unwrap_or(0);
    let nested = d.block.iter().flatten().map(wanted).max().unwrap_or(0);
    own.max(nested)
}

/// A copy of the directive with its placeholders replaced.
fn filled(d: &Directive, args: &[Word]) -> Directive {
    let fill = |w: &Word| {
        let mut text = String::new();
        let mut from = 0;
        for (n, start, end) in placeholders(&w.text) {
            text.push_str(&w.text[from..start]);
            text.push_str(&args[n].text);
            from = end;
        }
        text.push_str(&w.text[from..]);
        Word { text, pos: w.pos }
    };
    Directive {
        name: fill(&d.name),
        args: d.args.iter().map(fill).collect(),
        block: d
            .block
            .as_ref()
            .map(|block| block.iter().map(|d| filled(d, args)).collect()),
    }
}
