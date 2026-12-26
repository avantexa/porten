//! Reads a config file from disk, pulling in the files it imports.
//!
//! `import <path>` on a line of its own is replaced with the contents of
//! that file, or of every file matching a `*` pattern, before anything is
//! parsed. Each line remembers where it came from, so that an error in an
//! imported file names that file.
//!
//! An `import` of a snippet (a `(name) { ... }` block defined above it) is
//! not a file and is left for the parser.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::snippets::valid_name;
use super::{Config, ConfigError};

/// Imports inside imports, to stop a file that imports itself.
const MAX_DEPTH: usize = 10;

pub struct Source {
    /// The config with every import replaced by what it names.
    pub text: String,
    /// For each line of `text`: its file (an index into `files`) and its
    /// line number there.
    origin: Vec<(usize, usize)>,
    files: Vec<PathBuf>,
    /// Names of the snippets defined so far.
    snippets: HashSet<String>,
}

impl Source {
    pub fn read(path: &Path) -> Result<Source, String> {
        let mut source = Source {
            text: String::new(),
            origin: Vec::new(),
            files: Vec::new(),
            snippets: HashSet::new(),
        };
        source.include(path, 0)?;
        Ok(source)
    }

    fn include(&mut self, path: &Path, depth: usize) -> Result<(), String> {
        let name = path.display();
        let content = std::fs::read_to_string(path).map_err(|e| format!("{name}: {e}"))?;
        let file = self.files.len();
        self.files.push(path.to_path_buf());
        for (index, line) in content.lines().enumerate() {
            let number = index + 1;
            if let Some(name) = snippet_definition(line) {
                self.snippets.insert(name.to_string());
            }
            let target = import_target(line).filter(|_| !self.imports_snippet(line));
            let Some(target) = target else {
                self.text.push_str(line);
                self.text.push('\n');
                self.origin.push((file, number));
                continue;
            };
            let at = format!("{name}:{number}");
            if depth == MAX_DEPTH {
                return Err(format!(
                    "{at}: imports are nested more than {MAX_DEPTH} deep; does a file import itself?"
                ));
            }
            let target = target.map_err(|e| format!("{at}: {e}"))?;
            let word = target;
            // Relative to the file that says so, not to where the proxy runs.
            let target = path.parent().unwrap_or(Path::new("")).join(target);
            if valid_name(word) && !target.exists() {
                return Err(format!(
                    "{at}: there is no file \"{word}\" to import, and no snippet ({word}) is defined above this line"
                ));
            }
            for found in matches(&target).map_err(|e| format!("{at}: {e}"))? {
                self.include(&found, depth + 1)?;
            }
        }
        Ok(())
    }

    /// Whether the line imports a snippet that was defined above it.
    fn imports_snippet(&self, line: &str) -> bool {
        let mut words = line.split_whitespace();
        words.next() == Some("import") && words.next().is_some_and(|w| self.snippets.contains(w))
    }

    /// An error of the parser, with the file and line it is really in.
    pub fn locate(&self, e: &ConfigError) -> String {
        let main = self.files[0].display();
        match e.pos {
            Some(pos) => match self.origin.get(pos.line.wrapping_sub(1)) {
                Some(&(file, line)) => {
                    format!(
                        "{}:{line}:{}: {}",
                        self.files[file].display(),
                        pos.col,
                        e.msg
                    )
                }
                None => format!("{main}:{}:{}: {}", pos.line, pos.col, e.msg),
            },
            None => format!("{main}: {}", e.msg),
        }
    }

    pub fn parse(&self) -> Result<Config, String> {
        Config::parse(&self.text).map_err(|e| self.locate(&e))
    }
}

/// Reads and validates a config file and what it imports. Errors are ready
/// to print.
pub fn load(path: &Path) -> Result<Config, String> {
    Source::read(path)?.parse()
}

/// The name of the snippet that a line such as `(name) {` starts.
fn snippet_definition(line: &str) -> Option<&str> {
    let (name, rest) = line.trim().strip_prefix('(')?.split_once(')')?;
    (valid_name(name) && rest.trim_start().starts_with('{')).then_some(name)
}

/// The path of an `import` line, or `None` for any other line.
fn import_target(line: &str) -> Option<Result<&str, String>> {
    let rest = line.trim().strip_prefix("import")?;
    if !rest.starts_with([' ', '\t']) && !rest.is_empty() {
        return None; // "important" is not an import
    }
    let target = rest.trim();
    let target = target
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(target);
    if target.is_empty() || target.contains([' ', '\t', '{', '}']) {
        return Some(Err(
            "usage: import <file>, or import <snippet> [arguments] below the snippet".into(),
        ));
    }
    Some(Ok(target))
}

/// The files an import names: the file itself, or everything its `*`
/// pattern matches, in name order. A pattern may match nothing; a plain
/// file has to exist, which reading it will check.
fn matches(target: &Path) -> Result<Vec<PathBuf>, String> {
    let pattern = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid import \"{}\"", target.display()))?;
    let dir = target.parent().unwrap_or(Path::new(""));
    if dir.to_string_lossy().contains('*') {
        return Err("a '*' may only be used in the file name of an import".into());
    }
    if !pattern.contains('*') {
        return Ok(vec![target.to_path_buf()]);
    }
    let listing = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let mut found = Vec::new();
    // A directory that does not exist yet matches nothing, like an empty one.
    for entry in std::fs::read_dir(listing).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with('.') && wildcard(pattern, &name) && entry.path().is_file() {
            found.push(dir.join(name.as_ref()));
        }
    }
    found.sort();
    Ok(found)
}

/// Whether `name` matches `pattern`, in which `*` stands for any text.
fn wildcard(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let last = parts.pop().unwrap_or("");
    for part in parts {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, content: &str) {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn wildcards() {
        assert!(wildcard("*.proxy", "blog.proxy"));
        assert!(wildcard("site-*.conf", "site-a.conf"));
        assert!(wildcard("*", "anything"));
        assert!(wildcard("a*b*c", "a-b-b-c"));
        assert!(!wildcard("*.proxy", "blog.proxy.bak"));
        assert!(!wildcard("site-*.conf", "site.conf"));
        assert!(!wildcard("a*a", "a"));
    }

    #[test]
    fn imports_files_and_patterns() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "Proxyfile",
            "{\n import parts/global\n}\nimport sites/*.proxy\nimport \"sites/none-*\"\n",
        );
        write(root, "parts/global", "http_port 8080\nimport ports");
        write(root, "parts/ports", "https_port 8443\n");
        write(
            root,
            "sites/b.proxy",
            "http://b.test {\n reverse_proxy :2\n}\n",
        );
        write(root, "sites/a.proxy", "http://a.test {\n important\n}\n");
        write(root, "sites/.hidden.proxy", "nonsense {");
        write(root, "sites/notes.txt", "nonsense {");

        let source = Source::read(&root.join("Proxyfile")).unwrap();
        assert_eq!(
            source.text,
            "{\nhttp_port 8080\nhttps_port 8443\n}\n\
             http://a.test {\n important\n}\nhttp://b.test {\n reverse_proxy :2\n}\n"
        );
        // The mistake is reported where it is: line 2 of the imported file.
        let e = source.parse().unwrap_err();
        let expected = format!(
            "{}:2:2: unknown directive \"important\"",
            root.join("sites/a.proxy").display()
        );
        assert!(e.starts_with(&expected), "{e}");

        write(
            root,
            "sites/a.proxy",
            "http://a.test {\n reverse_proxy :1\n}\n",
        );
        let config = load(&root.join("Proxyfile")).unwrap();
        assert_eq!(
            (config.global.http_port, config.global.https_port),
            (8080, 8443)
        );
        assert_eq!(config.sites.len(), 2);
    }

    #[test]
    fn snippets_are_not_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "Proxyfile",
            "import snippets\nhttp://a.test {\n import common 3000\n}\nimport sites/*\n",
        );
        write(
            root,
            "snippets",
            "(common) {\n compress\n reverse_proxy :{args[0]}\n}\n",
        );
        // A snippet defined in one file is known in those read after it.
        write(root, "sites/b", "http://b.test {\n import common 4000\n}\n");
        // A file wins when no snippet of that name was defined above.
        write(root, "sites/c", "http://c.test {\n import ../extra\n}\n");
        write(root, "extra", "file_server\n");
        let config = load(&root.join("Proxyfile")).unwrap();
        assert_eq!(config.sites.len(), 3);
        assert!(config.sites[0].compress && config.sites[1].compress);
        assert!(!config.sites[2].compress);

        let fails = |content: &str| {
            write(root, "Proxyfile", content);
            let e = load(&root.join("Proxyfile")).unwrap_err();
            e.replace(&root.display().to_string(), "")
        };
        assert_eq!(
            fails("http://a.test {\n import common\n}\n(common) {\n compress\n}\n"),
            "/Proxyfile:2: there is no file \"common\" to import, and no snippet (common) is defined above this line"
        );
        // An error in a snippet from another file names that file.
        write(root, "snippets", "(common) {\n compres\n}\n");
        let e = fails("import snippets\nhttp://a.test {\n import common\n}\n");
        assert!(
            e.starts_with("/snippets:2:2: unknown directive \"compres\""),
            "{e}"
        );
    }

    #[test]
    fn import_errors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let main = root.join("Proxyfile");
        let fails = |content: &str| {
            write(root, "Proxyfile", content);
            let e = load(&main).unwrap_err();
            e.replace(&root.display().to_string(), "")
        };
        assert!(fails("\nimport missing.proxy").starts_with("/missing.proxy: "));
        assert_eq!(
            fails("import"),
            "/Proxyfile:1: usage: import <file>, or import <snippet> [arguments] below the snippet"
        );
        assert_eq!(
            fails("import a b"),
            "/Proxyfile:1: usage: import <file>, or import <snippet> [arguments] below the snippet"
        );
        assert_eq!(
            fails("import */x"),
            "/Proxyfile:1: a '*' may only be used in the file name of an import"
        );
        assert_eq!(
            fails("# fine\nimport Proxyfile"),
            "/Proxyfile:2: imports are nested more than 10 deep; does a file import itself?"
        );
        // An error without a position names the main file.
        assert_eq!(
            fails("{\n http_port 80\n https_port 80\n}"),
            "/Proxyfile: http_port and https_port are both 80"
        );
        assert!(load(&root.join("nope")).unwrap_err().contains("nope: "));
    }
}
