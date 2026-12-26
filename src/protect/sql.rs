//! Tells text that would change an SQL statement from text that would not.
//!
//! A value is read the way a database would read it in the three places
//! an application may have put it: as it is (where a number was expected),
//! or inside single or double quotes. If it reads as the rest of a
//! statement there (a quote closed and a condition added, a second query
//! joined on, a second statement started), it is an injection.
//!
//! Single words never are: "select", "union" and "sleep" are English too.
//! What counts is the shape, so "select a seat from the map" is left alone
//! while "1 union select 1,2" is not. Text that is SQL on purpose, such as
//! a search for code, is told from an attack by nobody; a site that has
//! such a field switches the finding off for it.

/// What a piece of the value is to a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum T {
    /// A number, or `true`, `false`, `null`.
    Num,
    /// A quoted string, closed or not.
    Str,
    /// `or`, `and`, `xor`, `||`, `&&`.
    Logic,
    /// `=`, `<`, `>`, `!=` and the like.
    Cmp,
    /// `in`, `is`, `between`: comparisons that are also ordinary words,
    /// and only count where a quote has been closed, or by what follows.
    CmpWord,
    /// `like`, `rlike`, `regexp`: the same, with a string after them.
    Like,
    /// One of them with a pattern after it, which no sentence has:
    /// `like 'a%'`, `regexp '^a'`.
    Matches,
    Not,
    Union,
    All,
    Select,
    From,
    Into,
    Set,
    By,
    /// `order`, `group`.
    Order,
    /// `table`, `database` and what else statements create and drop.
    Object,
    Insert,
    Update,
    Delete,
    /// `drop`, `alter`, `create`, `truncate`.
    Define,
    /// `exec`, `execute`, `declare`, `shutdown`.
    Run,
    /// A word followed by `(`, or `case`.
    Call,
    /// A function that waits, reads files or talks to the network.
    Risky,
    /// A name only a database has: `information_schema`, `@@version`.
    Name,
    /// `outfile`, `dumpfile`: where `into` writes a file.
    File,
    /// `do`, `call`, `copy`, `attach` as the first word after a `;`, where
    /// a statement may begin with them. Anywhere else they are words.
    /// `begin` there is left out: what it begins is the statement.
    Verb,
    /// `if` with a `(` after it, as the first word after a `;`, where a
    /// statement of SQL Server may begin with it. Anywhere else it is a
    /// call.
    If,
    /// `grant`, `revoke` as the first word after a `;`.
    Grant,
    /// `to`, in a value that has one of those two before it.
    To,
    /// `when` after `case`.
    When,
    /// `then`, in a value that has such a `when` before it.
    Then,
    /// `mode` after `boolean` or `language`, as a search of MySQL's is
    /// told how to read what it looks for.
    Mode,
    Word,
    /// `--` or `#`, to the end of the line.
    Comment,
    Semi,
    Open,
    Close,
    Comma,
    Star,
    /// `-` or `+`, which may be the sign of a number: `-1 or 1=1`.
    Sign,
    /// Any other operator.
    Op,
}

const RISKY: [&str; 18] = [
    "sleep",
    "benchmark",
    "pg_sleep",
    "waitfor",
    "load_file",
    "extractvalue",
    "updatexml",
    "xp_cmdshell",
    "sp_executesql",
    "sys_eval",
    "lo_import",
    "pg_read_file",
    "randomblob",
    "dbms_pipe.receive_message",
    "utl_inaddr.get_host_name",
    "utl_http.request",
    "dbms_lock.sleep",
    "dbms_session.sleep",
];

const NAMES: [&str; 8] = [
    "information_schema",
    "pg_catalog",
    "sqlite_master",
    "sqlite_schema",
    "mysql.user",
    "sysobjects",
    "syscolumns",
    "xp_cmdshell",
];

/// What a word is to a database. Nearly every word of a value is none of
/// these, so that is found out with as few comparisons as will do: by the
/// word's length first, and only then by its letters.
fn word(text: &[u8], called: bool) -> T {
    // Words in some other encoding are no keyword of any database.
    if !text.is_ascii() && std::str::from_utf8(text).is_err() {
        return T::Word;
    }
    let first = text.first().copied().unwrap_or(0);
    if first.is_ascii_digit() || first == b'.' {
        if text.iter().all(|b| b.is_ascii_digit() || *b == b'.') || exponent(text) {
            return T::Num;
        }
        if text.len() > 2 && text.starts_with(b"0x") && text[2..].iter().all(u8::is_ascii_hexdigit)
        {
            return T::Num;
        }
    }
    if called && RISKY.iter().any(|risky| risky.as_bytes() == text) || text == b"waitfor" {
        return T::Risky;
    }
    // The names start with one of few letters and are long.
    // And one is named through its database: `master..xp_cmdshell`.
    if text.starts_with(b"@@")
        || text.len() >= 10
            && (matches!(first, b'i' | b'p' | b's' | b'm' | b'x')
                && NAMES.iter().any(|name| text.starts_with(name.as_bytes()))
                || text.ends_with(b".xp_cmdshell"))
    {
        return T::Name;
    }
    let keyword = match text.len() {
        2 => match text {
            b"or" => Some(T::Logic),
            b"in" | b"is" => Some(T::CmpWord),
            b"by" => Some(T::By),
            _ => None,
        },
        3 => match text {
            b"and" | b"xor" => Some(T::Logic),
            // Operators that are written as words.
            b"div" | b"mod" => Some(T::Op),
            b"not" => Some(T::Not),
            b"all" => Some(T::All),
            b"set" => Some(T::Set),
            _ => None,
        },
        4 => match text {
            b"true" | b"null" => Some(T::Num),
            b"like" => Some(T::Like),
            b"from" => Some(T::From),
            b"into" => Some(T::Into),
            b"view" | b"user" => Some(T::Object),
            b"drop" => Some(T::Define),
            b"exec" => Some(T::Run),
            b"case" => Some(T::Call),
            _ => None,
        },
        5 => match text {
            b"false" => Some(T::Num),
            b"rlike" => Some(T::Like),
            b"union" => Some(T::Union),
            b"order" | b"group" => Some(T::Order),
            b"table" | b"index" => Some(T::Object),
            b"alter" => Some(T::Define),
            _ => None,
        },
        6 => match text {
            b"regexp" => Some(T::Like),
            b"having" => Some(T::Logic),
            b"select" => Some(T::Select),
            b"schema" => Some(T::Object),
            b"insert" => Some(T::Insert),
            b"update" => Some(T::Update),
            b"delete" => Some(T::Delete),
            b"create" => Some(T::Define),
            _ => None,
        },
        7 => match text {
            b"between" => Some(T::CmpWord),
            b"outfile" => Some(T::File),
            b"trigger" => Some(T::Object),
            b"execute" | b"declare" => Some(T::Run),
            _ => None,
        },
        8 => match text {
            b"distinct" => Some(T::All),
            b"dumpfile" => Some(T::File),
            b"database" | b"function" => Some(T::Object),
            b"truncate" => Some(T::Define),
            b"shutdown" => Some(T::Run),
            _ => None,
        },
        9 => match text {
            b"procedure" => Some(T::Object),
            _ => None,
        },
        11 => match text {
            b"distinctrow" => Some(T::All),
            _ => None,
        },
        _ => None,
    };
    match keyword {
        // `user()`, `database()`, `schema()` are asked, not named.
        Some(T::Object) if called && matches!(text, b"user" | b"database" | b"schema") => T::Call,
        Some(keyword) => keyword,
        None if called => T::Call,
        None => T::Word,
    }
}

/// What goes on with a statement and may be written onto the number before
/// it with no blank between, as MySQL reads it: `1or 1=1`, `1union select`.
const JOINED: [&[u8]; 7] = [
    b"or", b"and", b"xor", b"union", b"having", b"order", b"group",
];

/// How much of a word is a number that one of `JOINED` is written onto.
fn number_before_a_word(text: &[u8]) -> Option<usize> {
    if !text.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    JOINED.iter().find_map(|joined| {
        let number = text.strip_suffix(*joined)?;
        (word(number, false) == T::Num).then_some(number.len())
    })
}

/// The words a statement may begin with after a `;` that are words of
/// English too, and so are told by what follows them: see `statement`.
const VERBS: [&[u8]; 4] = [b"do", b"call", b"copy", b"attach"];

/// Whether a `(` comes next, after what the tokeniser passes over: blanks,
/// comments that end, and what MySQL runs although it looks like one:
/// `sleep (5)`, `sleep/**/(5)`, `sleep/*!50000*/(5)`, `sleep#\n(5)`.
fn called(value: &[u8], from: usize) -> bool {
    // Nearly always the byte after the word and its blanks says it.
    let mut at = from;
    while value.get(at).is_some_and(|b| blank(*b)) {
        at += 1;
    }
    match value.get(at) {
        Some(b'(') => true,
        Some(b'/' | b'*' | b'#' | b'-') => called_across(value, at),
        _ => false,
    }
}

/// The same, across comments.
#[cold]
fn called_across(value: &[u8], from: usize) -> bool {
    let mut at = from;
    loop {
        while value.get(at).is_some_and(|b| blank(*b)) {
            at += 1;
        }
        let rest = &value[at.min(value.len())..];
        if rest.starts_with(b"/*!") {
            at += 3;
            while value.get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
        } else if rest.starts_with(b"/*") {
            match memchr::memmem::find(&rest[2..], b"*/") {
                Some(end) => at += 2 + end + 2,
                None => return false,
            }
        } else if rest.starts_with(b"*/") {
            at += 2;
        } else if rest.starts_with(b"#") || rest.starts_with(b"--") {
            match memchr::memchr(b'\n', rest) {
                Some(end) => at += end,
                None => return false,
            }
        } else {
            return rest.first() == Some(&b'(');
        }
    }
}

/// Whether a word is a number written with an exponent: `1e0`, `2.5e3`.
fn exponent(text: &[u8]) -> bool {
    let Some(e) = memchr::memchr(b'e', text) else {
        return false;
    };
    let (digits, power) = (&text[..e], &text[e + 1..]);
    digits.iter().any(u8::is_ascii_digit)
        && digits.iter().all(|b| b.is_ascii_digit() || *b == b'.')
        && !power.is_empty()
        && power.iter().all(u8::is_ascii_digit)
}

/// Where a word that starts at `start` ends. A byte 0xA0 after one that
/// is ASCII ends it: that is latin1's no-break space, which MySQL reads
/// as a blank (`1\xA0or\xA01=1`). In UTF-8 it only ever follows a byte
/// above ASCII, as part of a letter.
fn word_end(value: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while let Some(&byte) = value.get(i) {
        if !IN_WORD[byte as usize] || byte == 0xA0 && value[i - 1] < 0x80 {
            break;
        }
        i += 1;
    }
    i
}

/// The bytes a word goes on with: letters, digits, `_`, `@`, `$`, `.` and
/// whatever is not ASCII.
static IN_WORD: [bool; 256] = {
    let mut in_word = [false; 256];
    let mut b = 0;
    while b < 256 {
        let byte = b as u8;
        in_word[b] = byte.is_ascii_alphanumeric()
            || matches!(byte, b'_' | b'@' | b'$' | b'.')
            || byte >= 0x80;
        b += 1;
    }
    in_word
};

/// More than this is not read of a value of a URI: as many pieces as a
/// value of a body can have, which is read to its end, so that neither
/// costs more than the other. A URI that long is a finding of its own, and
/// more than nearly any server takes. At 4,096 this was what an attack was
/// put behind: `1-0-0-0 ... union select`.
const MOST: usize = 64 * 1024;

/// Splits a value into what a database would see. `inside` is the quote
/// the value is taken to continue, if any. The value is in lower case.
/// No more than `most` pieces are read. With `escapes`, a backslash in a
/// string takes the quote after it into the string, as MySQL reads it;
/// without, as every other database does.
fn tokens(value: &[u8], inside: Option<u8>, escapes: bool, most: usize, out: &mut Vec<T>) {
    out.clear();
    let mut i = 0;
    // Whether any word may have a name of the server's written onto it:
    // looked for once, and not in every word.
    let names = memchr::memmem::find(value, b"@@").is_some();
    // Where the run of word bytes ends that the last word was cut from: it
    // is found once, however many words are cut from it.
    let mut run = 0;
    // Whether a statement that grants or takes away began before.
    let mut granting = false;
    // Where the last `; end` of the value is, once it was looked for.
    let mut block_ends = None;
    // Which piece the last `is` is.
    let mut is = usize::MAX;
    // Whether `case` had its `when`, and which piece the last `boolean`
    // or `language` is.
    let mut whened = false;
    let mut moded = usize::MAX;
    let string = |from: usize, quote: u8| {
        let mut i = from;
        while i < value.len() {
            match value[i] {
                b'\\' if escapes => i += 1,
                // A quote written twice is a quote inside the string.
                b if b == quote && value.get(i + 1) == Some(&quote) => i += 1,
                b if b == quote => return i + 1,
                _ => {}
            }
            i += 1;
        }
        value.len()
    };
    if let Some(quote) = inside {
        i = string(0, quote);
        out.push(T::Str);
    }
    while i < value.len() && out.len() < most {
        let byte = value[i];
        let next = value.get(i + 1).copied();
        i += 1;
        let token = match byte {
            b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C | 0xA0 | 0 => continue,
            b'/' if next == Some(b'*') => {
                // What MySQL runs although it looks like a comment.
                if value.get(i + 1) == Some(&b'!') {
                    i += 2;
                    while value.get(i).is_some_and(u8::is_ascii_digit) {
                        i += 1;
                    }
                    continue;
                }
                let rest = &value[i + 1..];
                match rest.windows(2).position(|w| w == b"*/") {
                    Some(end) => {
                        i += 1 + end + 2;
                        continue;
                    }
                    // One that never ends takes the rest of the statement
                    // away, as `--` does: `admin'/*`. With a quote after
                    // it, it is what a path ends in: `path="/*"`.
                    None => {
                        i = value.len();
                        if rest.iter().any(|b| matches!(b, b'\'' | b'"' | b'`')) {
                            continue;
                        }
                        T::Comment
                    }
                }
            }
            b'*' if next == Some(b'/') => {
                i += 1;
                continue;
            }
            // To the end of the line. Where the value goes on after it, it
            // is a blank: `1--\nor 1=1`, `union#\nselect`.
            b'-' | b'#' if byte == b'#' || next == Some(b'-') => {
                i = memchr::memchr(b'\n', &value[i..]).map_or(value.len(), |end| i + end);
                if !value[i..].iter().all(|b| blank(*b)) {
                    continue;
                }
                T::Comment
            }
            b'\'' | b'"' => {
                let from = i;
                i = string(i, byte);
                if out.last() == Some(&T::Like)
                    && value[from..i].iter().any(|b| matches!(b, b'%' | b'^'))
                    && let Some(like) = out.last_mut()
                {
                    *like = T::Matches;
                }
                T::Str
            }
            b'`' => {
                let name = i;
                i = string(i, byte);
                // A name in backticks is a name, and can be called by it:
                // `` `sleep`(5) ``.
                let name = &value[name..i.saturating_sub(1).max(name)];
                match called(value, i) && RISKY.iter().any(|risky| risky.as_bytes() == name) {
                    true => T::Risky,
                    false => T::Word,
                }
            }
            b';' => T::Semi,
            b'(' => T::Open,
            b')' => T::Close,
            b',' => T::Comma,
            b'*' => T::Star,
            b'-' | b'+' => T::Sign,
            b'|' if next == Some(b'|') => {
                i += 1;
                T::Logic
            }
            b'&' if next == Some(b'&') => {
                i += 1;
                T::Logic
            }
            b'!' if next != Some(b'=') => T::Not,
            b'=' | b'<' | b'>' | b'!' => {
                while value
                    .get(i)
                    .is_some_and(|b| matches!(b, b'=' | b'<' | b'>'))
                {
                    i += 1;
                }
                T::Cmp
            }
            b if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'$') || b >= 0x80 => {
                let start = i - 1;
                if start >= run {
                    run = word_end(value, start);
                }
                i = run;
                // A name of the server's begins a word of its own where it
                // is written onto a word of SQL, as it does to the
                // database: `select@@version`. `joe@@example.com` is a
                // slip of the finger.
                if names {
                    let own = value[start..i].iter().take_while(|b| **b == b'@').count();
                    let from = start + own;
                    if let Some(name) = memchr::memmem::find(&value[from..i], b"@@")
                        && (word(&value[start..from + name], false) != T::Word
                            || number_before_a_word(&value[start..from + name]).is_some())
                    {
                        i = from + name;
                    }
                }
                if byte.is_ascii_digit()
                    && let Some(number) = number_before_a_word(&value[start..i])
                {
                    i = start + number;
                }
                let text = &value[start..i];
                // `; begin dbms_lock.sleep(5); end`: a block's first
                // statement is read as the one after the `;`. "ok; begin
                // shutdown" has no `; end` after it, and is no block.
                if text == b"begin"
                    && out.last() == Some(&T::Semi)
                    && *block_ends.get_or_insert_with(|| last_end(value)) > i
                {
                    continue;
                }
                match word(text, called(value, i)) {
                    T::Word if out.last() == Some(&T::Semi) && VERBS.contains(&text) => T::Verb,
                    T::Word
                        if out.last() == Some(&T::Semi) && matches!(text, b"grant" | b"revoke") =>
                    {
                        granting = true;
                        T::Grant
                    }
                    T::Word if granting && text == b"to" => T::To,
                    // A call is followed by its `(`, but for `case`.
                    T::Word | T::Call if text == b"when" && out.last() == Some(&T::Call) => {
                        whened = true;
                        T::When
                    }
                    T::Word | T::Call if whened && text == b"then" => T::Then,
                    T::Word if matches!(text, b"boolean" | b"language") => {
                        moded = out.len();
                        T::Word
                    }
                    T::Word if text == b"mode" && moded != usize::MAX && out.len() == moded + 1 => {
                        T::Mode
                    }
                    T::Call if out.last() == Some(&T::Semi) && text == b"if" => T::If,
                    T::CmpWord if text == b"is" => {
                        is = out.len();
                        T::CmpWord
                    }
                    // `is null`, `is not null`: a comparison, which no
                    // sentence ends in.
                    T::Num if text == b"null" && is != usize::MAX => {
                        if out.len() == is + 2 && out.last() == Some(&T::Not) {
                            out.pop();
                        }
                        if out.len() == is + 1 {
                            out[is] = T::Cmp;
                        }
                        T::Num
                    }
                    // `copy t from program 'id'`: what is run, where a
                    // file would be named.
                    T::Word if text == b"program" && out.last() == Some(&T::From) => T::File,
                    token => token,
                }
            }
            _ => T::Op,
        };
        out.push(token);
    }
}

/// Where the last `; end` of a value begins, as a block of statements
/// ends, or 0.
fn last_end(value: &[u8]) -> usize {
    memchr::memrchr_iter(b';', value)
        .find(|semicolon| {
            let rest = &value[semicolon + 1..];
            let blanks = rest.iter().take_while(|byte| blank(**byte)).count();
            rest[blanks..].starts_with(b"end")
                && !(rest.get(blanks + 3)).is_some_and(|byte| IN_WORD[*byte as usize])
        })
        .unwrap_or(0)
}

/// Whether what follows `select` is a list of columns and not the rest of
/// a sentence.
fn selects(after: &[T]) -> bool {
    // `all` and `distinct` before the columns, and the sign of the first:
    // `select all 1`, `select -1,2`. "select all that apply" is a sentence.
    let mut after = after;
    while let [T::All | T::Sign | T::Not, rest @ ..] = after {
        after = rest;
    }
    matches!(
        after,
        [
            T::Num | T::Str | T::Star | T::Call | T::Risky | T::Name | T::Open,
            ..
        ] | [T::Word, T::Comma | T::From, ..]
    )
}

/// How far a call's brackets are looked into for what is in them.
const ARGUMENTS: usize = 32;

/// Whether a call is handed a string, a name of the server's or a query,
/// as a procedure is and a remark in brackets is not: `f('x')`.
fn handed(after: &[T]) -> bool {
    let [T::Open, inside @ ..] = after else {
        return false;
    };
    let mut depth = 1;
    for token in inside.iter().take(ARGUMENTS) {
        match token {
            T::Open => depth += 1,
            T::Close if depth == 1 => return false,
            T::Close => depth -= 1,
            T::Str | T::Name | T::Select | T::Risky => return true,
            _ => {}
        }
    }
    false
}

/// Whether what follows a word that is called reads as the call of a
/// function and not as prose with a remark in brackets: "2 or more
/// (optional)", "sleep (8 hours)": see `prose`. A comparison after the
/// brackets makes it a call whatever is in them:
/// `length(password)>5`, and "sleep (8 hours) is plenty" has none.
/// Brackets that go on for long are not prose.
fn calls(after: &[T]) -> bool {
    calls_unless(after, prose)
}

/// Whether what follows a word that is called, and is no function that
/// harms, reads as a call: as `calls`, and "(up to 5)" is a remark too.
fn calls_harmless(after: &[T]) -> bool {
    calls_unless(after, remark)
}

fn calls_unless(after: &[T], prose: fn(&[T]) -> bool) -> bool {
    // `case`, `waitfor`: called without brackets.
    let [T::Open, inside @ ..] = after else {
        return true;
    };
    let mut depth = 1;
    let mut end = None;
    for (at, token) in inside.iter().enumerate().take(ARGUMENTS) {
        match token {
            T::Open => depth += 1,
            T::Close if depth == 1 => {
                end = Some(at);
                break;
            }
            T::Close => depth -= 1,
            _ => {}
        }
    }
    let Some(end) = end else {
        return inside.len() >= ARGUMENTS || !prose(inside);
    };
    !prose(&inside[..end])
        || matches!(
            inside[end + 1..],
            [T::Cmp, ..] | [T::Like | T::Matches, T::Str, ..]
        )
}

/// Whether what is in brackets is a remark: words and nothing else, after
/// a number or without one, as in "(optional)", "(see below)", "(8 hours)".
/// What a function is called with has a value in it that is no word, or
/// something between its words: `(5)`, `(5 div 1)`, `('5' collate x)`.
fn prose(inside: &[T]) -> bool {
    let words = match inside {
        [T::Num, words @ ..] => words,
        words => words,
    };
    !words.is_empty() && words.iter().all(|token| *token == T::Word)
}

/// The same, with a number after the words as well, as in "(up to 5)":
/// for a word that is no function that harms. One that does may be called
/// with a word before its value, as MySQL takes `sleep(binary 5)`.
fn remark(inside: &[T]) -> bool {
    match inside {
        [words @ .., T::Num] if !words.is_empty() && !matches!(words, [T::Num, ..]) => prose(words),
        inside => prose(inside),
    }
}

/// How far a condition's brackets are looked into.
const CONDITION: usize = 24;

/// Whether what follows `; if (` is a condition and a statement to run by
/// it, as SQL Server takes it: `if(1=1) select 1 else drop function x`,
/// `if(1=1) waitfor delay '0:0:5'`. Or a statement in the brackets, where
/// a value would be: `if((1=1),select 1,drop function x)`. "ask; if
/// (possible) call me" compares nothing.
fn conditional(rest: &[T]) -> bool {
    let mut depth = 1;
    let mut compared = false;
    for (at, token) in rest.iter().enumerate().take(CONDITION) {
        match token {
            T::Open => depth += 1,
            T::Close if depth == 1 => return compared && begins(&rest[at + 1..]),
            T::Close => depth -= 1,
            T::Cmp => compared = true,
            T::Comma if compared && begins(&rest[at + 1..]) => return true,
            _ => {}
        }
    }
    false
}

/// How far after `grant` the `to` is looked for.
const GRANTED: usize = 16;

/// Whether what follows `; grant` or `; revoke` says what, and to or from
/// whom, with the statement ended and the rest commented away: `'; grant
/// connect to name; --`. "thanks; grant me this wish" names nobody, and
/// "approved; grant access to user #1234" ends no statement.
fn granted(rest: &[T]) -> bool {
    let Some(to) = rest
        .iter()
        .take(GRANTED)
        .position(|token| matches!(token, T::To | T::From))
    else {
        return false;
    };
    to > 0
        && matches!(
            rest[to + 1..],
            [
                T::Word | T::Str | T::Name | T::Object,
                T::Semi,
                T::Comment,
                ..
            ]
        )
}

/// Whether a statement starts here, after a `;`.
fn statement(t: &[T]) -> bool {
    match t {
        [T::If, T::Open, rest @ ..] => conditional(rest),
        t => begins(t),
    }
}

/// The same, but for one that begins with a condition: what such a
/// condition runs is looked for here, and so no deeper than once.
fn begins(t: &[T]) -> bool {
    match t {
        [T::Grant, rest @ ..] => granted(rest),
        [T::Select, rest @ ..] => selects(rest),
        [T::Insert, T::Into, ..]
        | [T::Update, T::Word, T::Set, ..]
        | [T::Delete, T::From, ..]
        | [T::Define, T::Object, ..]
        | [
            T::Run,
            T::Name | T::Str | T::Open | T::Call | T::Comment | T::Semi,
            ..,
        ] => true,
        [T::Run] => true,
        // "plan the work; execute the plan" is three words and no more,
        // or goes on with words.
        [T::Run, T::Word, T::Word, rest @ ..] => !matches!(rest, [] | [T::Word, ..]),
        [T::Run, T::Word, ..] => true,
        [T::Risky, rest @ ..] | [T::Run | T::Verb, T::Risky, rest @ ..] => calls(rest),
        // `call f('x')`, `do sleep(5)`: "call me (maybe)", "call john
        // (555-0100)" and "do step (2) first" are none.
        [T::Verb, T::Call, rest @ ..] => handed(rest),
        // `copy t from program 'id'`, `copy (select ...) to ...`,
        // `attach database 'x'`. "copy it from "backup"" is none.
        [T::Verb, T::Word, T::From, T::File, T::Str, ..] | [T::Verb, T::Object, T::Str, ..] => true,
        // A file read into a table, with the statement ended or the rest
        // commented away: `'; copy t from '/etc/passwd'--`.
        [T::Verb, T::Word, T::From, T::Str, T::Comment, ..]
        | [T::Verb, T::Word, T::From, T::Str, T::Semi]
        | [T::Verb, T::Word, T::From, T::Str, T::Semi, T::Comment, ..] => true,
        [T::Verb, T::Open, T::Select, rest @ ..] => selects(rest),
        _ => false,
    }
}

/// Whether a condition starts here, after `or` or `and`. Where a quote was
/// closed a bare value is one too (`' or 1--`); in plain text that would
/// be "1 or 2".
fn condition(t: &[T], quoted: bool) -> bool {
    let mut t = t;
    // And the sign of a number: `or -1=-1`.
    while let [T::Open | T::Not | T::Sign, rest @ ..] = t {
        t = rest;
    }
    // A comparison by a word is one where a quote was closed, and
    // elsewhere by what follows it: `like 'a%'`, `in (1)`. "3 or more like
    // this" and "1 or 2 is fine" go on with a word.
    // "2 or something like "that"" is a word and what it is like.
    let named = matches!(t, [T::Word, ..]);
    let compares = |rest: &[T]| match rest {
        [T::Cmp, ..] => true,
        [T::CmpWord | T::Like | T::Matches, ..] if quoted => true,
        [T::Matches, T::Str, ..] => true,
        [T::Like, T::Str, ..] => !named,
        [T::CmpWord, T::Open, T::Num | T::Str | T::Select, ..] => true,
        _ => false,
    };
    match t {
        [T::Select, ..] => true,
        // Where a quote was closed, whatever is called: `' or length(name)--`.
        // After a number, "2 or more (optional)" is none.
        [T::Call, rest @ ..] => quoted || calls_harmless(rest),
        [T::Risky, rest @ ..] => calls(rest),
        [T::Num | T::Str | T::Word | T::Name, rest @ ..] => {
            let mut rest = rest;
            // Sums of numbers on the way: `2-1=1`. "grown-ups" is a word.
            while let [T::Sign | T::Op | T::Star, T::Num, more @ ..] = rest {
                rest = more;
            }
            while let [T::Close, more @ ..] = rest {
                rest = more;
            }
            match rest {
                rest if compares(rest) => true,
                // A number that the value ends with is none: the quote the
                // application ends the value with is left over behind it,
                // and "ballon d'or 2024" is what people look for.
                [] => quoted && matches!(t[0], T::Str),
                [T::Comment | T::Semi | T::Logic | T::Order, ..] => {
                    quoted && matches!(t[0], T::Num | T::Str)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// Whether the tokens continue a statement that the value was put into.
///
/// `wrapped` says that the value is one thing in the quotes it is read as
/// continuing, and nothing else: `"--force"`, `'#metoo'`. A comment in it
/// takes nothing away.
fn injected(t: &[T], quoted: bool, wrapped: bool) -> bool {
    // The value itself: a number, or the end of the string it is in. A
    // number may have a sign and brackets before it.
    let mut at = 0;
    while !quoted && matches!(t.get(at), Some(T::Open | T::Sign)) {
        at += 1;
    }
    let starts = matches!(
        (t.get(at), quoted),
        (Some(T::Str), true) | (Some(T::Num), false)
    );
    if starts {
        let mut rest = &t[at + 1..];
        // A number may be a sum: `1-0 or 1=1`.
        while let ([T::Sign | T::Op | T::Star, T::Num, more @ ..], false) = (rest, quoted) {
            rest = more;
        }
        while let [T::Close, more @ ..] = rest {
            rest = more;
        }
        let hit = match rest {
            [T::Logic, after @ ..] => condition(after, quoted),
            // Everything after the value is commented away.
            [T::Comment, ..] | [T::Semi, T::Comment, ..] => quoted && !wrapped,
            // The string compared or reckoned with, and the rest commented
            // away: `'=0--`, `'|0#`.
            [T::Cmp | T::Op, T::Num | T::Str, T::Comment, ..] => quoted,
            // `"-1 # of items"` in quotes of its own is text.
            [T::Sign | T::Star, T::Num | T::Str, T::Comment, ..] => quoted && !wrapped,
            // Compared with whatever it is like: `' like '%`.
            [T::Like | T::Matches, T::Str, ..] => quoted,
            // Or with what a function says of a comparison: `' rlike
            // if(1=1,1,0x28)`. "lookin' like trouble (2021)" compares
            // nothing.
            [T::Like | T::Matches, T::Call, T::Open, after @ ..]
            | [T::Like | T::Matches, T::Open, T::Call, T::Open, after @ ..] => {
                quoted
                    && after
                        .iter()
                        .take(8)
                        .take_while(|x| **x != T::Close)
                        .any(|x| *x == T::Cmp)
            }
            // The brackets of a search closed, that the value was put
            // into: `' in boolean mode) and 1=1#`.
            [T::CmpWord, T::Word, T::Mode, T::Close, T::Logic, after @ ..]
            | [
                T::CmpWord,
                T::Word,
                T::Word,
                T::Mode,
                T::Close,
                T::Logic,
                after @ ..,
            ] => quoted && condition(after, quoted),
            [T::Order, T::By, T::Num, ..] => true,
            // By a column's name, where a quote was closed and the rest
            // is commented away or goes on: "the kids' order by mail" does
            // neither.
            [T::Order, T::By, T::Word | T::Name, T::Comment, ..] => quoted,
            [T::Order, T::By, T::Word | T::Name, T::Logic, after @ ..] => {
                quoted && condition(after, quoted)
            }
            [T::Risky, after @ ..] => calls(after),
            _ => false,
        };
        if hit {
            return true;
        }
    }
    // A function that waits or reads, as the whole value or part of an
    // expression. After a word it is prose: "go to sleep (8 hours)".
    if let [T::Risky, after @ ..] = t
        && calls(after)
    {
        return true;
    }
    // The whole value is what is true or false as its sender asks, where
    // a number was expected.
    if !quoted && asked(&t[at..]) {
        return true;
    }
    let sql_elsewhere = quoted
        || t.iter().any(|x| {
            matches!(
                x,
                T::Select | T::From | T::Union | T::Logic | T::Call | T::If | T::Run
            )
        });
    // Where the last `from` is, found once: asking at every `select`
    // whether one follows would read a value of many of them many times.
    let last_from = t.iter().rposition(|x| *x == T::From);
    for (i, token) in t.iter().enumerate() {
        let after = &t[i + 1..];
        let hit = match token {
            T::Union => {
                let mut after = after;
                while let [T::All | T::Open, rest @ ..] = after {
                    after = rest;
                }
                matches!(after, [T::Select, rest @ ..] if selects(rest))
            }
            T::Semi => statement(after),
            T::Open => {
                matches!(after, [T::Select, rest @ ..] if selects(rest))
                    || matches!(after, [T::Risky, rest @ ..] if calls(rest))
            }
            // A whole query. "select one from the list" is a sentence.
            T::Select => {
                !matches!(after, [T::Word, T::From, ..])
                    && selects(after)
                    && last_from.is_some_and(|from| from > i)
                    || matches!(after, [T::Risky, rest @ ..] if calls(rest))
                    // The whole value asks the server about itself:
                    // `select version();`.
                    || i == 0
                        && matches!(
                            after,
                            [T::Call, T::Open, T::Close]
                                | [T::Call, T::Open, T::Close, T::Semi | T::Comment, ..]
                        )
            }
            // The whole value runs a string, or strings put together:
            // `exec('...')`, `exec('sel'+'ect 1')`. "execute ("asap") the
            // plan" goes on.
            T::Run => {
                let mut rest = match after {
                    [T::Open, T::Str, rest @ ..] if i == 0 => rest,
                    _ => &[],
                };
                while let [T::Op | T::Sign, T::Str, more @ ..] = rest {
                    rest = more;
                }
                matches!(rest, [T::Close] | [T::Close, T::Semi | T::Comment, ..])
            }
            // "into harm's way" writes no file.
            T::Into => matches!(after, [T::File, T::Str, ..]),
            // "the numbers in benchmark (3)" is no comparison.
            T::Logic | T::Cmp | T::Like | T::Comma | T::Sign | T::Op | T::Star | T::Close => {
                matches!(after, [T::Risky, rest @ ..] if calls(rest))
            }
            // What a column is ordered by: `1 order by sleep(5)`. "stand
            // by sleep (8 hours)" and "ranked by benchmark (2024)" order
            // nothing.
            T::By => {
                i > 0
                    && t[i - 1] == T::Order
                    && matches!(after, [T::Risky, rest @ ..] if calls(rest))
            }
            T::Name => sql_elsewhere,
            _ => false,
        };
        if hit {
            return true;
        }
    }
    false
}

/// How far after `case when` its `then` is looked for.
const CASE: usize = 24;

/// Whether a value that begins here is an expression that is true or
/// false as its sender asks: `case when 1=1 then 1 else null end`,
/// `elt(1=1,1)`, `make_set(1=1,1)`. "case number = 1234" has no `when`,
/// "case when the value is null" no `then`, and "f(x)" compares nothing.
fn asked(t: &[T]) -> bool {
    match t {
        [T::Call, T::When, rest @ ..] => {
            let rest = &rest[..rest.len().min(CASE)];
            rest.iter()
                .position(|x| *x == T::Then)
                .is_some_and(|then| rest[..then].iter().skip(1).any(|x| *x == T::Cmp))
        }
        [T::Call, T::Open, rest @ ..] => {
            let mut rest = rest;
            while let [T::Open, more @ ..] = rest {
                rest = more;
            }
            let [T::Num | T::Str, T::Cmp, T::Num | T::Str, after @ ..] = rest else {
                return false;
            };
            let mut rest = after;
            while let [T::Close, more @ ..] = rest {
                rest = more;
            }
            matches!(rest, [T::Comma, ..])
        }
        _ => false,
    }
}

/// Whether the value is one thing in a pair of these quotes, with none
/// between them.
fn wrapped(value: &[u8], quote: u8) -> bool {
    if value.len() < 2 || value[0] != quote || value[value.len() - 1] != quote {
        return false;
    }
    let inside = &value[1..value.len() - 1];
    // A comment with nothing in it before the closing quote is there to
    // take that quote away: `'-- '`, `'=0#'`. `"--force"` and `"#metoo"`
    // say something.
    let said = inside.len() - inside.iter().rev().take_while(|b| blank(**b)).count();
    let said = &inside[..said];
    !inside.contains(&quote)
        && ![&b"--"[..], b"#", b"/*"]
            .iter()
            .any(|comment| said.ends_with(comment))
}

/// Whether a decoded value, in lower case, would change an SQL statement
/// it was put into.
pub fn injection(value: &[u8]) -> bool {
    injection_with(value, &mut Scratch::default())
}

/// Room for the pieces of a value. Kept from one value to the next, it is
/// asked of the allocator once, not for every value of a body.
pub struct Scratch {
    pieces: Vec<T>,
    /// The most pieces of a value that are read.
    most: usize,
    /// A value as far as its first zero byte, read as before a comment.
    ended: Vec<u8>,
}

impl Default for Scratch {
    fn default() -> Scratch {
        Scratch {
            pieces: Vec::new(),
            most: MOST,
            ended: Vec::new(),
        }
    }
}

impl Scratch {
    /// For values that are read to their end, however many pieces they
    /// have: those of a body, which is not long.
    pub fn whole() -> Scratch {
        Scratch {
            pieces: Vec::new(),
            most: usize::MAX,
            ended: Vec::new(),
        }
    }
}

/// Whether a value is a word, a number or an identifier, as nearly every
/// value is. Such a value changes no statement and no page.
pub fn plain(value: &[u8]) -> bool {
    // Every value of a body comes through here, so it is one pass: no byte
    // that is none of these, and no two `-` in a row, which is a comment.
    let mut dash = false;
    for byte in value {
        if !PLAIN[*byte as usize] || dash && *byte == b'-' {
            return false;
        }
        dash = *byte == b'-';
    }
    true
}

/// Letters, digits, `_`, `-`, `.` and `~`.
static PLAIN: [bool; 256] = {
    let mut plain = [false; 256];
    let mut b = 0;
    while b < 256 {
        let byte = b as u8;
        plain[b] = byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'~');
        b += 1;
    }
    plain
};

/// The first four bytes of a word, as one number.
const fn four(word: &[u8]) -> u32 {
    word[0] as u32 | (word[1] as u32) << 8 | (word[2] as u32) << 16 | (word[3] as u32) << 24
}

/// Where in `BEGINNINGS` four bytes are looked up.
const fn slot(four: u32) -> usize {
    (four.wrapping_mul(0x9E37_79B1) >> 20) as usize
}

/// Which four bytes begin one of the words that only SQL has: one bit for
/// each of 4096 slots. For short values, where setting up the search
/// through many bytes at a time costs more than the search.
static BEGINNINGS: [u64; 64] = {
    let mut bits = [0u64; 64];
    let mut list = 0;
    while list < 3 {
        let words: &[&str] = match list {
            0 => &RISKY,
            1 => &NAMES,
            _ => &["select"],
        };
        let mut i = 0;
        while i < words.len() {
            let at = slot(four(words[i].as_bytes()));
            bits[at >> 6] |= 1 << (at & 63);
            i += 1;
        }
        list += 1;
    }
    bits
};

/// What the tokeniser passes over between pieces.
fn blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C | 0xA0 | 0)
}

/// The words that only SQL has: `select`, the functions that wait or
/// read, and the names only a database has. They are looked for all at
/// once, sixteen or more bytes of the value at a time where the processor
/// can, and one byte at a time where it cannot.
struct OnlySql {
    many_at_a_time: Option<aho_corasick::packed::Searcher>,
    one_at_a_time: aho_corasick::AhoCorasick,
}

static ONLY_SQL: std::sync::LazyLock<OnlySql> = std::sync::LazyLock::new(|| {
    // `@@` is not among them: with so short a word in the set, the search
    // can tell places apart by two bytes only, and stops at every other
    // word of ordinary text. It is looked for on its own.
    let words = || ["select"].into_iter().chain(RISKY).chain(NAMES);
    OnlySql {
        many_at_a_time: aho_corasick::packed::Searcher::new(words()),
        one_at_a_time: aho_corasick::AhoCorasick::new(words()).expect("a handful of short words"),
    }
});

impl OnlySql {
    fn has_any(&self, value: &[u8]) -> bool {
        if memchr::memchr_iter(b'@', value).any(|at| value.get(at + 1) == Some(&b'@')) {
            return true;
        }
        if value.len() < 64 {
            return value.windows(4).enumerate().any(|(i, bytes)| {
                let at = slot(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                BEGINNINGS[at >> 6] >> (at & 63) & 1 != 0
                    && (value[i..].starts_with(b"select")
                        || RISKY
                            .iter()
                            .chain(&NAMES)
                            .any(|word| value[i..].starts_with(word.as_bytes())))
            });
        }
        match &self.many_at_a_time {
            Some(searcher) => searcher.find(value).is_some(),
            None => self.one_at_a_time.is_match(value),
        }
    }
}

/// Whether what comes after the value itself, or after the string it is
/// taken to continue, goes on with the statement: `or`, `and`, a comment.
fn goes_on(rest: &[u8]) -> bool {
    let mut rest = rest;
    while let [byte, more @ ..] = rest {
        if !blank(*byte) && *byte != b')' {
            break;
        }
        rest = more;
    }
    // Told by its first byte, since nearly nothing that follows a quote in
    // ordinary text goes on with any of them. `or` is how `order` begins.
    let words: &[&[u8]] = match rest.first() {
        Some(b'o') => &[b"or"],
        Some(b'a') => &[b"and"],
        Some(b'x') => &[b"xor"],
        Some(b'i') => &[b"is", b"in"],
        Some(b'b') => &[b"between"],
        Some(b'h') => &[b"having"],
        Some(b'g') => &[b"group"],
        Some(b'l') => &[b"like"],
        Some(b'r') => &[b"rlike", b"regexp"],
        Some(b'|') => &[b"||"],
        Some(b'&') => &[b"&&"],
        Some(b'-') => &[b"--"],
        Some(b'/') => &[b"/*"],
        Some(b'*') => &[b"*/"],
        Some(b'#') => return true,
        _ => return false,
    };
    words.iter().any(|next| rest.starts_with(next))
}

/// Whether what comes after a string is an operator and what it reckons
/// with, and a comment after that: `'=0--`, `'|0#`, `' div 1--`. A number
/// has the comment right after it; behind a string, or where anything else
/// is in the way, a comment anywhere will do. "the 'old' - and new -- way"
/// is none.
fn reckoned_and_commented(rest: &[u8]) -> bool {
    let mut rest = rest;
    while let [byte, more @ ..] = rest {
        if !blank(*byte) && *byte != b')' {
            break;
        }
        rest = more;
    }
    // The operator: one written in signs, or a word that is one.
    rest = match rest {
        [b'd', b'i', b'v', more @ ..] | [b'm', b'o', b'd', more @ ..] => more,
        // A `.` goes on with a word, and begins none.
        [b'.', more @ ..] => more,
        [byte, more @ ..] if !IN_WORD[*byte as usize] && !b"'\"`;(,".contains(byte) => more,
        _ => return false,
    };
    while let [byte, more @ ..] = rest {
        if !blank(*byte) && !matches!(byte, b'=' | b'<' | b'>') {
            break;
        }
        rest = more;
    }
    let commented = |rest: &[u8]| {
        rest.contains(&b'#') || rest.windows(2).any(|pair| pair == b"--" || pair == b"/*")
    };
    match rest.first() {
        Some(byte) if IN_WORD[*byte as usize] => {
            let mut after = &rest[word_end(rest, 0)..];
            while let [byte, more @ ..] = after {
                if !blank(*byte) {
                    break;
                }
                after = more;
            }
            // A comment, or the end of one, which is passed over.
            matches!(after.first(), Some(b'-' | b'#' | b'/' | b'*')) && commented(after)
                || after.starts_with(b"*/") && commented(rest)
        }
        Some(_) => commented(rest),
        None => false,
    }
}

/// The same after a number that may be a sum: `1-0 or`, `2*1 and`,
/// `1 div 1 or`, `1-/**/1 or`. Where an operator comes after the number,
/// what goes on with the statement may come anywhere after it: the sum is
/// not read here, with its comments and the words written onto its
/// numbers.
fn sum_goes_on(rest: &[u8]) -> bool {
    if goes_on(rest) {
        return true;
    }
    let mut rest = rest;
    while let [byte, more @ ..] = rest {
        if !blank(*byte) && *byte != b')' {
            break;
        }
        rest = more;
    }
    let reckoned = match rest {
        [b'd', b'i', b'v', ..] | [b'm', b'o', b'd', ..] | [b'.', ..] => true,
        [byte, ..] => !IN_WORD[*byte as usize] && !b"'\"`;(,=<>!".contains(byte),
        [] => false,
    };
    // `or` is in `xor` and `order` too.
    reckoned
        && [&b"or"[..], b"and", b"||", b"&&", b"having", b"group"]
            .iter()
            .any(|next| memchr::memmem::find(rest, next).is_some())
}

/// Whether the end of a string that the value is taken to continue is
/// followed by what would go on with the statement: `' or`, `' --`.
fn continues(value: &[u8], quote: u8, first: usize, escapes: bool) -> bool {
    // Where the string ends, as the tokeniser finds it: at the first quote
    // that has no backslash before it (with `escapes`) and is not written
    // twice. Without a backslash anywhere before the first quote, nothing
    // is read but that.
    let mut i = match memchr::memchr(b'\\', &value[..first]) {
        Some(backslash) if escapes => backslash,
        _ => first,
    };
    while i < value.len() {
        match value[i] {
            b'\\' if escapes => i += 1,
            b if b == quote && value.get(i + 1) == Some(&quote) => i += 1,
            b if b == quote => {
                let rest = &value[i + 1..];
                return goes_on(rest) || reckoned_and_commented(rest);
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Whether a string that starts at `quote` has `into` and one word before
/// it: `into outfile '/tmp/x'`.
fn written_into(value: &[u8], quote: usize) -> bool {
    let mut at = quote;
    // Back over the word and the blanks on both sides of it. Where a
    // comment or a quoted name may be in the way, that is not told here.
    for word in [false, true, false] {
        while at > 0
            && (if word {
                // As `word_end` reads it: 0xA0 after ASCII is a blank.
                IN_WORD[value[at - 1] as usize]
                    && !(value[at - 1] == 0xA0 && (at < 2 || value[at - 2] < 0x80))
            } else {
                blank(value[at - 1])
            })
        {
            // A comment may end at a line break.
            if !word && value[at - 1] == b'\n' {
                return true;
            }
            at -= 1;
        }
        // MySQL's `/*!50000`, which the word before may have run into.
        let digits = value[..at]
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if at > 0 && matches!(value[at - 1], b'/' | b'*' | b'`')
            || value[..at - digits].ends_with(b"/*!")
        {
            return true;
        }
    }
    value[..at].ends_with(b"into")
}

/// Whether a value has anything in it that a finding needs. Most text has
/// not, and is told so here for a fraction of what reading it as SQL
/// costs. A `true` says nothing: the value is then read as before.
///
/// Every way `injected` can say yes needs one of these in the value:
/// - a number first, or a sum of them, with something after it that goes
///   on with a statement;
/// - a `;` with the start of a statement after it;
/// - after the string the value is taken to continue, something that goes
///   on with the statement;
/// - `into`, a word and a string;
/// - one of the words in `ONLY_SQL`;
/// - `case`, `exec` or `declare` first, or a call with a comparison in it.
fn may_be_sql(value: &[u8]) -> bool {
    // Before the number, any signs and brackets: `-1 or 1=1`, `(1) or 1=1`.
    let mut start = value;
    while let [byte, rest @ ..] = start {
        if start.starts_with(b"--") {
            break;
        }
        if !blank(*byte) && !matches!(byte, b'(' | b'-' | b'+') {
            break;
        }
        start = rest;
    }
    match start.first() {
        // Comments are passed over before the first thing, whatever it is.
        Some(b'/' | b'*' | b'#' | b'-') => return true,
        Some(byte)
            if (byte.is_ascii_digit()
                || *byte == b'.'
                || [&b"true"[..], b"false", b"null"]
                    .iter()
                    .any(|word| start.starts_with(word)))
                && (sum_goes_on(&start[word_end(start, 0)..])
                    || number_before_a_word(&start[..word_end(start, 0)]).is_some()) =>
        {
            return true;
        }
        // What `asked` and the whole value run as a statement begin with.
        Some(b'c' | b'e' | b'd' | b's')
            if [&b"case"[..], b"exec", b"declare", b"shutdown"]
                .iter()
                .any(|word| start.starts_with(word)) =>
        {
            return true;
        }
        _ => {}
    }
    if let Some(byte) = start.first()
        && IN_WORD[*byte as usize]
        && *byte != b'.'
        && called(start, word_end(start, 0))
        // What it compares: `elt(1<2,1)`, `elt(1 is null,1)`.
        && (memchr::memchr3(b'=', b'<', b'>', value).is_some()
            || memchr::memmem::find(value, b"null").is_some())
    {
        return true;
    }
    // The words first: where there is one, it is found at once, and what
    // comes below is only read through where there is none.
    if ONLY_SQL.has_any(value) {
        return true;
    }
    for semicolon in memchr::memchr_iter(b';', value) {
        let mut rest = &value[semicolon + 1..];
        while let [byte, more @ ..] = rest {
            if !blank(*byte) {
                break;
            }
            rest = more;
        }
        // `exec` is how `execute` begins too.
        let statement = [
            &b"select"[..],
            b"insert",
            b"update",
            b"delete",
            b"drop",
            b"alter",
            b"create",
            b"truncate",
            b"exec",
            b"declare",
            b"shutdown",
            b"do",
            b"call",
            b"copy",
            b"attach",
            b"begin",
            b"grant",
            b"revoke",
            b"--",
            b"#",
            b"/*",
            b"*/",
        ];
        // Whether the `if` is called is not asked here: a comment that
        // never ends would be read to the end of the value at every `;`.
        if statement.iter().any(|next| rest.starts_with(next))
            // A byte that is no ASCII may end the word, as a blank of
            // another alphabet does.
            || rest.starts_with(b"if")
                && !(rest.get(2)).is_some_and(|byte| byte.is_ascii() && IN_WORD[*byte as usize])
        {
            return true;
        }
    }
    for quote in *b"'\"" {
        // The first of its kind: where a string of that kind would end.
        if let Some(first) = memchr::memchr(quote, value)
            && (continues(value, quote, first, true)
                || value.contains(&b'\\') && continues(value, quote, first, false))
        {
            return true;
        }
    }
    memchr::memchr2_iter(b'\'', b'"', value).any(|quote| written_into(value, quote))
}

/// Like `injection`, for one value of many.
pub fn injection_with(value: &[u8], scratch: &mut Scratch) -> bool {
    if plain(value) {
        return false;
    }
    if may_be_sql(value) && read(value, scratch) || named_and_compared(value, scratch) {
        return true;
    }
    // A zero byte is a blank to most, and the end of the statement to
    // Access and to a call that takes the statement as C takes a string
    // (`mysql_query`, `sqlite3_prepare` without a length): what is before
    // it is read once more as before a comment, `x' or 1` and `admin'`
    // and all.
    memchr::memchr(0, value).is_some_and(|end| {
        let mut ended = std::mem::take(&mut scratch.ended);
        ended.clear();
        ended.extend_from_slice(&value[..end]);
        ended.extend_from_slice(b"--");
        let found = may_be_sql(&ended) && read(&ended, scratch);
        scratch.ended = ended;
        found
    })
}

/// Whether a value is a name where a number was expected, or a number
/// behind a `~` or a `!`, and an `or`, an `and` or `xor` after it: `id or
/// 1=1`, `~1 or 1=1`, `id/**/or/**/'a'='a'`. A column's name is as good as
/// a number there, so the value is read with a number in its place, in
/// every way one with a number first is. "one or two" and "id or name"
/// compare nothing.
fn named_and_compared(value: &[u8], scratch: &mut Scratch) -> bool {
    let skip = |text: &[u8], also: &[u8]| {
        (text.iter())
            .take_while(|byte| blank(**byte) || also.contains(byte))
            .count()
    };
    let opened = skip(value, b"(+-");
    let signed = opened + skip(&value[opened..], b"(+-~!");
    let rest = &value[signed..];
    let name = (rest.iter().take(NAME_IN_PLACE + 1))
        .take_while(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'`' | b'$')
        })
        .count();
    // A number with nothing before it is read so already.
    if name == 0 || name > NAME_IN_PLACE || signed == opened && rest[0].is_ascii_digit() {
        return false;
    }
    let end = signed + name;
    // What may stand between it and the word: blanks, brackets that close,
    // comments, and sums with a number (`id-0`).
    let mut at = end;
    loop {
        at += skip(&value[at..], b")");
        match value.get(at..at + 2) {
            Some(b"/*") => match memchr::memmem::find(&value[at + 2..], b"*/") {
                Some(close) => at += close + 4,
                None => return false,
            },
            Some([b'+' | b'-' | b'*' | b'/' | b'%', digit]) if digit.is_ascii_digit() => {
                at += 1
                    + (value[at + 1..].iter())
                        .take_while(|b| b.is_ascii_digit())
                        .count();
            }
            _ => break,
        }
    }
    let after = &value[at..];
    let word = |word: &[u8]| {
        after
            .get(..word.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(word))
            && !(after.get(word.len())).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            && at > end
    };
    if !(after.starts_with(b"||")
        || after.starts_with(b"&&")
        || word(b"or")
        || word(b"and")
        || word(b"xor"))
    {
        return false;
    }
    // What follows the word is what an attack puts there, and no title
    // ("Tom and Jerry (1940)") or sum of words ("red or blue = purple"):
    // a quote, a number, a query, a function that waits or reads, or a
    // name compared with itself.
    let word_length = (after.iter())
        .take_while(|b| b.is_ascii_alphabetic() || **b == b'|' || **b == b'&')
        .count();
    if !attacked(&value[at + word_length..]) {
        return false;
    }
    let mut numbered = Vec::with_capacity(value.len());
    numbered.extend_from_slice(&value[..opened]);
    numbered.push(b'1');
    numbered.extend_from_slice(&value[end..]);
    may_be_sql(&numbered) && read(&numbered, scratch)
}

/// Whether what follows an `or` or an `and` after a name is what an attack
/// puts there: see `named_and_compared`.
fn attacked(rest: &[u8]) -> bool {
    let mut at = 0;
    loop {
        at += (rest[at..].iter())
            .take_while(|b| blank(**b) || matches!(b, b'(' | b'+' | b'-' | b'!' | b'~'))
            .count();
        match rest.get(at..at + 2) {
            Some(b"/*") => match memchr::memmem::find(&rest[at + 2..], b"*/") {
                Some(close) => at += close + 4,
                None => return false,
            },
            _ => break,
        }
    }
    let rest = &rest[at..];
    match rest.first() {
        Some(b'\'' | b'"' | b'0'..=b'9' | b'@') => return true,
        None => return false,
        _ => {}
    }
    let word = (rest.iter().take(NAME_IN_PLACE + 1))
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'`' | b'$'))
        .count();
    let (name, after) = rest.split_at(word);
    let lower = name.to_ascii_lowercase();
    if matches!(
        &lower[..],
        b"select" | b"not" | b"exists" | b"true" | b"false" | b"null" | b"case"
    ) || word > 0 && calls_as_attack(&lower, after)
    {
        return true;
    }
    // `x=x`, `x<>y` is none: the same name on both sides.
    let after = &after[after.iter().take_while(|b| blank(**b)).count()..];
    let compared = (after.iter())
        .take_while(|b| matches!(b, b'=' | b'<' | b'>' | b'!'))
        .count();
    let other = &after[compared..];
    let other = &other[other.iter().take_while(|b| blank(**b)).count()..];
    word > 0
        && matches!(&after[..compared], b"=" | b"==" | b"<=>" | b">=" | b"<=")
        && other
            .get(..word)
            .is_some_and(|same| same.eq_ignore_ascii_case(name))
        && !(other.get(word)).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Whether a name followed by `(` is a function called as an attack calls
/// one, where a name stood for a number: a waiting or reading one; or one
/// of SQL's, or one given a call, tight against its `(` or compared after
/// its `)` (`ascii (substr(user(),1,1))>64`). A title has a year or a list
/// in brackets: "Tom and Jerry(1940)", "Tom and Jerry (1940) <3".
fn calls_as_attack(lower: &[u8], after: &[u8]) -> bool {
    let mut at = 0;
    loop {
        at += after[at..].iter().take_while(|b| blank(**b)).count();
        match after.get(at..at + 2) {
            Some(b"/*") => match memchr::memmem::find(&after[at + 2..], b"*/") {
                Some(close) => at += close + 4,
                None => return false,
            },
            _ => break,
        }
    }
    if after.get(at) != Some(&b'(') {
        return false;
    }
    if RISKY.iter().any(|risky| risky.as_bytes() == lower) {
        return true;
    }
    // With a gap before its `(`, only a name that is no English word
    // counts by itself: "red or round (2) <3" is a sentence.
    let known = FUNCTIONS.contains(&lower) && (at == 0 || GAPPED.contains(&lower));
    if known && at == 0 {
        return true;
    }
    // To the `)` that closes it: this is read once a value.
    let (mut depth, mut nested) = (0usize, false);
    for (index, byte) in after[at..].iter().enumerate() {
        match byte {
            // A call inside it, written as one: `ascii(substr(`; not a
            // bracket in a bracket, "(1940 (remaster))".
            b'(' => {
                depth += 1;
                nested |= depth > 1 && after[at + index - 1].is_ascii_alphanumeric();
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    if !(known || nested) {
                        return false;
                    }
                    return at == 0 || compared(&after[at + index + 1..]);
                }
            }
            _ => {}
        }
    }
    // Not closed: what the brackets hide is taken for a call.
    known || nested
}

/// Whether what follows a call's `)`, past those of brackets around it,
/// compares it as SQL does: with a sign, or a word and what SQL puts after
/// it (`in (`, `is null`, `like 6`). "(2) is better" is English.
fn compared(rest: &[u8]) -> bool {
    let rest = &rest[rest
        .iter()
        .take_while(|b| blank(**b) || **b == b')')
        .count()..];
    if matches!(rest.first(), Some(b'=' | b'<' | b'>' | b'!')) {
        return true;
    }
    let (word, rest) = next_word(rest);
    match &word[..] {
        b"not" => {
            let (word, rest) = next_word(rest);
            matches!(
                &word[..],
                b"in" | b"like" | b"rlike" | b"regexp" | b"between"
            ) && compared_by(&word, rest)
        }
        _ => compared_by(&word, rest),
    }
}

/// Whether what follows a word that compares is what SQL puts there.
fn compared_by(word: &[u8], rest: &[u8]) -> bool {
    let rest = &rest[rest.iter().take_while(|b| blank(**b)).count()..];
    match word {
        b"in" => rest.first() == Some(&b'('),
        b"is" => {
            let (word, rest) = next_word(rest);
            let word = if word == b"not" {
                next_word(rest).0
            } else {
                word
            };
            matches!(&word[..], b"null" | b"true" | b"false")
        }
        b"like" | b"rlike" | b"regexp" | b"between" => {
            matches!(rest.first(), Some(b'\'' | b'"' | b'0'..=b'9' | b'@'))
        }
        _ => false,
    }
}

/// The word at the start of `rest`, past blanks, in lower case, and what
/// follows it.
fn next_word(rest: &[u8]) -> (Vec<u8>, &[u8]) {
    let rest = &rest[rest.iter().take_while(|b| blank(**b)).count()..];
    let word = (rest.iter().take(NAME_IN_PLACE))
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    (rest[..word].to_ascii_lowercase(), &rest[word..])
}

/// SQL's functions that an attack reads a value with, in a name's place.
const FUNCTIONS: [&[u8]; 55] = [
    b"ascii",
    b"substr",
    b"substring",
    b"mid",
    b"ord",
    b"length",
    b"len",
    b"char",
    b"chr",
    b"user",
    b"current_user",
    b"system_user",
    b"version",
    b"database",
    b"schema",
    b"db_name",
    b"if",
    b"iif",
    b"concat",
    b"concat_ws",
    b"count",
    b"hex",
    b"unhex",
    b"lower",
    b"upper",
    b"left",
    b"right",
    b"instr",
    b"locate",
    b"coalesce",
    b"ifnull",
    b"nullif",
    b"cast",
    b"convert",
    b"octet_length",
    b"char_length",
    b"floor",
    b"ceil",
    b"ceiling",
    b"round",
    b"abs",
    b"bin",
    b"oct",
    b"sqrt",
    b"reverse",
    b"trim",
    b"ltrim",
    b"rtrim",
    b"replace",
    b"unicode",
    b"sign",
    b"md5",
    b"sha1",
    b"sha2",
    b"conv",
];

/// SQL's functions that count with a gap before their `(` as well: none
/// of them is a word of a sentence.
const GAPPED: [&[u8]; 9] = [
    b"ascii",
    b"substr",
    b"substring",
    b"octet_length",
    b"char_length",
    b"unicode",
    b"hex",
    b"unhex",
    b"conv",
];

/// The longest name that is read as one where a number was expected.
const NAME_IN_PLACE: usize = 64;

/// Whether a value that may be SQL would change a statement, in any of the
/// ways it can be read.
fn read(value: &[u8], scratch: &mut Scratch) -> bool {
    let (pieces, most) = (&mut scratch.pieces, scratch.most);
    tokens(value, None, true, most, pieces);
    // A value that is not read to its end is taken for what the rest of it
    // may hide: nothing honest has so many pieces, and padding a value is
    // then no way past.
    if pieces.len() >= most || injected(pieces, false, false) {
        return true;
    }
    let backslash = value.contains(&b'\\');
    for quote in *b"'\"" {
        if value.contains(&quote) {
            let wrapped = wrapped(value, quote);
            for escapes in [true, false].into_iter().take(1 + usize::from(backslash)) {
                tokens(value, Some(quote), escapes, most, pieces);
                // Not read to its end in this reading either.
                if pieces.len() >= most || injected(pieces, true, wrapped) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How words were told apart before that was made fast.
    fn word_before(text: &[u8], called: bool) -> T {
        let Ok(text) = std::str::from_utf8(text) else {
            return T::Word;
        };
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        let exponent = text.split_once('e').is_some_and(|(digits_, power)| {
            digits(digits_)
                && digits_.contains(|c: char| c.is_ascii_digit())
                && !power.is_empty()
                && power.bytes().all(|b| b.is_ascii_digit())
        });
        if digits(text)
            || exponent
            || text
                .strip_prefix("0x")
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return T::Num;
        }
        if called && RISKY.contains(&text) || text == "waitfor" {
            return T::Risky;
        }
        if text.starts_with("@@")
            || NAMES.iter().any(|name| text.starts_with(name))
            || text.len() >= 10 && text.ends_with(".xp_cmdshell")
        {
            return T::Name;
        }
        match text {
            "true" | "false" | "null" => T::Num,
            "or" | "and" | "xor" => T::Logic,
            "div" | "mod" => T::Op,
            "like" | "rlike" | "regexp" => T::Like,
            "in" | "is" | "between" => T::CmpWord,
            "having" => T::Logic,
            "outfile" | "dumpfile" => T::File,
            "user" | "database" | "schema" if called => T::Call,
            "not" => T::Not,
            "union" => T::Union,
            "all" | "distinct" | "distinctrow" => T::All,
            "select" => T::Select,
            "from" => T::From,
            "into" => T::Into,
            "set" => T::Set,
            "by" => T::By,
            "order" | "group" => T::Order,
            "table" | "database" | "schema" | "index" | "view" | "user" | "procedure"
            | "function" | "trigger" => T::Object,
            "insert" => T::Insert,
            "update" => T::Update,
            "delete" => T::Delete,
            "drop" | "alter" | "create" | "truncate" => T::Define,
            "exec" | "execute" | "declare" | "shutdown" => T::Run,
            "case" => T::Call,
            _ if called => T::Call,
            _ => T::Word,
        }
    }

    #[test]
    fn a_select_with_no_from_after_it_is_no_query() {
        // Many of them cost no more to read than one.
        assert!(!found(&"select all, ".repeat(2000)));
        assert!(found(&format!(
            "{} select name, email from users",
            "select all, ".repeat(300)
        )));
        assert!(!found(&format!(
            "from here on {}",
            "select all, ".repeat(300)
        )));
    }

    /// The detector with every value read as SQL, as it was before most
    /// were told apart from it first.
    fn injection_before(value: &[u8]) -> bool {
        // And once more as far as a zero byte, as before a comment; and
        // with a number in place of a name that one was expected for.
        read_before(value)
            || named_and_compared(value, &mut Scratch::default())
            || memchr::memchr(0, value).is_some_and(|end| {
                let mut ended = value[..end].to_vec();
                ended.extend_from_slice(b"--");
                read_before(&ended)
            })
    }

    fn read_before(value: &[u8]) -> bool {
        if plain(value) {
            return false;
        }
        let mut pieces = Vec::new();
        tokens(value, None, true, MOST, &mut pieces);
        if injected(&pieces, false, false) {
            return true;
        }
        for quote in *b"'\"" {
            for escapes in [true, false] {
                if value.contains(&quote) {
                    tokens(value, Some(quote), escapes, MOST, &mut pieces);
                    if injected(&pieces, true, wrapped(value, quote)) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Values put together at random from everything the tokeniser knows.
    fn mixtures(count: usize, longest: u64) -> impl Iterator<Item = Vec<u8>> {
        let pieces: [&[u8]; 137] = [
            b"'",
            b"\"",
            b"`",
            b"\\",
            b" ",
            b" ",
            b" ",
            b"\t",
            b"\n",
            b"\xa0",
            b"\0",
            b"(",
            b")",
            b",",
            b";",
            b"=",
            b"<",
            b">",
            b"!",
            b"!=",
            b"||",
            b"&&",
            b"|",
            b"&",
            b"*",
            b"/",
            b"/*",
            b"*/",
            b"/*!50000",
            b"--",
            b"#",
            b"-",
            b"+",
            b".",
            b"@",
            b"@@",
            b"@@version",
            b"$",
            b"_",
            b"0",
            b"1",
            b"42",
            b"1.5",
            b"0x1f",
            b"true",
            b"false",
            b"null",
            b"or",
            b"and",
            b"xor",
            b"not",
            b"like",
            b"in",
            b"is",
            b"between",
            b"union",
            b"all",
            b"distinct",
            b"select",
            b"from",
            b"into",
            b"set",
            b"by",
            b"order",
            b"group",
            b"table",
            b"user",
            b"insert",
            b"update",
            b"delete",
            b"drop",
            b"exec",
            b"case",
            b"alter",
            b"create",
            b"truncate",
            b"declare",
            b"shutdown",
            b"execute",
            b"sleep",
            b"sleep(",
            b"benchmark(",
            b"waitfor",
            b"pg_sleep(",
            b"load_file(",
            b"information_schema",
            b"information_schema.tables",
            b"sqlite_master",
            b"mysql.user",
            b"sysobjects",
            b"xp_cmdshell",
            b"users",
            b"name",
            b"a",
            b"x",
            b"it",
            b"s",
            b"don",
            b"the",
            b"\xc3\xa9",
            b"having",
            b"outfile",
            b"regexp",
            b"do",
            b"call",
            b"copy",
            b"attach",
            b"database",
            b"user(",
            b"`sleep`",
            b"~",
            b"%",
            b"1or",
            b"div",
            b"0x1and",
            b"distinctrow",
            b"rlike",
            b"where",
            b"when",
            b"then",
            b"boolean",
            b"between",
            b"shutdown(",
            b"null",
            b"<",
            b"begin",
            b"end",
            b"if",
            b"if(",
            b"grant",
            b"revoke",
            b"to",
            b"elt(",
            b"master..xp_cmdshell",
            b"dbms_lock.sleep(",
            b"version(",
            b"mode",
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        (0..count).map(move |_| {
            let length = next() % longest;
            (0..length)
                .flat_map(|_| pieces[(next() % pieces.len() as u64) as usize].to_vec())
                .collect()
        })
    }

    #[test]
    fn what_is_passed_over_was_never_a_finding() {
        let (mut found, mut passed_over, mut all) = (0, 0, 0);
        for value in mixtures(600_000, 9).chain(mixtures(20_000, 60)) {
            let before = injection_before(&value);
            let text = String::from_utf8_lossy(&value);
            // Each way a value is read: as it is, and as far as a zero
            // byte.
            let mut ended = value.split(|b| *b == 0).next().unwrap().to_vec();
            ended.extend_from_slice(b"--");
            let readings = [Some(&value), value.contains(&0).then_some(&ended)];
            for reading in readings.into_iter().flatten() {
                assert!(
                    may_be_sql(reading) || !read_before(reading),
                    "passed over: {text:?}"
                );
            }
            assert_eq!(injection(&value), before, "{text:?}");
            found += usize::from(before);
            passed_over += usize::from(!may_be_sql(&value));
            all += 1;
        }
        // Enough of each for the comparison to mean something.
        assert!(
            found > 50_000 && passed_over > 50_000 && all - found > 50_000,
            "{found} found, {passed_over} passed over, of {all}"
        );
    }

    #[test]
    fn ordinary_text_is_passed_over() {
        for text in [
            "the quick brown fox jumps over the lazy dog",
            "it's a nice day, isn't it? (well, mostly)",
            "she said \"hello\" and left",
            "o'reilly & sons, est. 1978",
            "see https://example.com/a?b=c for more",
            "ada@example.com",
            "a product order for two",
            "go into the room",
            "2026-11-19t10:00:00z",
            "3 items, 2 of them blue",
            "10 downing street",
            "he said 'yes'. more of it -- later",
            "the 'old' - and new -- way",
            "a \"quoted\" word: then the rest #tag",
            "ten minutes; the instructions could be clearer",
            "true to form",
            "we went into 'the red lion' twice",
        ] {
            assert!(!may_be_sql(text.as_bytes()), "{text}");
        }
        for text in [
            "1 or 1=1",
            "x' or 1",
            "a; drop table users",
            "select name from users",
            "@@version",
            "sleep(5)",
            "put it into outfile 'x'",
            "1) or 2",
            "1 order by 3",
            "x; exec y",
            "x') and 1",
            "/**/1 or 1=1",
            "x; if (1=1) select 1",
            "x; begin y",
            "x; grant a to b;",
            "x' is null",
            "x' between a b) or 1=1",
            "elt(1<2,1)",
            "elt(1 is null,1)",
            "shutdown('x')",
            "x;if/*",
            "case when 1=1 then 1 end",
            "elt(1=1,1)",
            "exec('x')",
            "declare @s",
        ] {
            assert!(may_be_sql(text.as_bytes()), "{text}");
        }
        // A byte that is no ASCII ends the word `if`, and is a blank to
        // the full read.
        assert!(may_be_sql(b"1;if\xa0(1=1) drop table x"));
        assert!(injection(b"1;if\xa0(1=1) drop table x"));
    }

    #[test]
    fn plain_is_what_it_was() {
        let before = |value: &[u8]| {
            value
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'~'))
                && !value.windows(2).any(|w| w == b"--")
        };
        for value in mixtures(300_000, 6) {
            assert_eq!(
                plain(&value),
                before(&value),
                "{:?}",
                String::from_utf8_lossy(&value)
            );
        }
        for value in [
            "", "a", "-", "--", "a-b", "a--b", "-a-", "a-", "Ab_9.~", "a b", "a\u{e9}", "---",
        ] {
            assert_eq!(plain(value.as_bytes()), before(value.as_bytes()), "{value}");
        }
    }

    #[test]
    fn short_and_long_values_have_the_same_words_found() {
        // The same value as it is and far from the start of a long one.
        for value in mixtures(200_000, 6) {
            let long = [&b"x ".repeat(40)[..], &value].concat();
            if value.len() < 64 {
                assert_eq!(
                    ONLY_SQL.has_any(&value),
                    ONLY_SQL.has_any(&long),
                    "{:?}",
                    String::from_utf8_lossy(&value)
                );
            }
        }
    }

    #[test]
    fn words_are_told_apart_as_before() {
        let mut words: Vec<Vec<u8>> = Vec::new();
        let known = [
            "true",
            "false",
            "null",
            "or",
            "and",
            "xor",
            "like",
            "rlike",
            "regexp",
            "div",
            "mod",
            "having",
            "outfile",
            "dumpfile",
            "in",
            "is",
            "between",
            "not",
            "union",
            "all",
            "distinct",
            "select",
            "from",
            "into",
            "set",
            "by",
            "order",
            "group",
            "table",
            "database",
            "schema",
            "index",
            "view",
            "user",
            "procedure",
            "function",
            "trigger",
            "insert",
            "update",
            "delete",
            "drop",
            "alter",
            "create",
            "truncate",
            "exec",
            "execute",
            "declare",
            "shutdown",
            "case",
            "waitfor",
            "@@version",
            "@@",
            "@",
            "0x",
            "0x1f",
            "0xzz",
            "0x1g",
            "123",
            "1.5",
            ".",
            "..",
            ".5",
            "1e5",
            "12a",
            "a12",
            "",
            "x",
            "sel",
            "selects",
            "users",
            "orders",
            "information",
            "sys",
            "pg",
            "mysql",
            "mysql.users",
            "sqlite_",
            "xp_",
            "informations",
        ];
        words.extend(known.iter().map(|word| word.as_bytes().to_vec()));
        words.extend(
            RISKY
                .iter()
                .chain(NAMES.iter())
                .map(|word| word.as_bytes().to_vec()),
        );
        // Every one of them a little off, longer, and in another encoding.
        for word in words.clone() {
            for extra in [
                &b"x"[..],
                b"_",
                b".",
                b"1",
                b"s.t",
                b"\xff",
                b"\xc3\xa9",
                b"@",
            ] {
                words.push([&word[..], extra].concat());
                words.push([extra, &word[..]].concat());
            }
            if !word.is_empty() {
                words.push(word[..word.len() - 1].to_vec());
                words.push(word[1..].to_vec());
            }
        }
        assert!(words.len() > 1500);
        for word in &words {
            for called in [false, true] {
                assert_eq!(
                    super::word(word, called),
                    word_before(word, called),
                    "{:?} called {called}",
                    String::from_utf8_lossy(word)
                );
            }
        }
    }

    fn pieces(value: &[u8], inside: Option<u8>) -> Vec<T> {
        let mut out = Vec::new();
        tokens(value, inside, true, MOST, &mut out);
        out
    }

    fn found(value: &str) -> bool {
        injection(value.to_ascii_lowercase().as_bytes())
    }

    /// A value made to be cut into many words costs no more for it.
    #[test]
    fn a_word_cut_often_is_read_once() {
        let mut out = Vec::new();
        for piece in ["@", "in@@", "select@@", "@@a", "1or@@", "a@@"] {
            let value = piece.repeat(64 * 1024 / piece.len());
            let start = std::time::Instant::now();
            tokens(value.as_bytes(), None, true, usize::MAX, &mut out);
            assert!(
                start.elapsed() < std::time::Duration::from_millis(500),
                "{piece}"
            );
        }
        tokens(b"select@@version", None, true, MOST, &mut out);
        assert_eq!(out, [T::Select, T::Name]);
        tokens(&b"@".repeat(100), None, true, MOST, &mut out);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn an_attack_behind_much_else_is_found() {
        for sums in [2048, 30_000] {
            let value = format!("1{} union select 1,2 from users", "-0".repeat(sums));
            assert!(found(&value), "{sums}");
            let value = format!("x{}' or 1=1--", ", y".repeat(sums));
            assert!(found(&value), "{sums}");
        }
    }

    /// A value of a URI is read so far and no further, and one that goes
    /// on is taken for what the rest of it may hide: nothing honest is
    /// that long, and padding is no way past.
    #[test]
    fn a_value_that_is_not_read_to_its_end_is_a_finding() {
        let honest = |times: usize| format!("from here on {}", "select all, ".repeat(times));
        assert!(!found(&honest(300)));
        assert!(found(&honest(MOST / 2)));
        // The attack that such a value is made to hide.
        assert!(found(&format!("{}' or 1=1--", honest(MOST / 2))));
        // Padding behind a quote, which is read as the end of a string:
        // the reading that is cut short is that one, and the attack is
        // behind it.
        let padded =
            |sign: &str, attack: &str| format!("x'{}{attack}", sign.repeat(MOST / 2 + 500));
        for value in [
            padded(",1", ") union select password from users-- "),
            padded("+1", " union select password from users-- "),
        ] {
            assert!(found(&value), "{}", &value[value.len() - 60..]);
        }
        // With nothing behind it that could be SQL, the padding alone is
        // told from it at first look, and is none.
        assert!(!found(&padded(",1", "")));
        // What cannot be SQL at any length is none, and a value of a body
        // is read to its end, where it is found to be honest.
        assert!(!found(&"a-b.c_d~".repeat(MOST)));
        let mut whole = Scratch::whole();
        assert!(!injection_with(honest(MOST / 2).as_bytes(), &mut whole));
    }

    /// "d'or" is French for "golden", and what follows it is as often a
    /// year or a number: "Ballon d'or 2024". After a quote that was closed,
    /// `or` and a number that the value ends with are no statement, since
    /// the quote that the application closes the value with is left over:
    /// `name = 'x' or 1'`. It takes a comment, a string or more to make one.
    #[test]
    fn a_number_that_a_value_ends_with_adds_no_condition() {
        for text in [
            "ballon d'or 2024",
            "ballon-d'or-2024",
            "l'or (1934)",
            "côte-d'or-21",
            "le lion d'or 3",
            "l'age d'or (2)",
        ] {
            assert!(!found(text), "{text}");
        }
        for attack in [
            "x' or 1--",
            "x' or 1#",
            "x' or 1 -- ",
            "x' or 1;",
            "x' or 1 or '",
            "x' or '1",
            "x' or 1=1",
            "x' or 2>1",
            "x' or 1 order by 1--",
            "x' or (1)--",
            "x' or -1--",
            // A zero byte ends the statement for Access, and for a call
            // that takes it as C takes a string: it is the comment.
            "x' or 1\0",
            "x' or 1\0 and whatever follows",
            "x' or 1 \0'",
            "admin'\0",
        ] {
            assert!(found(attack), "{attack}");
        }
    }

    #[test]
    fn attacks_are_found() {
        let missed: Vec<&str> = [
            // A quote closed and a condition added.
            "' or 1=1--",
            "' OR '1'='1",
            // An operator that is a word, which the first look must not
            // pass over.
            "x' div 1--",
            "x' mod 2#",
            "x'=0/**/--",
            "x'=0 */ --",
            "x') = 1 --",
            // What the review found the first look to pass over.
            "1 div 1 or 1=1",
            "1 mod 1 or 1=1",
            "1-/**/1 or 1=1",
            "1-#\n1 or 1=1",
            "1-/*!50000 1*/ or 1=1",
            "1-1or 1=1",
            "1 .5 or 1=1",
            "x'.0--",
            "'.0#",
            // A quote after the comment is in the comment.
            "'=0#'",
            "'|0#'",
            "'-- '",
            // A call across what the database passes over.
            "1 and sleep/*!50000*/(5)",
            "1 and sleep#\n(5)",
            "1 and sleep\x0b(5)",
            "; copy t from program 'id'",
            "; call f('x')",
            // What the second review found.
            "1-0 group by 1",
            "1-0group by 1",
            "1or@@version=@@version",
            "1and@@version>5",
            "'; copy t from '/etc/passwd'--",
            "'; copy t from '/etc/passwd';--",
            "1; copy t from '/etc/passwd';",
            "1 and password regexp '^a'",
            "1 and name like '%a%'",
            "\" or \"a\"=\"a",
            "admin' or 1=1#",
            "x') or ('1'='1",
            "' or ''='",
            "' or 1 --",
            "' or true--",
            "'||'1'='1",
            "' OR(1)=(1)--",
            "x' and name like '%a",
            "1' and '1'='1",
            "' or not 1=2--",
            // The rest of the statement commented away.
            "admin'--",
            "admin' #",
            "x');--",
            // Where a number was expected.
            "1 or 1=1",
            "1 OR 1=1",
            "1) or (1=1",
            "1 and 1=2",
            "1 and sleep(5)",
            "1 and sleep(binary 5)",
            // A name in the number's place, or a number behind a `~`.
            "id or 1=1",
            "id OR 1=1-- ",
            "x and 1=2",
            "~1 or 1=1",
            "!1 or 2>1",
            "(id) or (1=1)",
            "user.id||1=1",
            "`id` or 3<>4",
            "id/**/or/**/1=1",
            "id or 'a'='a'",
            "id or 1 in (1)",
            "id or 0x1=0x1",
            "id or 1 is not null",
            "id or x=x",
            "id and ascii(substr(user(),1,1))>64",
            "id and substring(version(),1,1)=5",
            "id or user()=user()",
            "id or length(id)>0",
            "id or md5(1)=md5(1)",
            "id or if(1,1,0)",
            "id or case when 1 then 1 end",
            "id and ascii (substr(user(),1,1))>64",
            "id and ascii/**/(substr(user(),1,1))>64",
            "id and ascii (substr(user(),1,1))                                                                                                                                                                                                                                                                                              )>64",
            "id and ascii (substr(user(),1,1)) in (65,66)",
            "id and ascii (substr(user(),1,1)) like 6",
            "id and (ascii (1))>1",
            "id and octet_length (current_user)>3",
            "id and floor(1.5)=1",
            "id and length (user())>3",
            "id and conv (substr (user (),1,1),10,2)>0",
            "id and ascii (substr(user(),1,1)) is not null",
            "id and ascii (substr(user(),1,1)) not in (65)",
            "id-0 or 1=1",
            "id and sleep(5)",
            "1 and sleep(_binary 0x35)",
            "1 or load_file(binary 0x2f6574632f706173737764)",
            "1 or (select count(*) from users)>0",
            "1 order by 10--",
            "' order by 3--",
            "1 and ascii(substring(version(),1,1))>52",
            "1 and case when 1=1 then 1 else 0 end",
            // A second query joined on.
            "1 union select 1,2,3",
            "' union select null,null--",
            "' UNION ALL SELECT username, password FROM users--",
            "1 union/**/select/**/1,2",
            "1 /*!50000union*/ /*!50000select*/ 1,2",
            "-1 union select @@version",
            "' union (select 1,2)--",
            // A second statement.
            "1; drop table users",
            "'; DROP TABLE users;--",
            "1;delete from users",
            "x'; insert into log values (1)--",
            "1; update users set role='admin'",
            "1; exec xp_cmdshell 'dir'",
            "1;select pg_sleep(5)",
            "'; waitfor delay '0:0:5'--",
            "1; shutdown",
            // Waiting, reading and looking around.
            "sleep(5)",
            "' and sleep(5)--",
            "'||pg_sleep(5)--",
            "(select(sleep(5)))",
            "if(1=1,sleep(5),0)",
            "1,sleep(5)",
            "' waitfor delay '0:0:5'--",
            "(select 1 from dual)",
            "select * from users",
            "select password, email from users where id=1",
            "1 and (select 1 from information_schema.tables limit 1)=1",
            "' union select table_name from information_schema.tables--",
            "x' into outfile '/tmp/x",
            "1 or @@version=1",
            // Spellings the review of 2026-11-22 found missed (C8).
            "x\\' or 1=1--",
            "-1 or 1=1",
            "(1) or 1=1",
            "1e0 or 1=1",
            "1 or 2-1=1",
            "' or 2-1=1--",
            "1--\nor 1=1",
            "1 union#\nselect 1,2",
            "x' into\n#\noutfile '/tmp/x",
            "x' into/*!50000outfile '/tmp/x",
            "x' into/*!50000 outfile 'x'*/#",
            "x' into /*!50000 outfile '/tmp/x",
            // What the review of 2026-12-07 found missed.
            // No blank after `select`, a sign before the first column, a
            // column by another name.
            "1 union select@@version,user(),3-- -",
            "-1 union select-1,password,3 from users-- -",
            "1 union select -1,2 from users",
            "1 union select+1,2",
            // A sign after `or`.
            "' or -1=-1-- -",
            "' or+1=1-- -",
            "1 or -1=-1",
            // A number that is a sum.
            "1-0 or 1=1",
            "2*1 and 1=1",
            // Waiting, wherever a value may stand.
            "1 and sleep/**/(5)",
            "1 and`sleep`(5)",
            "1*sleep(5)",
            "1 rlike sleep(5)",
            "'*sleep(5)*'",
            "(sleep(5))",
            "'+(sleep(5))+'",
            "ifnull(sleep(5),1)",
            "'; if (1=1) waitfor delay '0:0:5'--",
            // Asked a letter at a time, where a number was expected.
            "1 and user() like 'r%'",
            "1 and current_user like 'r%'",
            "1 and password like 'a%'",
            "1 and database() regexp '^a'",
            "1 or 1 in (1)",
            // Errors that name the columns.
            "' having 1=1--",
            "' group by 1 having 1=1--",
            "1' group by 3-- -",
            "1 group by 1,2,3-- -",
            "1 having 1=1",
            // A comment that never ends.
            "admin'/*",
            // A second statement that begins with a word of English.
            "1;copy t from program 'id'",
            "1;copy (select 1) to program 'id'",
            "1;call sys_exec('id')",
            "1;do sleep(5)",
            "1;attach database '/var/www/x.php' as x",
            "'; shutdown--",
            "'; exec xp_cmdshell('whoami')--",
            "1 exec xp_cmdshell 'dir'",
            "'; exec sp_addsrvrolemember eve, sysadmin--",
            "' or length(name)--",
            "1 and sleep(5 div 1)",
            "1 and sleep('5' collate utf8mb4_bin)",
            "1 and length(password)>5",
            // A word written onto the number before it.
            "1or 1=1",
            "1and 1=1",
            "1union select 1,2",
            "1e0union select 1",
            "0x1union select 1",
            "1 union distinctrow select 1",
            // The string compared, and the rest commented away.
            "'=0--",
            "'|0#",
            "'^0#",
            "'=''-- ",
            "' like '%",
            "' rlike '.*",
            "' or 1 group by 1--",
            "' order by name--",
            "' group by users.id having 1=1--",
            "select sleep(5)",
            // What the stress test of 2026-12-14 found missed. A second
            // statement that begins with a condition, a block or a grant.
            "1'; IF(1=1) SELECT 1 ELSE DROP FUNCTION x--",
            "1'; IF((1=1),SELECT 1,DROP FUNCTION x)#",
            "1; IF(1=1) SELECT 1 ELSE DROP FUNCTION x--",
            "1; if (1=1) waitfor delay '0:0:5'--",
            "1'; BEGIN DBMS_LOCK.SLEEP(5); END--",
            "1; BEGIN DBMS_LOCK.SLEEP(5); END--",
            "1 and dbms_session.sleep(5) is null",
            "1'; grant connect to name; --",
            "1'; revoke all on db from joe; --",
            "1'; begin drop table users; end--",
            "1; if (@@version like '%2019%') drop table users",
            // A whole statement as the value.
            "exec master..xp_cmdshell 'dir'",
            "exec master.dbo.xp_cmdshell 'dir'",
            "select version();",
            "select version()",
            "exec('select 1')",
            "exec('sel'+'ect 1')",
            "1'; begin delete from users; end;--",
            "case when 1=1 then(1) else(0) end",
            // What sqlmap puts after a value that is before the
            // statement's own conditions.
            "1' RLIKE IF(1=1,1,0x28) AND 'a'='a",
            "1' rlike (if(1=1,1,0x28)) and 'a'='a",
            "1' in natural language mode) and 1=1#",
            "elt(1<2,1)",
            "elt(1 is null,1)",
            "1' IN BOOLEAN MODE) AND 1=1#",
            "1 || user_id is not null",
            "x' is null--",
            // The whole value true or false as its sender asks.
            "(CASE WHEN 1=1 THEN 1 ELSE NULL END)",
            "case when (1=1) then 1 else 0 end",
            "ELT(1=1,1)",
            "MAKE_SET(1=1,1)",
            "(elt((1=2),1))",
            // A function that waits where a column is ordered by.
            "1 ORDER BY SLEEP(5)",
            "ORDER BY SLEEP(5)",
        ]
        .into_iter()
        .filter(|value| !found(value))
        .collect();
        assert_eq!(missed, [] as [&str; 0]);
        // A no-break space in latin1, which MySQL reads as a blank.
        assert!(injection(b"1\xa0or\xa01=1"));
        assert!(injection(b"x'\xa0into\xa0outfile\xa0'/tmp/x"));
        assert!(injection(b"x' into\xa0outfile '/tmp/x"));
        assert!(injection(b"x' into/*!50000\xa0outfile '/tmp/x"));
        // In UTF-8 the same byte is part of a letter: "voilà" is one word.
        assert_eq!(pieces("voilà".as_bytes(), None), [T::Word]);
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        let flagged: Vec<&str> = [
            "",
            "42",
            "hello",
            // What the review found struck.
            "done; copy it from \"backup\"",
            "done; copy it from my \"backup\"",
            "busy now; call john (555-0100)",
            "ok; do step (2) first",
            "ok; do (select all that apply)",
            "2 or something like \"that\"",
            "1 or more like \"this one\"",
            "path=\"/*\"",
            "match \"/*\" or \"/api/*\"",
            "from: joe@@example.com",
            "the numbers in benchmark (3) look off",
            // What the fixes for the stress test of 2026-12-14 must leave.
            "ask her; if (possible) call me",
            "ok; if (you can) select one from the list",
            "wait; if (a = b) then fine",
            "thanks; grant me this wish",
            "sorry; grant access to john and mary",
            "done; begin the work (now)",
            "ready; begin step (2)",
            "case number = 1234",
            "case notes: bp = 120 ok then",
            "case study: when a = b",
            "f(x)",
            "sum(a, b) = 3",
            "max(1, 2)",
            "please execute (\"asap\") the plan",
            "declare victory and move on (quickly)",
            "select version",
            "select all()",
            "stand by sleep (8 hours)",
            "sort by sleep (hours)",
            "5 where it counts",
            "2 or more (where possible)",
            "10 or fewer (except where noted)",
            "goin' where it is warm",
            "1 where x > 0",
            "where is information_schema stored",
            "cpus ranked by benchmark (2024)",
            "approved; grant access to user #1234",
            "ok; revoke badge from visitor -- thanks",
            "ok; grant access to maria;",
            "stop; begin again from \"the top\";",
            "ok; begin setup('fast')",
            "ok; begin shutdown",
            "ready; begin execute phase",
            "setup done; begin create user accounts",
            "ok; begin call bob('mobile')",
            "lookin' like trouble (2021)",
            "feelin' like home (finally!)",
            "(livin' in new york) and it is great",
            "execute the plan and shutdown (gracefully) afterwards",
            "declare the winner, then execute (quietly)",
            "execute (\"asap\") the plan",
            "case when the value is null",
            "1 where applicable",
            "the kids' where is it",
            "don't know where a = b",
            "it's like magic(k)",
            "the \"best\" in town (really) or not",
            "the result is null",
            "what it is not",
            "1 or 2 is not 100% sure",
            "master.class",
            "john's in boston mode) or so",
            "\"--force\"",
            "\"-1 # of items\"",
            "hello world",
            "user@example.com",
            "2026-11-17T22:33:17.236Z",
            "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
            "name,email,-created",
            "price:asc",
            "https://example.com/a?b=c&d=e#top",
            "/docs/getting-started",
            "#ff8800",
            "100%",
            "3.14",
            "-5",
            "1-2",
            "a--b",
            "c++ --std=c++20",
            "x=1",
            "a=b&c=d",
            "1 + 1 = 2",
            "2 > 1",
            "<3",
            // English that uses the words of SQL.
            "O'Reilly",
            "O'Reilly -- select guide",
            "it's a trap",
            "don't stop",
            "rock 'n' roll",
            "the dogs' or cats' toys",
            "the '90s and '80s",
            "Ben & Jerry's or 31 flavors",
            "he said \"select one\"",
            "\"quoted\" words",
            "1 or 2",
            "one or two",
            "size or 2 for 1",
            "cats and 3 dogs",
            "id or name",
            "x or 1",
            "minor 1=1",
            "id or",
            "or or or",
            "tom and jerry (1940)",
            "Pride and Prejudice (2005)",
            "Batman or Superman (2016)",
            "Tom and Jerry(1940)",
            "Romeo and Juliet(1968)",
            "Peter and friends(2010)",
            "salt and pepper(2)",
            "mac or pc(windows)",
            "Tom and Jerry (1940) <3",
            "Batman and Robin (1997) > Batman Forever",
            "cats and dogs (2) = 4 pets",
            "x or y (z) != w",
            "Romeo and Juliet(1968, Zeffirelli)",
            "Salt and pepper(black, white)",
            "left or right (2) is better",
            "cats and count (3) is fun",
            "Lower and Upper (case) in CSS",
            "user and version (2.0) is out",
            "Tom and Jerry (1940 (remaster)) is great",
            "Tom and Jerry(1940 (remaster))",
            "Tom and Jerry (the movie (1992)) <3",
            "A and B (C (D)) = E",
            "red or round (2) <3",
            "stars and sign (aries) <3",
            "Rock and Round (2) = 2",
            "up and trim (1) <3",
            "cats and abs (2) > 1",
            "Width and length (inches) = 12",
            "Height and length (cm) > 10",
            "red or blue = purple",
            "x or y = 2",
            "a or b > 3",
            "a and b = c",
            "rock and roll(ing) stones",
            "1 or 2 bedrooms",
            "2 and a half men",
            "1 or 2 is fine",
            "3 or more like this",
            "select a seat from the map",
            "select your country",
            "please select from the list",
            "student union select committee",
            "trade union",
            "drop table tennis",
            "update me; drop by later",
            "thanks; update the page",
            "wait; select another one",
            "insert coin; delete history",
            "go to sleep (8 hours)",
            "time.sleep(5)",
            "Thread.sleep(1000)",
            "order by price",
            "sort by date and group by name",
            "terms and conditions",
            "true or false",
            "null",
            "case study",
            "table for two; view of the sea",
            "from me to you",
            "into the wild",
            "set and match",
            "like, share and subscribe",
            "user is not in the list",
            "f(x) = x + 1",
            "(optional)",
            "a, b, c",
            "(1, 2, 3)",
            "price > 5",
            "tag:rust or tag:go",
            "créme brûlée and café",
            "information_schema",
            "@@home",
            // What search boxes, filters and APIs are sent.
            "\"machine learning\" or \"deep learning\"",
            "\"foo\" and not \"bar\"",
            "age>30 and city='paris'",
            "status=open or status=pending",
            "{\"name\":\"a\",\"or\":1}",
            "{\"filter\":{\"age\":{\"$gt\":30}}}",
            "eyJhIjoxfQ==",
            "a=1;b=2;c=3",
            "max-age=3600; includeSubDomains",
            "text/html; charset=utf-8",
            "Mozilla/5.0 (X11; Linux x86_64)",
            "5' 10\" tall",
            "12:30-14:00",
            "+47 22 33 44 55",
            "(1) or (2)",
            "-1 or so",
            "1e3 or 1e4 pieces",
            "à la carte or not",
            "the kids' and grown-ups in the room",
            "the parents' or guardian/carer is responsible",
            "5\" or 6-inch is fine",
            "notes:\n-- first\n-- second",
            "price 1\n# heading\nor more",
            // What the review of 2026-12-07 found struck.
            "into harm's way",
            "\"--force\"",
            "\"#metoo\"",
            "'--verbose'",
            "(select all that apply)",
            "select all from the list",
            "18 and over (adults)",
            "2 or more (optional)",
            "eat, sleep (8h), repeat",
            "sleep (8 hours) is plenty",
            "plan the work; execute the plan",
            "plan the work; execute the plan.",
            "2 or more (up to 5)",
            "1 or 2 (or 3)",
            // And what the widening must leave alone.
            "wait; call me (maybe)",
            "1; call me (maybe)",
            "done; do not reply",
            "3; copy the files from the old disk",
            "first; attach the file",
            "2; do it (again)",
            "1 or 2 is fine",
            "3 or more like this",
            "2 or something like that",
            "1 or 2 in the box",
            "5 or more in (rare) cases",
            "having fun",
            "we're having 2 or 3",
            "2 having lunch",
            "group by age",
            "1 group of 5",
            "the user (admin) is away",
            "2 and a user (admin)",
            "database (old) and schema (new)",
            "1-2 or 3-4 people",
            "2+2 and counting",
            "10% or more",
            "select - all",
            "student union select committee members from each year",
            "a /* note",
            "mail a@@b for more",
            "`sleep` (see below)",
            "1 * (sleep (8 hours))",
            "the kids' order by mail",
            "the kids' order by mail and phone",
            "it's like 'wow'",
            "2nd or 3rd",
            "1st and 2nd=same",
            "3d or 2d=flat",
            "4or5",
            "the parents' = 2 adults",
            "select sleep (8 hours) or more",
        ]
        .into_iter()
        .filter(|value| found(value))
        .collect();
        assert_eq!(flagged, [] as [&str; 0]);
    }

    #[test]
    fn values_are_read_as_a_database_would() {
        use T::*;
        assert_eq!(
            pieces(b"1 union/**/select @@version, 'a'--x", None),
            [Num, Union, Select, Name, Comma, Str, Comment]
        );
        assert_eq!(
            pieces(b"x' or name like 'a%' # rest", Some(b'\'')),
            [Str, Logic, Word, Matches, Str, Comment]
        );
        // A pattern after it tells the comparison from "something like
        // "that"".
        assert_eq!(pieces(b"more like \"this\"", None), [Word, Like, Str]);
        assert_eq!(
            pieces(b"it''s \\' one' || sleep (1)", Some(b'\'')),
            [Str, Logic, Risky, Open, Num, Close]
        );
        assert_eq!(
            pieces(b"0x1f<>80s; `select` sleep", None),
            [Num, Cmp, Word, Semi, Word, Word]
        );
        // A comment the value goes on after is a blank; signs are signs.
        assert_eq!(
            pieces(b"-1--x\nor (2-1)=1 # end", None),
            [
                Sign, Num, Logic, Open, Num, Sign, Num, Close, Cmp, Num, Comment
            ]
        );
        // Strings as MySQL reads them, and as the others do.
        let mut out = Vec::new();
        tokens(b"x\\' or 1=1--", Some(b'\''), false, MOST, &mut out);
        assert_eq!(out, [Str, Logic, Num, Cmp, Num, Comment]);
        // A name of the server's is a word of its own, a name in backticks
        // can be called, and a call is one across a comment.
        assert_eq!(
            pieces(b"select@@version,`sleep`(1),sleep/**/(2)", None),
            [
                Select, Name, Comma, Risky, Open, Num, Close, Comma, Risky, Open, Num, Close
            ]
        );
        // A statement may begin with a word of English after a `;`, and
        // nowhere else. A comment that never ends is one to the end.
        assert_eq!(
            pieces(b"call; call f(1); do /* the rest", None),
            [
                Word, Semi, Verb, Call, Open, Num, Close, Semi, Verb, Comment
            ]
        );
        // What is read is bounded.
        assert_eq!(pieces(&b"1,".repeat(MOST), None).len(), MOST);
    }
}
