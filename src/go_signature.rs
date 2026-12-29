//! Reads the Go signatures that `scip-go` writes into a map.

use std::collections::BTreeMap;

/// What the body of a struct or an interface says.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Body<'a> {
    /// Its own fields with their types, or its own methods with what they take and give.
    pub own: BTreeMap<&'a str, &'a str>,
    /// The types it includes, such as `*Base` or `log.Config`. Their members are its members too.
    pub includes: Vec<&'a str>,
}

/// The body in `type File struct {…}` or `type Reader interface {…}`, which can be on one line or
/// on several. None if the signature has none, or if a part of it is not understood.
pub(crate) fn body(signature: &str) -> Option<Body<'_>> {
    let named = signature.strip_prefix("type ")?.trim_start();
    // The name can have parameters, as in `List[T any]`.
    let end = outside(named, |c| c == ' ')?;
    let ty = named[end..].trim_start();
    let ty = ty.strip_prefix("struct");
    let ty = ty.or_else(|| named[end..].trim_start().strip_prefix("interface"))?;
    let mut rest = ty.trim_start().strip_prefix('{')?;
    let mut body = Body::default();
    loop {
        let end = outside(rest, |c| matches!(c, ';' | '\n' | '}'))?;
        // The text after a type, in quotes, is only read while the program runs.
        let member = rest[..end].split(['"', '`']).next().unwrap_or("").trim();
        body.add(member)?;
        let after = &rest[end..];
        if let Some(after) = after.strip_prefix('}') {
            return after.trim().is_empty().then_some(body);
        }
        rest = after.strip_prefix([';', '\n'])?;
    }
}

impl<'a> Body<'a> {
    fn add(&mut self, member: &'a str) -> Option<()> {
        let end = member.find(|c: char| !(c.is_alphanumeric() || c == '_'));
        let (name, rest) = member.split_at(end.unwrap_or(member.len()));
        match rest.chars().next() {
            _ if member.is_empty() => {}
            // A field has a type after its name, and a method has parameters.
            Some(' ' | '(') if !name.is_empty() => {
                self.own.insert(name, rest.trim_start());
            }
            Some(',') => return None,
            _ => self.includes.push(member),
        }
        Some(())
    }
}

/// Where the first character is that `stops`, outside brackets and quotes.
fn outside(text: &str, stops: impl Fn(char) -> bool) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote = None;
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match quote {
            Some('"') if c == '\\' => drop(chars.next()),
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if depth == 0 && stops(c) => return Some(at),
            None => match c {
                '"' | '`' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.checked_sub(1)?,
                _ => {}
            },
        }
    }
    None
}

/// `Base` for the included type `*log.Base[int]`, and `log`, if it has one.
pub(crate) fn included_name(ty: &str) -> (Option<&str>, &str) {
    let ty = ty.trim_start_matches('*');
    let ty = ty.split('[').next().unwrap_or(ty);
    match ty.rsplit_once('.') {
        Some((package, name)) => (Some(package), name),
        None => (None, ty),
    }
}

/// Whether `type Name …` is followed by a type that can't have methods or fields of its own, so
/// that `Name` has only the methods that are declared for it. `type Name int` is one, and
/// `type Name Other` may not be.
pub(crate) fn is_plain(signature: &str) -> bool {
    const BASIC: &[&str] = &[
        "bool",
        "string",
        "int",
        "int8",
        "int16",
        "int32",
        "int64",
        "uint",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "uintptr",
        "byte",
        "rune",
        "float32",
        "float64",
        "complex64",
        "complex128",
    ];
    let mut words = signature.split_whitespace();
    if words.next() != Some("type") || words.next().is_none_or(|name| name.contains('[')) {
        return false;
    }
    let Some(first) = words.next() else {
        return false;
    };
    BASIC.contains(&first)
        || ["[", "map[", "func(", "chan", "<-chan"]
            .iter()
            .any(|start| first.starts_with(start))
}

/// What a function gives back: `(int, error)` for `func Read(p []byte) (int, error)`. None if this
/// is not a function.
pub(crate) fn results(signature: &str) -> Option<&str> {
    let mut rest = signature.strip_prefix("func")?;
    // `(*File).` comes before the name of a method.
    if let Some((_, method)) = rest.strip_prefix(" (").and_then(|r| r.split_once(").")) {
        rest = method;
    }
    let start = outside(rest, |c| c == '(')?;
    let end = outside(&rest[start + 1..], |c| c == ')')?;
    Some(rest[start + end + 2..].trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    type Read<'a> = (Vec<(&'a str, &'a str)>, Vec<&'a str>);

    fn read(signature: &str) -> Option<Read<'_>> {
        body(signature).map(|b| (b.own.into_iter().collect(), b.includes))
    }

    #[test]
    fn it_tells_fields_and_methods_from_included_types() {
        let text = "type File struct {\n    Base\n    *log.Other \"yaml:\\\",inline;}\\\"\"\n    \
                    List[int, string]\n    Name string \"json:\\\"name\\\"\"\n    \
                    now  func() time.Time\n    in struct {\n        Deep int\n    }\n}";
        let own = vec![
            ("Name", "string"),
            ("in", "struct {\n        Deep int\n    }"),
            ("now", "func() time.Time"),
        ];
        let includes = vec!["Base", "*log.Other", "List[int, string]"];
        assert_eq!(read(text), Some((own, includes)));
        let text = "type Reader interface {\n    Read(p []byte) (int, error)\n    io.Closer\n    \
                    ~int | string\n}";
        let own = vec![("Read", "(p []byte) (int, error)")];
        assert_eq!(read(text), Some((own, vec!["io.Closer", "~int | string"])));
    }

    #[test]
    fn a_body_can_be_on_one_line() {
        let one = |own, includes| Some((own, includes));
        for (text, expected) in [
            ("type A struct{}", one(vec![], vec![])),
            ("type A interface {\n}", one(vec![], vec![])),
            ("type URL struct{ *url.URL }", one(vec![], vec!["*url.URL"])),
            ("type A struct{ next T }", one(vec![("next", "T")], vec![])),
            (
                "type A[K, V any] struct{ k K }",
                one(vec![("k", "K")], vec![]),
            ),
            (
                "type A struct{B \"yaml:\\\",inline\\\"\"; c struct{d int; e int}; f []F `x;}`}",
                one(vec![("c", "struct{d int; e int}"), ("f", "[]F")], vec!["B"]),
            ),
            ("type A interface{ (int) }", one(vec![], vec!["(int)"])),
            (
                "type A interface{ Close() error }",
                one(vec![("Close", "() error")], vec![]),
            ),
        ] {
            assert_eq!(read(text), expected, "{text}");
        }
    }

    #[test]
    fn it_does_not_guess_what_a_body_says() {
        for text in [
            "type A int",
            "type A map[string]struct{ B int }",
            "type A chan struct{ B int }",
            "var A struct{ B int }",
            "type A struct",
            "type A struct {\n    Name string",
            "type A struct {\n    X, Y int\n}",
            "type A struct {\n    } \n    X int\n}",
            "type A struct {\n    in struct {\n}",
            "type A struct{ B \"never ends }",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
    }

    #[test]
    fn an_included_type_has_the_name_of_its_last_part() {
        assert_eq!(included_name("Base"), (None, "Base"));
        assert_eq!(included_name("*log.Base"), (Some("log"), "Base"));
        assert_eq!(included_name("log.Base[a.B]"), (Some("log"), "Base"));
    }

    #[test]
    fn only_types_that_bring_no_members_are_plain() {
        for text in [
            "type A int64",
            "type A []*Alert",
            "type A [4]int",
            "type A map[Name]Value",
            "type A func(b B) error",
            "type A chan int",
            "type A <-chan int",
        ] {
            assert!(is_plain(text), "{text}");
        }
        for text in [
            "type A other.B",
            "type A B",
            "type A struct {\n}",
            "type A[T any] int",
            "type A",
            "func A() int",
            "",
        ] {
            assert!(!is_plain(text), "{text}");
        }
    }

    #[test]
    fn it_finds_what_a_function_gives_back() {
        for (text, expected) in [
            ("func New()", ""),
            ("func New(level int) *Logger", "*Logger"),
            (
                "func (*File).Read(p []byte, f func(int) error) (int, error)",
                "(int, error)",
            ),
            ("func (File).Close() error", "error"),
            ("func Map[K comparable, V any](m map[K]V) []K", "[]K"),
            (
                "func Each(f func(x interface{ M() }) (a, b int)) error",
                "error",
            ),
        ] {
            assert_eq!(results(text), Some(expected), "{text}");
        }
        for text in ["var X int", "func New(", "func New)", ""] {
            assert_eq!(results(text), None, "{text}");
        }
    }
}
