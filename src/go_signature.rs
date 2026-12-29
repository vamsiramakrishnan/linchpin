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

/// The signature with `any` wherever it says `interface{}`, which is the same type. A constant is
/// left alone, because its value can be a text with those words.
pub(crate) fn with_any(signature: &str) -> Option<String> {
    let old = ["interface{}", "interface {}"];
    let has_old = old.iter().any(|name| signature.contains(name));
    (has_old && !signature.starts_with("const "))
        .then(|| signature.replace(old[0], "any").replace(old[1], "any"))
}

/// What a function or a method takes and gives. The names of its parameters are left out, because
/// they make no difference to a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Function<'a> {
    /// All that comes before the parameters, such as `func (*File).Read`.
    pub head: &'a str,
    /// `[T any]`, or nothing.
    pub generics: &'a str,
    pub takes: Vec<&'a str>,
    pub gives: Vec<&'a str>,
}

impl<'a> Function<'a> {
    /// Reads `func (*File).Read(p []byte) (n int, err error)`. None if this is not a function.
    pub fn read(signature: &'a str) -> Option<Self> {
        let mut rest = signature.strip_prefix("func")?;
        // `(*File).` comes before the name of a method.
        if let Some((_, method)) = rest.strip_prefix(" (").and_then(|r| r.split_once(").")) {
            rest = method;
        }
        let start = outside(rest, |c| c == '(')?;
        let name = &rest[..start];
        let generics = name.find('[').map_or("", |at| &name[at..]);
        let end = start + 1 + outside(&rest[start + 1..], |c| c == ')')?;
        let gives = rest[end + 1..].trim();
        let gives = match gives.strip_prefix('(') {
            Some(list) => {
                let end = outside(list, |c| c == ')')?;
                list[end + 1..].is_empty().then_some(())?;
                types(&list[..end])?
            }
            None if gives.is_empty() => Vec::new(),
            None => vec![gives],
        };
        let takes = types(&rest[start + 1..end])?;
        Some(Self {
            head: &signature[..signature.len() - rest.len() + start],
            generics,
            takes,
            gives,
        })
    }

    /// The type of what a last parameter such as `...int` takes any number of.
    pub fn any_number_of(&self) -> Option<&'a str> {
        self.takes.last()?.strip_prefix("...")
    }

    /// The type of the parameter that gets the argument at this place, counted from 0.
    pub fn takes_at(&self, at: usize) -> Option<&'a str> {
        let last = self.takes.len().checked_sub(1)?;
        match self.any_number_of() {
            Some(each) if at >= last => Some(each),
            _ => self.takes.get(at).copied(),
        }
    }
}

/// The types in a list of parameters: `int` and `...string` for `a int, b ...string`, or for the
/// same list without names.
fn types(list: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut rest = Some(list.trim()).filter(|list| !list.is_empty());
    while let Some(list) = rest {
        let end = outside(list, |c| c == ',').unwrap_or(list.len());
        let (part, after) = list.split_at(end);
        parts.push(part.trim());
        rest = after.strip_prefix(',');
    }
    // Either all have a name, or none.
    fn named(part: &str) -> Option<&str> {
        let (first, ty) = part.split_once(' ')?;
        let is_name = first.chars().all(|c| c.is_alphanumeric() || c == '_');
        let is_type = matches!(first, "chan" | "func" | "interface" | "struct");
        (is_name && !is_type).then_some(ty.trim())
    }
    if parts.iter().all(|part| named(part).is_none()) {
        return Some(parts);
    }
    // In `a, b int`, `a` has the type of `b`.
    let mut types = Vec::new();
    let mut last = None;
    for part in parts.into_iter().rev() {
        last = named(part).or(last);
        types.push(last?);
    }
    types.reverse();
    Some(types)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Read<'a> = (Vec<(&'a str, &'a str)>, Vec<&'a str>);

    fn read(signature: &str) -> Option<Read<'_>> {
        body(signature).map(|b| (b.own.into_iter().collect(), b.includes))
    }

    #[test]
    fn an_empty_interface_is_called_any() {
        let text = |signature| with_any(signature).unwrap_or_default();
        assert_eq!(
            text("func F(v interface{}) interface {}"),
            "func F(v any) any"
        );
        assert_eq!(text("func F(v any)"), "");
        assert_eq!(text("type A interface{ Close() }"), "");
        assert_eq!(text("const A = \"interface{}\""), "");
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
    fn it_reads_what_a_function_takes_and_gives() {
        let read = |text: &'static str| Function::read(text).map(|f| (f.takes, f.gives));
        for (text, takes, gives) in [
            ("func New()", vec![], vec![]),
            ("func New() *log.Logger", vec![], vec!["*log.Logger"]),
            (
                "func Each(f func(x interface{ M() }) (a, b int)) error",
                vec!["func(x interface{ M() }) (a, b int)"],
                vec!["error"],
            ),
            (
                "func A(a, b int, c string)",
                vec!["int", "int", "string"],
                vec![],
            ),
            (
                "func A(int, chan int) func(a int) error",
                vec!["int", "chan int"],
                vec!["func(a int) error"],
            ),
            (
                "func A(f func(a, b int) (c, d int), m map[string]int, _ ...T) (n int, err error)",
                vec!["func(a, b int) (c, d int)", "map[string]int", "...T"],
                vec!["int", "error"],
            ),
            (
                "func (*List[T]).Map(f func(T) T) (T, bool)",
                vec!["func(T) T"],
                vec!["T", "bool"],
            ),
            (
                "func A(c <-chan struct{ a int }, struct_ struct{})",
                vec!["<-chan struct{ a int }", "struct{}"],
                vec![],
            ),
        ] {
            assert_eq!(read(text), Some((takes, gives)), "{text}");
        }
        for text in [
            "var New func()",
            "type New func()",
            "func New",
            "func New(a int",
            "func A() (int) x",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
        assert_eq!(
            Function::read("func Map[K, V any](m map[K]V)")
                .unwrap()
                .generics,
            "[K, V any]"
        );
        assert_eq!(
            Function::read("func (*List[T]).Get() T").unwrap().generics,
            ""
        );
    }

    #[test]
    fn the_last_parameter_can_take_any_number() {
        let f = Function::read("func A(a int, b ...string)").unwrap();
        assert_eq!(f.any_number_of(), Some("string"));
        let types = [0, 1, 2].map(|at| f.takes_at(at));
        assert_eq!(types, [Some("int"), Some("string"), Some("string")]);
        let f = Function::read("func A(a int)").unwrap();
        assert_eq!(
            (f.any_number_of(), f.takes_at(0), f.takes_at(1)),
            (None, Some("int"), None)
        );
        assert_eq!(Function::read("func A()").unwrap().takes_at(0), None);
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
}
