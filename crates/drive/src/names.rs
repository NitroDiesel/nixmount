//! Linux names as Windows sees them.
//!
//! Every Linux name has exactly one Windows spelling, and only that spelling
//! leads back to it, so two entries can never share a Windows name. A byte that
//! Windows cannot show in its place becomes the private character U+F000 plus
//! its value: characters Windows forbids, control characters, a trailing dot
//! or space, the first letter of a reserved device name and bytes that are not
//! valid UTF-8. Native characters in U+F000 to U+F0FF are escaped the same way.

const ESCAPE: u32 = 0xf000;

fn escape(byte: u8) -> u16 {
    ESCAPE as u16 + u16::from(byte)
}

pub fn to_windows(name: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(name.len());
    for chunk in name.utf8_chunks() {
        for c in chunk.valid().chars() {
            let mut buf = [0; 4];
            match c {
                '\0'..='\x1f' | '"' | '*' | ':' | '<' | '>' | '?' | '\\' | '|' => {
                    out.push(escape(c as u8))
                }
                '\u{f000}'..='\u{f0ff}' => {
                    out.extend(c.encode_utf8(&mut buf).bytes().map(escape));
                }
                _ => out.extend_from_slice(c.encode_utf16(&mut [0; 2])),
            }
        }
        out.extend(chunk.invalid().iter().copied().map(escape));
    }
    if let Some(last) = out.last_mut() {
        if matches!(*last, 0x20 | 0x2e) {
            *last = escape(*last as u8);
        }
    }
    if reserved(&out) {
        out[0] = escape(out[0] as u8);
    }
    out
}

/// None for a name Windows applications cannot have received from a listing
/// and which therefore must not create or open anything.
pub fn from_windows(name: &[u16]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len());
    for c in char::decode_utf16(name.iter().copied()) {
        let c = c.ok()?;
        match u32::from(c).checked_sub(ESCAPE) {
            Some(byte @ 0..=0xff) => out.push(byte as u8),
            _ => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    let usable = !out.is_empty() && !out.contains(&0) && !out.contains(&b'/');
    (usable && !matches!(out[..], [b'.'] | [b'.', b'.']) && to_windows(&out) == name).then_some(out)
}

/// Device names keep their meaning before an extension or trailing spaces.
fn reserved(name: &[u16]) -> bool {
    let stem = name.split(|&c| c == 0x2e).next().unwrap_or_default();
    let end = stem.iter().rposition(|&c| c != 0x20).map_or(0, |i| i + 1);
    let stem = String::from_utf16_lossy(&stem[..end]).to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => {
            let mut rest = match stem.get(..3) {
                Some("COM" | "LPT") => stem[3..].chars(),
                _ => return false,
            };
            matches!(rest.next(), Some('0'..='9' | '¹' | '²' | '³')) && rest.next().is_none()
        }
    }
}

/// Uppercases the pairs that map to each other one to one. One-way mappings,
/// such as dotless i, stay distinct, as they do on Windows volumes.
fn upper(unit: u16) -> u16 {
    let single = |mut it: Box<dyn Iterator<Item = char>>| match (it.next(), it.next()) {
        (Some(c), None) => u16::try_from(u32::from(c)).ok(),
        _ => None,
    };
    if unit < 0x80 {
        return u16::from((unit as u8).to_ascii_uppercase());
    }
    let mapped = char::from_u32(unit.into()).and_then(|c| {
        let up = single(Box::new(c.to_uppercase()))?;
        let back = single(Box::new(char::from_u32(up.into())?.to_lowercase()))?;
        (back == unit).then_some(up)
    });
    mapped.unwrap_or(unit)
}

/// Names that Windows treats as equal have the same key.
pub fn fold(name: &[u16]) -> Vec<u16> {
    name.iter().copied().map(upper).collect()
}

const STAR: u16 = b'*' as u16;
const QUESTION: u16 = b'?' as u16;
const DOS_STAR: u16 = b'<' as u16;
const DOS_QUESTION: u16 = b'>' as u16;
const DOS_DOT: u16 = b'"' as u16;
const DOT: u16 = b'.' as u16;

pub fn has_wildcards(pattern: &[u16]) -> bool {
    pattern
        .iter()
        .any(|c| matches!(*c, STAR | QUESTION | DOS_STAR | DOS_QUESTION | DOS_DOT))
}

/// False for an expression that no name on any Windows volume can match.
pub fn searchable(pattern: &[u16]) -> bool {
    let invalid = |c: &u16| *c < 0x20 || (*b"/\\:|").map(u16::from).contains(c);
    !matches!(pattern, [DOT] | [DOT, DOT]) && !pattern.iter().any(invalid)
}

/// Directory search expressions as defined for FsRtlIsNameInExpression.
/// `pattern` is already folded.
pub fn matches(pattern: &[u16], name: &[u16]) -> bool {
    if pattern == [STAR] {
        return true;
    }
    let name = fold(name);
    let last_dot = name.iter().rposition(|&c| c == DOT);
    // rest[j]: the pattern after the current character matches name[j..].
    let mut rest = vec![false; name.len() + 1];
    rest[name.len()] = true;
    for &p in pattern.iter().rev() {
        let mut row = vec![false; name.len() + 1];
        for j in (0..=name.len()).rev() {
            let c = name.get(j).copied();
            row[j] = match (p, c) {
                (STAR | DOS_STAR | DOS_QUESTION | DOS_DOT, None) => rest[j],
                (_, None) => false,
                (STAR, Some(_)) => rest[j] || row[j + 1],
                (DOS_STAR, Some(_)) if Some(j) == last_dot => rest[j] || rest[j + 1],
                (DOS_STAR, Some(_)) => rest[j] || row[j + 1],
                (DOS_QUESTION, Some(DOT)) => rest[j],
                (QUESTION | DOS_QUESTION, Some(_)) => rest[j + 1],
                (DOS_DOT, Some(c)) => c == DOT && rest[j + 1],
                (p, Some(c)) => p == c && rest[j + 1],
            };
        }
        rest = row;
    }
    rest[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn ordinary_names_are_unchanged() {
        for name in [
            "a",
            ".hidden",
            "a b.txt",
            "company",
            "COM10",
            "conifer",
            "日本語",
            "é",
            "e\u{301}",
            "🦀.rs",
            "a.b.c",
            "~$x",
            "COM",
            "%TEMP%",
            "a'b",
        ] {
            assert_eq!(to_windows(name.as_bytes()), wide(name));
            assert_eq!(from_windows(&wide(name)).unwrap(), name.as_bytes());
        }
    }

    #[test]
    fn names_windows_cannot_use_get_one_reversible_spelling() {
        for (name, shown) in [
            (&b"a:b"[..], "a\u{f03a}b"),
            (b"a\\b", "a\u{f05c}b"),
            (
                b"\"*<>?|",
                "\u{f022}\u{f02a}\u{f03c}\u{f03e}\u{f03f}\u{f07c}",
            ),
            (b"a.", "a\u{f02e}"),
            (b"...", "..\u{f02e}"),
            (b"a ", "a\u{f020}"),
            (b"line\nbreak", "line\u{f00a}break"),
            (b"CON", "\u{f043}ON"),
            (b"nul.txt", "\u{f06e}ul.txt"),
            (b"aux .c", "\u{f061}ux .c"),
            ("com¹".as_bytes(), "\u{f063}om¹"),
            (b"lpt9", "\u{f06c}pt9"),
            (b"\xff\xfe", "\u{f0ff}\u{f0fe}"),
            ("\u{f03a}".as_bytes(), "\u{f0ef}\u{f080}\u{f0ba}"),
        ] {
            let name_shown = to_windows(name);
            assert_eq!(name_shown, wide(shown), "{name:?}");
            assert_eq!(from_windows(&name_shown).as_deref(), Some(name));
        }
    }

    #[test]
    fn every_other_spelling_is_refused() {
        for bad in [
            "",
            ".",
            "..",
            "a:b",
            "a*",
            "a?",
            "a|b",
            "a<",
            "a>",
            "a\"",
            "a\\b",
            "a/b",
            "a\u{f02f}b",
            "a.",
            "a ",
            "CON",
            "con.txt",
            "a\u{f000}",
            "a\u{f062}",
            "\u{f0c3}\u{f0a9}",
            "x\u{1}",
            // An escape that is not needed where it stands.
            "a\u{f02e}b",
            "\u{f043}ONE",
        ] {
            assert_eq!(from_windows(&wide(bad)), None, "{bad:?}");
        }
        assert_eq!(from_windows(&[0xd800]), None);
    }

    #[test]
    fn arbitrary_bytes_round_trip_without_sharing_a_spelling() {
        let mut seen = std::collections::HashMap::new();
        let mut rng = fscore::testkit::Rng(7);
        let alphabet = [
            &b"a"[..],
            b"A",
            b".",
            b" ",
            b":",
            b"\xef",
            b"\x80",
            b"\xba",
            b"\xc3",
            b"\xa9",
            b"C",
            b"O",
            b"N",
            b"\xef\x80\xba",
            b"\xf0\x9f\xa6\x80",
            b"1",
            b"\x01",
        ];
        for _ in 0..200_000 {
            let mut name = vec![];
            for _ in 0..1 + rng.below(5) {
                name.extend_from_slice(alphabet[rng.below(alphabet.len() as u64) as usize]);
            }
            if matches!(name[..], [b'.'] | [b'.', b'.']) {
                continue;
            }
            let shown = to_windows(&name);
            assert_eq!(from_windows(&shown).as_ref(), Some(&name));
            let first = seen.entry(shown).or_insert_with(|| name.clone());
            assert_eq!(*first, name);
        }
    }

    #[test]
    fn folding_joins_case_pairs_only() {
        for (a, b) in [
            ("Readme.TXT", "rEADME.txt"),
            ("ÉCOLE", "école"),
            ("ЖУК", "жук"),
        ] {
            assert_eq!(fold(&wide(a)), fold(&wide(b)));
        }
        for (a, b) in [("ı", "i"), ("ſ", "s"), ("ß", "ss"), ("é", "e"), ("µ", "Μ")] {
            assert_ne!(fold(&wide(a)), fold(&wide(b)));
        }
    }

    #[test]
    fn search_expressions_follow_windows_rules() {
        for (pattern, want) in [
            ("*", true),
            ("CON", true),
            ("...", true),
            (".", false),
            ("..", false),
            ("./", false),
            ("a:b", false),
        ] {
            assert_eq!(searchable(&wide(pattern)), want, "{pattern}");
        }
        for (pattern, name, want) in [
            ("*", "anything", true),
            ("a*c", "abc.c", true),
            ("a*c", "abd", false),
            ("?.txt", "a.txt", true),
            ("?.txt", "ab.txt", false),
            ("*.TXT", "note.txt", true),
            // What FindFirstFile sends for "*.", "note.*" and "???.txt".
            ("<", "README", true),
            ("<", "note.txt", false),
            ("note\"*", "note", true),
            ("note\"*", "note.txt", true),
            ("note\"*", "notes", false),
            (">>>.txt", "a.txt", true),
            (">>>.txt", "abcd.txt", false),
            ("<.txt", "a.b.txt", true),
            ("exact", "EXACT", true),
            ("exact", "exactly", false),
        ] {
            assert_eq!(
                matches(&fold(&wide(pattern)), &wide(name)),
                want,
                "{pattern} {name}"
            );
        }
    }
}
