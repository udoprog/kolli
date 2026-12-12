use std::fmt;

use crate::error::{Context, Error, Message};

/// The text of a control file, which is only parsed when asked for a field.
///
/// Splitting it up front would let a small package use many times the memory
/// of its text.
pub(super) struct Control {
    text: String,
}

impl Control {
    pub(super) fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        let text = String::from_utf8(bytes)
            .map_err(|error| error.utf8_error())
            .context(Message::InvalidEncoding {
                what: "control file",
            })?;

        let control = Self { text };
        let mut fields = control.fields();

        for (name, _) in &mut fields {
            if name.is_empty() || name.contains(char::is_whitespace) {
                return Err(Message::InvalidControl {
                    reason: "invalid field name",
                }
                .into());
            }
        }

        if !fields.rest.trim().is_empty() {
            return Err(Message::InvalidControl {
                reason: "expected a single paragraph of fields",
            }
            .into());
        }

        for name in ["Package", "Architecture"] {
            if control.field(name).is_none_or(str::is_empty) {
                return Err(Message::MissingField { name }.into());
            }
        }

        Ok(control)
    }

    pub(super) fn field(&self, name: &str) -> Option<&str> {
        self.fields()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    pub(super) fn depends(&self) -> Result<impl Iterator<Item = Depends<'_>>, Error> {
        let groups = self
            .field("Depends")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(|text| Depends { text });

        for group in groups.clone() {
            for text in group.text.split('|') {
                if Dependency::parse(text).is_none() {
                    return Err(Message::InvalidDependency {
                        value: text.trim().to_owned(),
                    }
                    .into());
                }
            }
        }

        Ok(groups)
    }

    fn fields(&self) -> Fields<'_> {
        Fields {
            rest: self.text.trim_start_matches(['\r', '\n']),
        }
    }
}

/// Iterator over fields, leaving what it can't parse in `rest`.
struct Fields<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Fields<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        let mut lines = self.rest.split_inclusive('\n');
        let first = lines.next()?;

        if !first.contains(':') {
            return None;
        }

        let len = lines
            .take_while(|line| line.starts_with([' ', '\t']))
            .fold(first.len(), |len, line| len.saturating_add(line.len()));

        let (field, rest) = self.rest.split_at_checked(len)?;
        let (name, value) = field.split_once(':')?;
        self.rest = rest;
        Some((name, value.trim()))
    }
}

/// A dependency of a package, satisfied by any one of its alternatives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Depends<'a> {
    text: &'a str,
}

impl<'a> Depends<'a> {
    /// The alternatives, of which there is at least one.
    pub fn alternatives(&self) -> impl Iterator<Item = Dependency<'a>> + use<'a> {
        self.text.split('|').filter_map(Dependency::parse)
    }
}

impl fmt::Display for Depends<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text)
    }
}

/// A package depended on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dependency<'a> {
    name: &'a str,
    architecture: Option<&'a str>,
    version: Option<(Relation, &'a str)>,
}

impl<'a> Dependency<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        let text = text.trim();

        let (package, constraint) = match text.find(|c: char| c == '(' || c.is_whitespace()) {
            Some(at) => text.split_at_checked(at)?,
            None => (text, ""),
        };

        let (name, architecture) = match package.split_once(':') {
            Some((name, architecture)) => (name, Some(architecture)),
            None => (package, None),
        };

        let is_valid = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_'))
        };

        if !is_valid(name) || !architecture.is_none_or(is_valid) {
            return None;
        }

        let version = match constraint.trim() {
            "" => None,
            constraint => {
                let constraint = constraint.strip_prefix('(')?.strip_suffix(')')?.trim();
                let (relation, version) = Relation::strip(constraint);
                let version = version.trim();

                if version.is_empty()
                    || version.contains(|c: char| c.is_whitespace() || "()<>=".contains(c))
                {
                    return None;
                }

                Some((relation, version))
            }
        };

        Some(Self {
            name,
            architecture,
            version,
        })
    }

    /// The name of the package.
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// The architecture qualifier, such as `any` in `python3:any`.
    pub fn architecture(&self) -> Option<&'a str> {
        self.architecture
    }

    /// The versions accepted, or `None` if any version is.
    pub fn version(&self) -> Option<(Relation, &'a str)> {
        self.version
    }
}

/// How the version of a package must relate to the one in a [`Dependency`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// Strictly earlier, `<<`.
    Earlier,
    /// Earlier or equal, `<=`.
    EarlierOrEqual,
    /// Exactly equal, `=`.
    Equal,
    /// Later or equal, `>=`.
    LaterOrEqual,
    /// Strictly later, `>>`.
    Later,
}

impl Relation {
    fn strip(text: &str) -> (Self, &str) {
        // The single `<` and `>` are obsolete, and include equal versions.
        let relations = [
            ("<<", Self::Earlier),
            ("<=", Self::EarlierOrEqual),
            (">=", Self::LaterOrEqual),
            (">>", Self::Later),
            ("=", Self::Equal),
            ("<", Self::EarlierOrEqual),
            (">", Self::LaterOrEqual),
        ];

        relations
            .into_iter()
            .find_map(|(prefix, relation)| Some((relation, text.strip_prefix(prefix)?)))
            .unwrap_or((Self::Equal, text))
    }
}

impl fmt::Display for Relation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Earlier => "<<",
            Self::EarlierOrEqual => "<=",
            Self::Equal => "=",
            Self::LaterOrEqual => ">=",
            Self::Later => ">>",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Control, Relation};

    fn control(text: &str) -> Control {
        Control::new(text.as_bytes().to_vec()).unwrap()
    }

    #[test]
    fn fields() {
        let c = control(
            "Package: a\nArchitecture:all\nDescription: Short\n Long: part\n .\n\tEnd\nempty:\nX-Last: 1",
        );
        assert_eq!(c.field("package"), Some("a"));
        assert_eq!(c.field("Architecture"), Some("all"));
        assert_eq!(
            c.field("Description"),
            Some("Short\n Long: part\n .\n\tEnd")
        );
        assert_eq!(c.field("Empty"), Some(""));
        assert_eq!(c.field("X-Last"), Some("1"));
        assert_eq!(c.field("Long"), None);
    }

    #[test]
    fn invalid_control() {
        for text in [
            "",
            "Package: a\n",
            "Package:\nArchitecture: all\n",
            "Package: a\nArchitecture: all\nno colon\n",
            "Package: a\nArchitecture: all\nin valid: x\n",
            "Package: a\nArchitecture: all\n\nPackage: b\n",
            " Package: a\nArchitecture: all\n",
        ] {
            assert!(Control::new(text.into()).is_err(), "{text:?}");
        }

        assert!(Control::new(b"Package: \xff\nArchitecture: all\n".to_vec()).is_err());
    }

    #[test]
    fn depends() {
        let c = control(
            "Package: a\nArchitecture: all\nDepends: a (>= 1:2.0~rc1-1) | b:any(<<3),\n c ( = 4 ),\n d (< 5)|e (>6) | f (7),\n",
        );
        let depends = c
            .depends()
            .unwrap()
            .map(|d| {
                d.alternatives()
                    .map(|a| (a.name(), a.architecture(), a.version()))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();

        assert_eq!(
            depends,
            [
                vec![
                    ("a", None, Some((Relation::LaterOrEqual, "1:2.0~rc1-1"))),
                    ("b", Some("any"), Some((Relation::Earlier, "3"))),
                ],
                vec![("c", None, Some((Relation::Equal, "4")))],
                vec![
                    ("d", None, Some((Relation::EarlierOrEqual, "5"))),
                    ("e", None, Some((Relation::LaterOrEqual, "6"))),
                    ("f", None, Some((Relation::Equal, "7"))),
                ],
            ]
        );
    }

    #[test]
    fn invalid_depends() {
        for depends in [
            "a |", "| a", "a (", "a ()", "a (>=)", "a (>= 1", "a b", "a (1) b", "(1)", "a:",
            "a [x]",
        ] {
            let c = control(&format!(
                "Package: a\nArchitecture: all\nDepends: {depends}\n"
            ));
            assert!(c.depends().is_err(), "{depends:?}");
        }
    }
}
