use std::fmt;

use super::constants::DependencyFlags;
use super::tags::{Numbers, Strings, Tags, invalid};
use crate::error::{Error, Message};

/// A dependency of a package, or something it provides, conflicts with or
/// obsoletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dependency<'a> {
    name: &'a str,
    version: Option<(Relation, &'a str)>,
    flags: DependencyFlags,
}

impl<'a> Dependency<'a> {
    fn new(name: &'a str, version: &'a str, flags: u32) -> Result<Self, Error> {
        let flags = DependencyFlags::from_bits_retain(flags);

        let version = match (Relation::new(flags), version) {
            (_, "") => None,
            (Ok(relation), version) => relation.map(|relation| (relation, version)),
            (Err(()), _) => {
                return Err(Message::InvalidDependency {
                    value: name.to_owned(),
                }
                .into());
            }
        };

        Ok(Self {
            name,
            version,
            flags,
        })
    }

    /// The name, such as `bash`, `/bin/sh` or `libc.so.6()(64bit)`.
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// The versions concerned, or `None` if any version is.
    pub fn version(&self) -> Option<(Relation, &'a str)> {
        self.version
    }

    /// The flags as stored, including those making up the [`Relation`].
    pub fn flags(&self) -> DependencyFlags {
        self.flags
    }
}

impl fmt::Display for Dependency<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)?;

        if let Some((relation, version)) = self.version {
            write!(f, " {relation} {version}")?;
        }

        Ok(())
    }
}

/// How a version must relate to the one in a [`Dependency`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// Strictly earlier, `<`.
    Earlier,
    /// Earlier or equal, `<=`.
    EarlierOrEqual,
    /// Exactly equal, `=`.
    Equal,
    /// Later or equal, `>=`.
    LaterOrEqual,
    /// Strictly later, `>`.
    Later,
}

impl Relation {
    fn new(flags: DependencyFlags) -> Result<Option<Self>, ()> {
        let has = |flag| flags.contains(flag);

        Ok(Some(
            match (
                has(DependencyFlags::LESS),
                has(DependencyFlags::EQUAL),
                has(DependencyFlags::GREATER),
            ) {
                (false, false, false) => return Ok(None),
                (true, false, false) => Self::Earlier,
                (true, true, false) => Self::EarlierOrEqual,
                (false, true, false) => Self::Equal,
                (false, true, true) => Self::LaterOrEqual,
                (false, false, true) => Self::Later,
                (true, _, true) => return Err(()),
            },
        ))
    }
}

impl fmt::Display for Relation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Earlier => "<",
            Self::EarlierOrEqual => "<=",
            Self::Equal => "=",
            Self::LaterOrEqual => ">=",
            Self::Later => ">",
        })
    }
}

/// The tags which a kind of dependency is stored in.
pub(super) struct DependencyTags {
    pub(super) names: u32,
    pub(super) versions: u32,
    pub(super) flags: u32,
}

impl DependencyTags {
    /// Parse each dependency. This is expected to be done once before
    /// [`DependencyTags::iter`] is used.
    pub(super) fn check(&self, tags: &Tags) -> Result<(), Error> {
        self.open(tags)?.try_for_each(|result| result.map(drop))
    }

    pub(super) fn iter<'a>(
        &self,
        tags: &'a Tags,
    ) -> impl Iterator<Item = Dependency<'a>> + use<'a> {
        self.open(tags).into_iter().flatten().filter_map(Result::ok)
    }

    fn open<'a>(&self, tags: &'a Tags) -> Result<Dependencies<'a>, Error> {
        const WHAT: &str = "dependency";

        let names = tags.strings(self.names, WHAT)?;
        let versions = tags.strings(self.versions, WHAT)?;
        let flags = tags.numbers(self.flags)?;
        let len = names.as_ref().map_or(0, Strings::len);

        if versions.as_ref().is_some_and(|v| v.len() != len)
            || flags.is_some_and(|f| f.len() != len)
        {
            return Err(invalid("dependency tags differ in length"));
        }

        Ok(Dependencies {
            names,
            versions,
            flags,
            index: 0,
        })
    }
}

struct Dependencies<'a> {
    names: Option<Strings<'a>>,
    versions: Option<Strings<'a>>,
    flags: Option<Numbers<'a>>,
    index: usize,
}

impl<'a> Dependencies<'a> {
    fn parse(&mut self, name: Result<&'a str, Error>) -> Result<Dependency<'a>, Error> {
        let version = self.versions.as_mut().and_then(Iterator::next);
        let flags = self.flags.and_then(|flags| flags.get(self.index));
        self.index = self.index.saturating_add(1);

        Dependency::new(
            name?,
            version.transpose()?.unwrap_or_default(),
            u32::try_from(flags.unwrap_or_default())
                .map_err(|_| invalid("dependency flags are out of range"))?,
        )
    }
}

impl<'a> Iterator for Dependencies<'a> {
    type Item = Result<Dependency<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let name = self.names.as_mut()?.next()?;
        Some(self.parse(name))
    }
}
