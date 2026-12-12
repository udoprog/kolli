use std::borrow::Cow;

use quick_xml::NsReader;
use quick_xml::XmlVersion;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{Namespace, ResolveResult};

use crate::Error;
use crate::error::{Context, Message};

/// What the manifest is called in errors.
const FILE: &str = "AppxManifest.xml";

const NAMESPACE: &str = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";

/// What is wrong with a manifest, which [`read`] turns into an error naming the
/// file.
pub(super) enum Problem {
    Invalid(&'static str),
    Xml(quick_xml::Error),
}

impl From<quick_xml::Error> for Problem {
    fn from(error: quick_xml::Error) -> Self {
        Self::Xml(error)
    }
}

/// What [`read`] hands the elements of a manifest to.
pub(super) trait Document {
    type Element: Copy;

    /// An element was opened inside of `parent`, or is the root if there is
    /// none.
    fn element(
        &mut self,
        parent: Option<Self::Element>,
        namespace: Option<&str>,
        start: &BytesStart<'_>,
    ) -> Result<Self::Element, Problem>;

    fn text(&mut self, _element: Option<Self::Element>, _text: &str) {}
}

/// A package which another package depends on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageDependency {
    name: String,
    min_version: Option<String>,
    publisher: Option<String>,
}

impl PackageDependency {
    /// The identity name of the package.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The lowest version which satisfies the dependency.
    pub fn min_version(&self) -> Option<&str> {
        self.min_version.as_deref()
    }

    /// The distinguished name of the publisher of the package.
    pub fn publisher(&self) -> Option<&str> {
        self.publisher.as_deref()
    }
}

/// A family of devices which a package targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetDeviceFamily {
    name: String,
    min_version: Option<String>,
    max_version_tested: Option<String>,
}

impl TargetDeviceFamily {
    /// The name of the family, such as `Windows.Desktop`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The lowest version of the family which the package runs on.
    pub fn min_version(&self) -> Option<&str> {
        self.min_version.as_deref()
    }

    /// The highest version of the family which the package was tested on.
    pub fn max_version_tested(&self) -> Option<&str> {
        self.max_version_tested.as_deref()
    }
}

pub(super) struct Manifest {
    pub(super) identity: Identity,
    pub(super) display_name: Option<String>,
    pub(super) publisher_display_name: Option<String>,
    pub(super) description: Option<String>,
    pub(super) dependencies: Vec<PackageDependency>,
    pub(super) families: Vec<TargetDeviceFamily>,
}

pub(super) struct Identity {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) architecture: String,
    pub(super) publisher: String,
}

#[derive(Clone, Copy)]
enum Element {
    Package,
    Properties,
    Dependencies,
    DisplayName,
    PublisherDisplayName,
    Description,
    Other,
}

#[derive(Default)]
struct Parser {
    package: bool,
    identity: Option<Identity>,
    display_name: Option<String>,
    publisher_display_name: Option<String>,
    description: Option<String>,
    dependencies: Vec<PackageDependency>,
    families: Vec<TargetDeviceFamily>,
}

impl Document for Parser {
    type Element = Element;

    fn element(
        &mut self,
        parent: Option<Element>,
        namespace: Option<&str>,
        start: &BytesStart<'_>,
    ) -> Result<Element, Problem> {
        let foundation = namespace == Some(NAMESPACE);
        let name = start.local_name();
        let name = name.as_ref();

        let Some(parent) = parent else {
            if self.package || !foundation || name != "Package" {
                return Err(Problem::Invalid(
                    "expected a single Windows 10 `Package` root element",
                ));
            }

            self.package = true;
            return Ok(Element::Package);
        };

        if !foundation {
            return Ok(Element::Other);
        }

        Ok(match (parent, name) {
            (Element::Package, "Identity") => {
                if self.identity.is_some() {
                    return Err(Problem::Invalid("more than one `Identity`"));
                }

                self.identity = Some(Identity {
                    name: required(start, "Name", "`Identity` has no `Name`")?,
                    version: required(start, "Version", "`Identity` has no `Version`")?,
                    architecture: attribute(start, "ProcessorArchitecture")?
                        .unwrap_or_else(|| String::from("neutral")),
                    publisher: required(start, "Publisher", "`Identity` has no `Publisher`")?,
                });

                Element::Other
            }
            (Element::Package, "Properties") => Element::Properties,
            (Element::Package, "Dependencies") => Element::Dependencies,
            (Element::Properties, "DisplayName") => {
                self.display_name = Some(String::new());
                Element::DisplayName
            }
            (Element::Properties, "PublisherDisplayName") => {
                self.publisher_display_name = Some(String::new());
                Element::PublisherDisplayName
            }
            (Element::Properties, "Description") => {
                self.description = Some(String::new());
                Element::Description
            }
            (Element::Dependencies, "PackageDependency") => {
                self.dependencies.push(PackageDependency {
                    name: required(start, "Name", "`PackageDependency` has no `Name`")?,
                    min_version: attribute(start, "MinVersion")?,
                    publisher: attribute(start, "Publisher")?,
                });

                Element::Other
            }
            (Element::Dependencies, "TargetDeviceFamily") => {
                self.families.push(TargetDeviceFamily {
                    name: required(start, "Name", "`TargetDeviceFamily` has no `Name`")?,
                    min_version: attribute(start, "MinVersion")?,
                    max_version_tested: attribute(start, "MaxVersionTested")?,
                });

                Element::Other
            }
            _ => Element::Other,
        })
    }

    fn text(&mut self, element: Option<Element>, text: &str) {
        let out = match element {
            Some(Element::DisplayName) => &mut self.display_name,
            Some(Element::PublisherDisplayName) => &mut self.publisher_display_name,
            Some(Element::Description) => &mut self.description,
            _ => return,
        };

        if let Some(out) = out {
            out.push_str(text);
        }
    }
}

pub(super) fn parse(data: &[u8]) -> Result<Manifest, Error> {
    let mut parser = Parser::default();
    read(data, FILE, &mut parser)?;

    let identity = parser.identity.context(Message::InvalidManifest {
        file: FILE,
        reason: "missing `Identity`",
    })?;

    Ok(Manifest {
        identity,
        display_name: parser.display_name,
        publisher_display_name: parser.publisher_display_name,
        description: parser.description,
        dependencies: parser.dependencies,
        families: parser.families,
    })
}

/// Read the manifest `data`, where `file` is its name in errors.
pub(super) fn read<D>(data: &[u8], file: &'static str, document: &mut D) -> Result<(), Error>
where
    D: Document,
{
    match walk(data, document) {
        Ok(()) => Ok(()),
        Err(Problem::Invalid(reason)) => Err(Message::InvalidManifest { file, reason }.into()),
        Err(Problem::Xml(error)) => Err(error).context(Message::ReadingManifest { file }),
    }
}

fn walk<D>(data: &[u8], document: &mut D) -> Result<(), Problem>
where
    D: Document,
{
    let xml = decode(data)?;
    let mut reader = NsReader::from_str(&xml);
    let mut stack = Vec::new();

    loop {
        let (namespace, event) = reader.read_resolved_event()?;

        let namespace = match namespace {
            ResolveResult::Bound(Namespace(namespace)) => Some(namespace),
            _ => None,
        };

        let parent = stack.last().copied();

        match event {
            Event::Start(start) => {
                stack.push(document.element(parent, namespace, &start)?);
            }
            Event::Empty(start) => {
                document.element(parent, namespace, &start)?;
            }
            Event::End(..) => {
                stack.pop();
            }
            Event::Text(text) => document.text(parent, &text.xml10_content()),
            Event::CData(text) => document.text(parent, &text.xml10_content()),
            Event::GeneralRef(reference) => {
                if let Some(character) = reference.resolve_char_ref()? {
                    document.text(parent, character.encode_utf8(&mut [0; 4]));
                } else if let Some(text) = resolve_predefined_entity(&reference) {
                    document.text(parent, text);
                } else {
                    return Err(Problem::Invalid("reference to an unknown entity"));
                }
            }
            Event::DocType(..) => {
                return Err(Problem::Invalid(
                    "document type definitions are not supported",
                ));
            }
            Event::Eof => break,
            _ => {}
        }
    }

    if !stack.is_empty() {
        return Err(Problem::Invalid("unexpected end of document"));
    }

    Ok(())
}

/// The value of the unprefixed attribute `name`.
pub(super) fn attribute(start: &BytesStart<'_>, name: &str) -> Result<Option<String>, Problem> {
    let Some(attribute) = start
        .try_get_attribute(name)
        .map_err(quick_xml::Error::from)?
    else {
        return Ok(None);
    };

    let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
    Ok(Some(value.into_owned()))
}

pub(super) fn required(
    start: &BytesStart<'_>,
    name: &str,
    reason: &'static str,
) -> Result<String, Problem> {
    attribute(start, name)?.ok_or(Problem::Invalid(reason))
}

/// Decode a document which is UTF-8 or, if it starts with a byte order mark
/// saying so, UTF-16.
fn decode(data: &[u8]) -> Result<Cow<'_, str>, Problem> {
    let text = match data {
        [0xff, 0xfe, rest @ ..] => return decode_utf16(rest, u16::from_le_bytes).map(Cow::Owned),
        [0xfe, 0xff, rest @ ..] => return decode_utf16(rest, u16::from_be_bytes).map(Cow::Owned),
        [0xef, 0xbb, 0xbf, rest @ ..] => rest,
        rest => rest,
    };

    str::from_utf8(text)
        .ok()
        .map(Cow::Borrowed)
        .ok_or(Problem::Invalid("not valid UTF-8"))
}

fn decode_utf16(data: &[u8], unit: fn([u8; 2]) -> u16) -> Result<String, Problem> {
    let (units, rest) = data.as_chunks::<2>();

    rest.is_empty()
        .then(|| char::decode_utf16(units.iter().copied().map(unit)))
        .and_then(|chars| chars.collect::<Result<String, _>>().ok())
        .ok_or(Problem::Invalid("not valid UTF-16"))
}
