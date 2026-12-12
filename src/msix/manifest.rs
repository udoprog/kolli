use std::borrow::Cow;

use quick_xml::NsReader;
use quick_xml::XmlVersion;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{Namespace, ResolveResult};

use crate::Error;
use crate::error::{Context, Message};

const NAMESPACE: &str = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";

fn invalid(reason: &'static str) -> Message {
    Message::InvalidManifest { reason }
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

impl Parser {
    fn element(
        &mut self,
        parent: Option<Element>,
        foundation: bool,
        start: &BytesStart<'_>,
    ) -> Result<Element, Error> {
        let name = start.local_name();
        let name = name.as_ref();

        let Some(parent) = parent else {
            if self.package || !foundation || name != "Package" {
                return Err(invalid("expected a single Windows 10 `Package` root element").into());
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
                    return Err(invalid("more than one `Identity`").into());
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

    fn text(&mut self, element: Option<&Element>, text: &str) {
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
    let xml = decode(data)?;
    let mut reader = NsReader::from_str(&xml);
    let mut parser = Parser::default();
    let mut stack = Vec::new();

    loop {
        let (namespace, event) = reader
            .read_resolved_event()
            .context(Message::ReadingManifest)?;
        let foundation = matches!(namespace, ResolveResult::Bound(Namespace(NAMESPACE)));

        match event {
            Event::Start(start) => {
                let element = parser.element(stack.last().copied(), foundation, &start)?;
                stack.push(element);
            }
            Event::Empty(start) => {
                parser.element(stack.last().copied(), foundation, &start)?;
            }
            Event::End(..) => {
                stack.pop();
            }
            Event::Text(text) => parser.text(stack.last(), &text.xml10_content()),
            Event::CData(text) => parser.text(stack.last(), &text.xml10_content()),
            Event::GeneralRef(reference) => {
                let character = reference
                    .resolve_char_ref()
                    .context(Message::ReadingManifest)?;

                if let Some(character) = character {
                    parser.text(stack.last(), character.encode_utf8(&mut [0; 4]));
                } else if let Some(text) = resolve_predefined_entity(&reference) {
                    parser.text(stack.last(), text);
                } else {
                    return Err(invalid("reference to an unknown entity").into());
                }
            }
            Event::DocType(..) => {
                return Err(invalid("document type definitions are not supported").into());
            }
            Event::Eof => break,
            _ => {}
        }
    }

    if !stack.is_empty() {
        return Err(invalid("unexpected end of document").into());
    }

    let identity = parser.identity.context(invalid("missing `Identity`"))?;

    Ok(Manifest {
        identity,
        display_name: parser.display_name,
        publisher_display_name: parser.publisher_display_name,
        description: parser.description,
        dependencies: parser.dependencies,
        families: parser.families,
    })
}

/// The value of the unprefixed attribute `name`.
fn attribute(start: &BytesStart<'_>, name: &str) -> Result<Option<String>, Error> {
    let Some(attribute) = start
        .try_get_attribute(name)
        .map_err(quick_xml::Error::from)
        .context(Message::ReadingManifest)?
    else {
        return Ok(None);
    };

    let value = attribute
        .normalized_value(XmlVersion::Implicit1_0)
        .context(Message::ReadingManifest)?;

    Ok(Some(value.into_owned()))
}

fn required(start: &BytesStart<'_>, name: &str, reason: &'static str) -> Result<String, Error> {
    attribute(start, name)?.context(invalid(reason))
}

/// Decode a document which is UTF-8 or, if it starts with a byte order mark
/// saying so, UTF-16.
fn decode(data: &[u8]) -> Result<Cow<'_, str>, Error> {
    let text = match data {
        [0xff, 0xfe, rest @ ..] => return decode_utf16(rest, u16::from_le_bytes).map(Cow::Owned),
        [0xfe, 0xff, rest @ ..] => return decode_utf16(rest, u16::from_be_bytes).map(Cow::Owned),
        [0xef, 0xbb, 0xbf, rest @ ..] => rest,
        rest => rest,
    };

    str::from_utf8(text)
        .ok()
        .map(Cow::Borrowed)
        .context(invalid("not valid UTF-8"))
}

fn decode_utf16(data: &[u8], unit: fn([u8; 2]) -> u16) -> Result<String, Error> {
    let (units, rest) = data.as_chunks::<2>();

    rest.is_empty()
        .then(|| char::decode_utf16(units.iter().copied().map(unit)))
        .and_then(|chars| chars.collect::<Result<String, _>>().ok())
        .context(invalid("not valid UTF-16"))
}
