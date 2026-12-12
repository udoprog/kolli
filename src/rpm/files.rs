use super::constants::*;
use super::tags::{Numbers, Span, Strings, Tags, invalid};
use crate::error::{Context, Error, Message};
use crate::path::relative;

/// Limit of the number of files, for each of which some memory is used.
const MAX_FILES: usize = 1024 * 1024;

/// Limit of a path, which is that of Linux.
///
/// Many files can share one long directory name, so without it a small header
/// could have paths which take forever to put together.
pub(super) const MAX_PATH_LEN: usize = 4096;

const TYPE_MASK: u16 = 0o170000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FileType {
    File,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

impl FileType {
    fn new(mode: u16) -> Option<Self> {
        Some(match mode & TYPE_MASK {
            0o100000 => Self::File,
            0o040000 => Self::Directory,
            0o120000 => Self::Symlink,
            0o020000 => Self::CharDevice,
            0o060000 => Self::BlockDevice,
            0o010000 => Self::Fifo,
            0o140000 => Self::Socket,
            _ => return None,
        })
    }
}

/// What the header says of a file.
pub(super) struct FileInfo {
    pub(super) file_type: FileType,
    pub(super) mode: u16,
    pub(super) mtime: u32,
    pub(super) size: u64,
    pub(super) flags: FileFlags,
    /// The last file of the set of hard links which this is in, if that is
    /// another one.
    pub(super) last_link: Option<usize>,
    pub(super) link: Span,
    pub(super) user: Span,
    pub(super) group: Span,
}

/// The files listed in a header.
pub(super) struct FileList {
    /// The distinct directories in order, without anything leading.
    dirs: Vec<Span>,
    names: Vec<Name>,
    /// Indexes of `names`, ordered by directory and name.
    sorted: Vec<u32>,
    infos: Vec<FileInfo>,
}

#[derive(Clone, Copy)]
struct Name {
    /// Index of `dirs`.
    dir: u32,
    base: Span,
}

impl FileList {
    pub(super) fn new(tags: &Tags) -> Result<Self, Error> {
        let (dirs, mut names) = read_names(tags)?;
        let dirs = sort_dirs(tags, dirs, &mut names);

        for name in &names {
            let dir = dirs.get(name.dir as usize).copied().unwrap_or_default();

            if (dir.len as usize).saturating_add(name.base.len as usize) > MAX_PATH_LEN {
                return Err(path_too_long());
            }
        }

        let mut sorted = (0u32..).take(names.len()).collect::<Vec<_>>();
        sorted.sort_by_key(|i| key(tags, &names, *i));

        Ok(Self {
            infos: read_infos(tags, names.len())?,
            dirs,
            names,
            sorted,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.names.len()
    }

    pub(super) fn get(&self, index: usize) -> Option<&FileInfo> {
        self.infos.get(index)
    }

    /// Find a file by its path in the payload.
    pub(super) fn find(&self, tags: &Tags, path: &str) -> Option<usize> {
        let (dir, base) = split_path(relative(path));

        let dir = self
            .dirs
            .binary_search_by(|span| tags.text(*span).cmp(dir))
            .ok()?;
        let dir = u32::try_from(dir).ok()?;

        let at = self
            .sorted
            .binary_search_by(|i| key(tags, &self.names, *i).cmp(&Some((dir, base))))
            .ok()?;

        self.sorted.get(at).map(|i| *i as usize)
    }

    pub(super) fn path(&self, tags: &Tags, index: usize) -> String {
        let Some(name) = self.names.get(index) else {
            return String::new();
        };

        let dir = self.dirs.get(name.dir as usize).copied();
        let mut path = tags.text(dir.unwrap_or_default()).to_owned();
        path.push_str(tags.text(name.base));
        path
    }
}

fn key<'a>(tags: &'a Tags, names: &[Name], index: u32) -> Option<(u32, &'a str)> {
    let name = names.get(index as usize)?;
    Some((name.dir, tags.text(name.base)))
}

fn split_path(path: &str) -> (&str, &str) {
    let at = path.rfind('/').map_or(0, |at| at.saturating_add(1));
    path.split_at_checked(at).unwrap_or(("", path))
}

/// Read the directories and the names in them.
fn read_names(tags: &Tags) -> Result<(Vec<Span>, Vec<Name>), Error> {
    const WHAT: &str = "file path";

    let mut dirs = Vec::new();
    let mut names = Vec::new();

    let mut push_dir = |span: Span, dir: &str| {
        let leading = dir.len().saturating_sub(relative(dir).len());
        dirs.push(span.split_at(leading).1);
    };

    if let Some(mut bases) = limited(tags.strings(RPMTAG_BASENAMES, WHAT)?)? {
        let indexes = tags
            .numbers(RPMTAG_DIRINDEXES)?
            .context(Message::MissingField { name: "DIRINDEXES" })?;
        let mut strings = limited(tags.strings(RPMTAG_DIRNAMES, WHAT)?)?
            .context(Message::MissingField { name: "DIRNAMES" })?;
        let dirs_len = strings.len();
        same_len(bases.len(), indexes.len())?;

        while let Some(result) = strings.next_span() {
            let (span, dir) = result?;
            push_dir(span, dir);
        }

        while let Some(result) = bases.next_span() {
            let (base, _) = result?;

            let dir = indexes
                .get(names.len())
                .filter(|dir| *dir < dirs_len as u64)
                .and_then(|dir| u32::try_from(dir).ok())
                .ok_or_else(|| invalid("directory index is out of bounds"))?;

            names.push(Name { dir, base });
        }
    } else if let Some(mut paths) = limited(tags.strings(RPMTAG_OLDFILENAMES, WHAT)?)? {
        for index in 0u32.. {
            let Some(result) = paths.next_span() else {
                break;
            };

            let (span, path) = result?;
            let (dir, _) = split_path(path);
            let (dir_span, base) = span.split_at(dir.len());
            push_dir(dir_span, dir);
            names.push(Name { dir: index, base });
        }
    }

    Ok((dirs, names))
}

/// Sort the directories and remove duplicates, updating the names to match.
fn sort_dirs(tags: &Tags, dirs: Vec<Span>, names: &mut [Name]) -> Vec<Span> {
    let mut order = (0u32..).zip(dirs).collect::<Vec<_>>();
    order.sort_by_key(|(_, span)| tags.text(*span));

    let mut moved = vec![0u32; order.len()];
    let mut sorted = Vec::<Span>::new();

    for (from, span) in order {
        if sorted
            .last()
            .is_none_or(|last| tags.text(*last) != tags.text(span))
        {
            sorted.push(span);
        }

        if let Some(to) = moved.get_mut(from as usize) {
            *to = u32::try_from(sorted.len())
                .unwrap_or(u32::MAX)
                .saturating_sub(1);
        }
    }

    for name in names {
        name.dir = moved.get(name.dir as usize).copied().unwrap_or_default();
    }

    sorted
}

fn read_infos(tags: &Tags, len: usize) -> Result<Vec<FileInfo>, Error> {
    if len == 0 {
        return Ok(Vec::new());
    }

    let numbers = |tag| {
        let numbers = tags.numbers(tag)?;

        if let Some(numbers) = numbers {
            same_len(numbers.len(), len)?;
        }

        Ok::<_, Error>(numbers)
    };

    let spans = |tag, what| {
        let mut spans = Vec::new();

        if let Some(mut strings) = tags.strings(tag, what)? {
            same_len(strings.len(), len)?;

            while let Some(result) = strings.next_span() {
                spans.push(result?.0);
            }
        }

        Ok::<_, Error>(spans)
    };

    let sizes = match numbers(RPMTAG_LONGFILESIZES)? {
        Some(sizes) => sizes,
        None => numbers(RPMTAG_FILESIZES)?.context(Message::MissingField { name: "FILESIZES" })?,
    };

    let modes = numbers(RPMTAG_FILEMODES)?.context(Message::MissingField { name: "FILEMODES" })?;
    let mtimes =
        numbers(RPMTAG_FILEMTIMES)?.context(Message::MissingField { name: "FILEMTIMES" })?;
    let flags = numbers(RPMTAG_FILEFLAGS)?;
    let links = spans(RPMTAG_FILELINKTOS, "link target")?;
    let users = spans(RPMTAG_FILEUSERNAME, "user name")?;
    let groups = spans(RPMTAG_FILEGROUPNAME, "group name")?;

    let span = |spans: &[Span], i| spans.get(i).copied().unwrap_or_default();

    let mut infos = (0..len)
        .map(|i| {
            let mode = number(Some(modes), i)?;

            Ok(FileInfo {
                file_type: FileType::new(mode).context(Message::UnsupportedEntry {
                    reason: "unknown type",
                })?,
                mode,
                mtime: number(Some(mtimes), i)?,
                size: number(Some(sizes), i)?,
                flags: FileFlags::from_bits_retain(number(flags, i)?),
                last_link: None,
                link: span(&links, i),
                user: span(&users, i),
                group: span(&groups, i),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;

    let devices = numbers(RPMTAG_FILEDEVICES)?;
    let inodes = numbers(RPMTAG_FILEINODES)?;
    find_links(&mut infos, devices, inodes);
    Ok(infos)
}

/// Find the sets of hard links, which are files with the same inode.
fn find_links(infos: &mut [FileInfo], devices: Option<Numbers<'_>>, inodes: Option<Numbers<'_>>) {
    let Some(inodes) = inodes else {
        return;
    };

    let mut files = infos
        .iter()
        .enumerate()
        .filter(|(_, info)| {
            info.file_type == FileType::File && !info.flags.contains(FileFlags::GHOST)
        })
        .filter_map(|(i, info)| {
            let inode = inodes.get(i).filter(|inode| *inode != 0)?;
            let device = devices.and_then(|devices| devices.get(i));
            Some(((device, inode, info.size), i))
        })
        .collect::<Vec<_>>();

    files.sort_unstable();

    for set in files.chunk_by(|(a, _), (b, _)| a == b) {
        let Some(((_, last), others)) = set.split_last() else {
            continue;
        };

        for (_, i) in others {
            if let Some(info) = infos.get_mut(*i) {
                info.last_link = Some(*last);
            }
        }
    }
}

/// Get a number which is zero if the tag is missing.
fn number<T>(numbers: Option<Numbers<'_>>, index: usize) -> Result<T, Error>
where
    T: TryFrom<u64>,
{
    let value = numbers.and_then(|numbers| numbers.get(index));
    T::try_from(value.unwrap_or_default()).map_err(|_| invalid("file tag is out of range"))
}

fn limited(strings: Option<Strings<'_>>) -> Result<Option<Strings<'_>>, Error> {
    if strings.as_ref().is_some_and(|s| s.len() > MAX_FILES) {
        return Err(invalid("too many files"));
    }

    Ok(strings)
}

fn same_len(a: usize, b: usize) -> Result<(), Error> {
    if a != b {
        return Err(invalid("file tags differ in length"));
    }

    Ok(())
}

pub(super) fn path_too_long() -> Error {
    Message::TooLarge {
        what: "file path",
        limit: MAX_PATH_LEN as u64,
    }
    .into()
}
