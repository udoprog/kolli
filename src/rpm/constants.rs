use bitflags::bitflags;

/// RPM lead magic bytes.
pub(crate) const RPM_MAGIC: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];

/// RPM header magic bytes.
pub(crate) const HEADER_MAGIC: [u8; 3] = [0x8e, 0xad, 0xe8];

/// Size in bytes of each header index entry.
pub(crate) const INDEX_ENTRY_SIZE: u32 = 16;

/// Digest algorithm identifier for SHA-256 (PGP hash algorithm 8).
pub(crate) const DIGEST_ALGO_SHA256: u32 = 8;

/// Default reserved space in signature header (4096 + 32 bytes).
pub(crate) const DEFAULT_RESERVED_SPACE: u32 = 4128;

// Header tags (subset used when reading and building packages).
pub(crate) const RPMTAG_HEADERIMMUTABLE: u32 = 63;
pub(crate) const RPMTAG_HEADERI18NTABLE: u32 = 100;
pub(crate) const RPMTAG_NAME: u32 = 1000;
pub(crate) const RPMTAG_VERSION: u32 = 1001;
pub(crate) const RPMTAG_RELEASE: u32 = 1002;
pub(crate) const RPMTAG_EPOCH: u32 = 1003;
pub(crate) const RPMTAG_SUMMARY: u32 = 1004;
pub(crate) const RPMTAG_DESCRIPTION: u32 = 1005;
pub(crate) const RPMTAG_BUILDTIME: u32 = 1006;
pub(crate) const RPMTAG_SIZE: u32 = 1009;
pub(crate) const RPMTAG_LICENSE: u32 = 1014;
pub(crate) const RPMTAG_GROUP: u32 = 1016;
pub(crate) const RPMTAG_OS: u32 = 1021;
pub(crate) const RPMTAG_ARCH: u32 = 1022;
pub(crate) const RPMTAG_OLDFILENAMES: u32 = 1027;
pub(crate) const RPMTAG_FILESIZES: u32 = 1028;
pub(crate) const RPMTAG_FILEMODES: u32 = 1030;
pub(crate) const RPMTAG_FILERDEVS: u32 = 1033;
pub(crate) const RPMTAG_FILEMTIMES: u32 = 1034;
pub(crate) const RPMTAG_FILEDIGESTS: u32 = 1035;
pub(crate) const RPMTAG_FILELINKTOS: u32 = 1036;
pub(crate) const RPMTAG_FILEFLAGS: u32 = 1037;
pub(crate) const RPMTAG_FILEUSERNAME: u32 = 1039;
pub(crate) const RPMTAG_FILEGROUPNAME: u32 = 1040;
pub(crate) const RPMTAG_SOURCERPM: u32 = 1044;
pub(crate) const RPMTAG_FILEVERIFYFLAGS: u32 = 1045;
pub(crate) const RPMTAG_PROVIDENAME: u32 = 1047;
pub(crate) const RPMTAG_REQUIREFLAGS: u32 = 1048;
pub(crate) const RPMTAG_REQUIRENAME: u32 = 1049;
pub(crate) const RPMTAG_REQUIREVERSION: u32 = 1050;
pub(crate) const RPMTAG_CONFLICTFLAGS: u32 = 1053;
pub(crate) const RPMTAG_CONFLICTNAME: u32 = 1054;
pub(crate) const RPMTAG_CONFLICTVERSION: u32 = 1055;
pub(crate) const RPMTAG_RPMVERSION: u32 = 1064;
pub(crate) const RPMTAG_OBSOLETENAME: u32 = 1090;
pub(crate) const RPMTAG_FILEDEVICES: u32 = 1095;
pub(crate) const RPMTAG_FILEINODES: u32 = 1096;
pub(crate) const RPMTAG_FILELANGS: u32 = 1097;
pub(crate) const RPMTAG_PROVIDEFLAGS: u32 = 1112;
pub(crate) const RPMTAG_PROVIDEVERSION: u32 = 1113;
pub(crate) const RPMTAG_OBSOLETEFLAGS: u32 = 1114;
pub(crate) const RPMTAG_OBSOLETEVERSION: u32 = 1115;
pub(crate) const RPMTAG_DIRINDEXES: u32 = 1116;
pub(crate) const RPMTAG_BASENAMES: u32 = 1117;
pub(crate) const RPMTAG_DIRNAMES: u32 = 1118;
pub(crate) const RPMTAG_PAYLOADFORMAT: u32 = 1124;
pub(crate) const RPMTAG_PAYLOADCOMPRESSOR: u32 = 1125;
pub(crate) const RPMTAG_PAYLOADFLAGS: u32 = 1126;
pub(crate) const RPMTAG_LONGFILESIZES: u32 = 5008;
pub(crate) const RPMTAG_LONGSIZE: u32 = 5009;
pub(crate) const RPMTAG_FILEDIGESTALGO: u32 = 5011;
pub(crate) const RPMTAG_ENCODING: u32 = 5062;
pub(crate) const RPMTAG_PAYLOADSHA256: u32 = 5092;
pub(crate) const RPMTAG_PAYLOADSHA256ALGO: u32 = 5093;
pub(crate) const RPMTAG_PAYLOADSHA256ALT: u32 = 5097;

// Signature header tags.
pub(crate) const HEADER_SIGNATURES: u32 = 62;
pub(crate) const RPMSIGTAG_SHA1: u32 = 269;
pub(crate) const RPMSIGTAG_LONGSIZE: u32 = 270;
pub(crate) const RPMSIGTAG_SHA256: u32 = 273;
pub(crate) const RPMSIGTAG_SIZE: u32 = 1000;
pub(crate) const RPMSIGTAG_RESERVEDSPACE: u32 = 1008;

/// Default file verify flags (all 32 bits set, matching RPM convention).
pub(crate) const FILE_VERIFY_ALL_FLAGS: u32 = u32::MAX;

bitflags! {
    /// The flags of a [`Dependency`][super::Dependency].
    ///
    /// Bits without a name here are kept as they are.
    #[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
    pub struct DependencyFlags: u32 {
        /// Earlier versions match.
        const LESS = 1 << 1;
        /// Later versions match.
        const GREATER = 1 << 2;
        /// The same version matches.
        const EQUAL = 1 << 3;
        /// Earlier versions and the same one match.
        const LE = Self::LESS.bits() | Self::EQUAL.bits();
        /// Later versions and the same one match.
        const GE = Self::GREATER.bits() | Self::EQUAL.bits();
        /// Needed by the script run after the transaction.
        const POSTTRANS = 1 << 5;
        /// Must be installed first, only used by old packages.
        const PREREQ = 1 << 6;
        /// Needed by the script run before the transaction.
        const PRETRANS = 1 << 7;
        /// The interpreter of a script.
        const INTERP = 1 << 8;
        /// Needed by the script run before installing.
        const SCRIPT_PRE = 1 << 9;
        /// Needed by the script run after installing.
        const SCRIPT_POST = 1 << 10;
        /// Needed by the script run before removing.
        const SCRIPT_PREUN = 1 << 11;
        /// Needed by the script run after removing.
        const SCRIPT_POSTUN = 1 << 12;
        /// Needed by the script run when verifying.
        const SCRIPT_VERIFY = 1 << 13;
        /// A requirement found automatically when building.
        const FIND_REQUIRES = 1 << 14;
        /// Something provided which was found automatically when building.
        const FIND_PROVIDES = 1 << 15;
        /// A weak dependency, only used by old packages.
        const MISSINGOK = 1 << 19;
        /// A feature which `rpm` itself must have.
        const RPMLIB = 1 << 24;
        /// Added for the configuration files of the package.
        const CONFIG = 1 << 28;
        /// Doesn't affect the order in which packages are installed.
        const META = 1 << 29;
    }
}

bitflags! {
    /// The flags of a [`File`][super::File], which are mostly set by
    /// directives in a spec file.
    ///
    /// Bits without a name here are kept as they are.
    #[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
    pub struct FileFlags: u32 {
        /// A configuration file, `%config`.
        const CONFIG = 1 << 0;
        /// Documentation, `%doc`.
        const DOC = 1 << 1;
        /// The icon of a source package.
        const ICON = 1 << 2;
        /// May be missing once installed, `%config(missingok)`.
        const MISSINGOK = 1 << 3;
        /// Not replaced if it was changed, `%config(noreplace)`.
        const NOREPLACE = 1 << 4;
        /// The spec file of a source package.
        const SPECFILE = 1 << 5;
        /// Owned by the package but not part of it, `%ghost`.
        const GHOST = 1 << 6;
        /// A license, `%license`.
        const LICENSE = 1 << 7;
        /// A readme, `%readme`.
        const README = 1 << 8;
        /// A side effect of packaging, `%artifact`.
        const ARTIFACT = 1 << 12;
    }
}
