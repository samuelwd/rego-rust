//! Reads [bundles](https://www.openpolicyagent.org/docs/management-bundles)
//! from disk: a gzip-compressed tar file, or a folder with the same files. If
//! keys are set, a bundle must be signed. Without keys, a signed bundle is
//! refused.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read};
use std::ops::Bound;
use std::path::Path;

use aws_lc_rs::digest::{Context, Digest, SHA256};
use flate2::read::MultiGzDecoder;
use rego_rust::{Value, json};
use tar::{EntryType, PaxExtensions};

use crate::auth::seconds;
use crate::files;
use crate::load::Failure;
use crate::signature::Keys;
use crate::sources::{DEEPEST, Kind, MOST_FILES, data_of, files_of};
use crate::texts::{Module, too_long};

/// The maximum bytes of a manifest.
const LARGEST_MANIFEST: usize = 1 << 20;
/// The maximum bytes of the list of signed files.
const LARGEST_SIGNATURES: usize = 8 << 20;
/// The maximum bytes of the files that the server doesn't use, and that are
/// only read to check the signature, of all of them together.
const LARGEST_OTHERS: usize = 16 << 20;
/// The maximum bytes of the list of properties before a file in an archive.
/// Such a list has, for example, a name that is too long for the file's own
/// header.
const LARGEST_PROPERTIES: u64 = 1 << 20;
/// The bytes that an unpacked archive can have in addition to the limits for
/// data and policies: headers, padding, and files that aren't used.
const LARGEST_REST: usize = 1 << 30;

/// The paths in the data and the packages that belong to a bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Roots(BTreeSet<Vec<String>>);

impl Roots {
    /// The error is a root that overlaps with an earlier one.
    fn new(all: impl IntoIterator<Item = Vec<String>>) -> Result<Self, Vec<String>> {
        let mut roots = Roots::default();
        for root in all {
            if roots.overlaps(&root) {
                return Err(root);
            }
            roots.0.insert(root);
        }
        Ok(roots)
    }

    /// Returns whether a path is a root or is below one.
    pub fn have(&self, path: &[String]) -> bool {
        (0..=path.len()).any(|end| self.0.contains(&path[..end]))
    }

    /// Returns whether a path is a root or is above one.
    pub fn are_below(&self, path: &[String]) -> bool {
        // In the order of the set, the first path from here on begins with
        // `path` if any does.
        let mut from = self
            .0
            .range::<[String], _>((Bound::Included(path), Bound::Unbounded));
        from.next().is_some_and(|root| root.starts_with(path))
    }

    pub fn overlaps(&self, path: &[String]) -> bool {
        self.have(path) || self.are_below(path)
    }

    pub fn iter(&self) -> impl Iterator<Item = &[String]> {
        self.0.iter().map(Vec::as_slice)
    }
}

/// What is known of a bundle that is in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bundle {
    pub name: String,
    pub revision: Option<String>,
    pub roots: Roots,
}

impl Bundle {
    /// Returns whether a change at a path would change the bundle's data.
    pub fn owns(&self, path: &[String]) -> bool {
        self.roots.overlaps(path)
    }
}

/// The contents of a bundle.
#[derive(Debug, Clone)]
pub(crate) struct Contents {
    pub bundle: Bundle,
    pub modules: Vec<Module>,
    /// The path and the value of each data file, and the memory that the value
    /// takes.
    pub data: Vec<(Vec<String>, Value, usize)>,
    /// The limit for data.
    pub most: usize,
    /// The hash of the names and contents of all files that were read.
    pub digest: Digest,
}

/// A file of a bundle.
struct Entry {
    names: Vec<String>,
    bytes: Vec<u8>,
}

impl Entry {
    fn text(&self) -> Result<&str, String> {
        std::str::from_utf8(&self.bytes)
            .map_err(|_| format!("{}: not valid UTF-8", self.names.join("/")))
    }
}

/// The limits and keys for reading a bundle.
#[derive(Clone, Copy)]
pub(crate) struct Rules<'k> {
    /// The limit for data.
    pub most: usize,
    /// The limit for the bytes of all policies.
    pub policies: usize,
    /// If keys are set, the bundle must be signed with one of them.
    pub keys: Option<&'k Keys>,
}

pub(crate) fn read(path: &Path, name: String, rules: Rules<'_>) -> Result<Contents, Failure> {
    let wrong = |error| Failure::of(path, error);
    if path.is_dir() {
        return contents(read_folder(path, rules)?, name, rules).map_err(wrong);
    }
    let of_file = |error: std::io::Error| Failure::of(path, error);
    if !std::fs::metadata(path).map_err(of_file)?.is_file() {
        return Err(Failure::of(path, "not a file"));
    }
    let file = BufReader::new(File::open(path).map_err(of_file)?);
    of_archive(file, name, rules).map_err(wrong)
}

/// Reads a gzip-compressed tar file.
pub(crate) fn of_archive(
    archive: impl Read,
    name: String,
    rules: Rules<'_>,
) -> Result<Contents, String> {
    contents(unpack(archive, rules)?, name, rules)
}

/// The kinds of files that have separate size limits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Data,
    Policies,
    Signatures,
    Others,
}

/// Returns the kind of a file and the limit for files of that kind. Returns
/// `None` if the server doesn't read the file. All files of one kind share the
/// limit, in an archive and in a folder.
fn limit(name: &str, rules: Rules<'_>) -> Option<(Sort, usize)> {
    Some(match name {
        ".signatures.json" => (Sort::Signatures, LARGEST_SIGNATURES),
        "data.json" | "data.yaml" | "data.yml" | ".manifest" => (Sort::Data, rules.most),
        name if Kind::of(name) == Some(Kind::Policy) => (Sort::Policies, rules.policies),
        // With keys, every file is read, because a file that isn't in the
        // signature could come from anybody.
        _ if rules.keys.is_some() => (Sort::Others, LARGEST_OTHERS),
        _ => return None,
    })
}

/// Files that a bundle may have, but that this server doesn't support. A bundle
/// with one of them is refused.
const REFUSED: [(&str, &str); 2] = [
    ("policy.wasm", "WebAssembly policies aren't supported"),
    ("patch.json", "delta bundles aren't supported"),
];

fn refuse(names: &[String]) -> Result<(), String> {
    let name = names.last().map(String::as_str);
    if name == Some(".signatures.json") && names.len() > 1 {
        return Err(".signatures.json is in a folder of the bundle".into());
    }
    match REFUSED.iter().find(|(refused, _)| Some(*refused) == name) {
        Some((_, why)) => Err((*why).into()),
        None => Ok(()),
    }
}

/// Returns whether to read a file or folder although its name isn't one that
/// the server uses. Other names that begin with a dot are left out, because a
/// Kubernetes volume has a second copy of its files in such a folder.
pub(crate) fn is_kept(name: &str, is_signed: bool) -> bool {
    matches!(name, ".manifest" | ".signatures.json" | "policy.wasm")
        || is_signed && !name.starts_with('.')
}

fn read_folder(path: &Path, rules: Rules<'_>) -> Result<Vec<Entry>, Failure> {
    let mut entries = Vec::new();
    // The bytes that were read of each kind, in the order of `Sort`.
    let mut sums = [0; 4];
    for file in files_of(path, |name| is_kept(name, rules.keys.is_some()))? {
        refuse(&file.names).map_err(|error| Failure::of(&file.path, error))?;
        let Some((sort, most)) = file.names.last().and_then(|name| limit(name, rules)) else {
            continue;
        };
        let sum = &mut sums[sort as usize];
        let left = most - *sum;
        let bytes = if sort == Sort::Policies {
            files::read_policy(&file.path, left, most)?
        } else {
            files::read_shared(&file.path, left, most)?
        };
        *sum += bytes.len();
        entries.push(Entry {
            bytes,
            names: file.names,
        });
    }
    Ok(entries)
}

/// Reads the files of a gzip-compressed tar file that a bundle can have.
fn unpack(archive: impl Read, rules: Rules<'_>) -> Result<Vec<Entry>, String> {
    let wrong = |error: std::io::Error| error.to_string();
    // Limits the decompressed size before `tar` reads the archive.
    let all = rules
        .most
        .saturating_add(rules.policies)
        .saturating_add(LARGEST_REST);
    let mut archive = tar::Archive::new(MultiGzDecoder::new(archive).take(all as u64));
    let mut entries = Vec::<Entry>::new();
    let mut seen = BTreeSet::<Vec<String>>::new();
    let mut count = 0;
    // The bytes that were read of each kind, in the order of `Sort`.
    let mut sums = [0; 4];
    // The name from a list of properties, for the file that follows.
    let mut long = None::<Vec<u8>>;
    // With `raw`, `tar` doesn't read these lists itself, which it would do
    // whatever their size is.
    for entry in archive.entries().map_err(wrong)?.raw(true) {
        let mut entry = entry.map_err(wrong)?;
        count += 1;
        if count > MOST_FILES {
            return Err(format!("more than {MOST_FILES} files"));
        }
        let kind = entry.header().entry_type();
        if matches!(kind, EntryType::GNULongName | EntryType::XHeader) {
            let mut text = Vec::new();
            let mut list = entry.by_ref().take(LARGEST_PROPERTIES + 1);
            list.read_to_end(&mut text).map_err(wrong)?;
            if text.len() as u64 > LARGEST_PROPERTIES {
                return Err("the properties of a file are over the size limit".into());
            }
            let name = if kind == EntryType::XHeader {
                long_name(&text)?
            } else {
                while text.pop_if(|last| *last == 0).is_some() {}
                Some(text)
            };
            long = name.or(long);
            continue;
        }
        let name = long
            .take()
            .unwrap_or_else(|| entry.header().path_bytes().into_owned());
        let names = names_in(&name)?;
        let limit = names.last().and_then(|name| limit(name, rules));
        match kind {
            EntryType::Regular => {}
            // Without this error, a policy could be left out silently.
            kind if !kind.is_dir() && limit.is_some() => {
                return Err(format!("{} isn't a plain file", names.join("/")));
            }
            _ => continue,
        }
        refuse(&names)?;
        let Some((sort, most)) = limit else {
            continue;
        };
        let sum = &mut sums[sort as usize];
        let mut bytes = Vec::new();
        let left = most.saturating_sub(*sum);
        entry
            .take(left as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(wrong)?;
        if bytes.len() > left && sort == Sort::Policies {
            return Err(too_long(most));
        }
        if bytes.len() > left {
            return Err(format!("{}: over the size limit", names.join("/")));
        }
        *sum += bytes.len();
        if !seen.insert(names.clone()) {
            return Err(format!("{} is there twice", names.join("/")));
        }
        entries.push(Entry { names, bytes });
    }
    // `tar` stops at the end of the archive, before gzip's length and checksum.
    let mut rest = archive.into_inner();
    std::io::copy(&mut rest, &mut std::io::sink()).map_err(wrong)?;
    // If the limit is reached, the text ends there as if the archive ended.
    if rest.limit() == 0 {
        return Err("over the size limit".into());
    }
    Ok(entries)
}

/// Returns the name in a list of properties, if there is one.
fn long_name(list: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut name = None;
    for one in PaxExtensions::new(list) {
        let one = one.map_err(|_| "a file has a broken list of properties")?;
        match one.key_bytes() {
            b"path" => name = Some(one.value_bytes().to_vec()),
            // With these properties, the size in the file's own header is
            // wrong.
            b"size" | b"GNU.sparse.name" | b"GNU.sparse.major" => {
                return Err("sparse files, and files over 8 GiB, aren't supported".into());
            }
            _ => {}
        }
    }
    Ok(name)
}

/// Splits a path in an archive into its names.
fn names_in(path: &[u8]) -> Result<Vec<String>, String> {
    let path = std::str::from_utf8(path).map_err(|_| "a file name isn't UTF-8")?;
    let names = path
        .split('/')
        .filter(|name| !matches!(*name, "" | "."))
        .map(str::to_owned)
        .take(DEEPEST + 2)
        .collect::<Vec<_>>();
    if names.iter().any(|name| name == "..") {
        return Err("a file name has .. in it".into());
    }
    // This is the same depth that a bundle in a folder can have.
    match names.len() > DEEPEST + 1 {
        true => Err(format!("folders nest deeper than {DEEPEST}")),
        false => Ok(names),
    }
}

/// Adds a text and its length to a hash, so that different lists of texts
/// always give different input to the hash.
pub(crate) fn add_text(hash: &mut Context, text: &str) {
    add_bytes(hash, text.as_bytes());
}

fn add_bytes(hash: &mut Context, bytes: &[u8]) {
    hash.update(&(bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

/// Splits a path that is written as in a manifest.
fn root(text: &str) -> Vec<String> {
    text.split('/')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Reads the revision and the roots from a manifest.
fn manifest(text: &str) -> Result<(Option<String>, Roots), String> {
    let wrong = |what: &str| format!(".manifest: {what}");
    let value = json::parse(text).map_err(|_| wrong("not valid JSON"))?;
    if value.entries().is_none() {
        return Err(wrong("not an object"));
    }
    let member = |name: &str| value.get_str(name).filter(|value| !value.is_null());
    let is_empty = |value: &Value| {
        value.items().is_some_and(<[Value]>::is_empty)
            || value
                .entries()
                .is_some_and(|mut entries| entries.next().is_none())
    };
    if member("wasm").is_some_and(|value| !is_empty(value)) {
        return Err(wrong("WebAssembly policies aren't supported"));
    }
    let is_v1 = |version: &Value| json::to_json(version) == "1";
    let versions = member("file_rego_versions").and_then(Value::entries);
    if member("rego_version").is_some_and(|version| !is_v1(version))
        || versions
            .into_iter()
            .flatten()
            .any(|(_, version)| !is_v1(version))
    {
        return Err(wrong("only Rego v1 is supported"));
    }
    let revision = match member("revision") {
        None => None,
        Some(revision) => Some(
            revision
                .as_str()
                .ok_or_else(|| wrong("revision must be a string"))?
                .to_owned(),
        ),
    };
    let roots = match member("roots") {
        None => vec![Vec::new()],
        Some(roots) => {
            let texts = roots
                .items()
                .ok_or_else(|| wrong("roots must be an array"))?
                .iter()
                .map(Value::as_str);
            let roots = texts.map(|text| text.map(root)).collect::<Option<Vec<_>>>();
            roots.ok_or_else(|| wrong("each root must be a string"))?
        }
    };
    let roots = Roots::new(roots).map_err(|root| {
        wrong(&format!(
            "the root {:?} overlaps with another one",
            root.join("/")
        ))
    })?;
    Ok((revision, roots))
}

/// Checks that a bundle is signed if it must be, and that the signature covers
/// all of its files.
fn check_signature(entries: &[Entry], rules: Rules<'_>) -> Result<(), String> {
    let own = entries
        .iter()
        .find(|entry| entry.names == [".signatures.json"]);
    let (keys, own) = match (rules.keys, own) {
        (None, None) => return Ok(()),
        (None, Some(_)) => {
            return Err("the bundle is signed, and there's no bundle-verify-key".into());
        }
        (Some(_), None) => return Err("the bundle isn't signed".into()),
        (Some(keys), Some(own)) => (keys, own),
    };
    let wrong = |error| format!(".signatures.json: {error}");
    let now = seconds().ok_or("the clock is wrong")?;
    let mut listed = keys.verify(own.text()?, now).map_err(wrong)?;
    for entry in entries {
        if entry.names != own.names {
            listed.check(&entry.names, &entry.bytes).map_err(wrong)?;
        }
    }
    listed.finish().map_err(wrong)
}

fn contents(entries: Vec<Entry>, name: String, rules: Rules<'_>) -> Result<Contents, String> {
    let mut data_bytes = 0;
    check_signature(&entries, rules)?;
    let own = entries.iter().find(|entry| entry.names == [".manifest"]);
    let (revision, roots) = match own {
        None => (None, Roots([Vec::new()].into())),
        Some(entry) if entry.bytes.len() > LARGEST_MANIFEST => {
            return Err(".manifest: over the size limit".into());
        }
        Some(entry) => manifest(entry.text()?)?,
    };
    let mut hash = Context::new(&SHA256);
    for entry in &entries {
        add_text(&mut hash, &entry.names.join("/"));
        add_bytes(&mut hash, &entry.bytes);
    }
    let digest = hash.finish();
    let mut contents = Contents {
        bundle: Bundle {
            name,
            revision,
            roots,
        },
        modules: Vec::new(),
        data: Vec::new(),
        most: rules.most,
        digest,
    };
    for entry in entries {
        let shown = entry.names.join("/");
        let Some((file, folders)) = entry.names.split_last() else {
            continue;
        };
        match Kind::of(file) {
            Some(Kind::Policy) => {
                let name = format!("{}/{shown}", contents.bundle.name);
                let module = Module::new(name, entry.text()?);
                // The engine refuses a policy without a package later, with a
                // better message.
                let is_outside = |package: &Vec<String>| !contents.bundle.roots.have(package);
                if module.package.as_ref().is_some_and(is_outside) {
                    return Err(format!(
                        "{shown}: the package is outside the roots of the bundle"
                    ));
                }
                contents.modules.push(module);
            }
            Some(kind) if matches!(file.as_str(), "data.json" | "data.yaml" | "data.yml") => {
                let left = rules.most - data_bytes;
                let (value, bytes) = data_of(kind, entry.text()?, left)
                    .map_err(|error| format!("{shown}: {error}"))?;
                data_bytes += bytes;
                check_inside(folders, &value, &contents.bundle.roots).map_err(|at| {
                    format!("{shown}: the data at /{at} is outside the roots of the bundle")
                })?;
                contents.data.push((folders.to_vec(), value, bytes));
            }
            _ => {}
        }
    }
    Ok(contents)
}

/// Checks that a value has no data outside the roots. The error is the path of
/// the data that is outside.
fn check_inside(at: &[String], value: &Value, roots: &Roots) -> Result<(), String> {
    if roots.have(at) {
        return Ok(());
    }
    let Some(entries) = value.entries().filter(|_| roots.are_below(at)) else {
        return Err(at.join("/"));
    };
    for (key, below) in entries {
        let mut at = at.to_vec();
        at.push(key.as_str().unwrap_or_default().to_owned());
        check_inside(&at, below, roots)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    const RULES: Rules<'static> = Rules {
        most: 1000,
        policies: 1 << 20,
        keys: None,
    };

    /// Returns an archive of files with these types, names, and contents.
    fn packed(files: &[(EntryType, &str, &[u8])]) -> Vec<u8> {
        let to = GzEncoder::new(Vec::new(), Compression::fast());
        let mut to = tar::Builder::new(to);
        for (kind, name, text) in files {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(*kind);
            header.set_size(text.len() as u64);
            header.set_path(name).unwrap();
            header.set_cksum();
            to.append(&header, *text).unwrap();
        }
        to.into_inner().unwrap().finish().unwrap()
    }

    fn property(name: &str, value: &str) -> Vec<u8> {
        let rest = format!(" {name}={value}\n");
        let digits = |length: usize| length.to_string().len();
        let length = rest.len() + digits(rest.len() + digits(rest.len()));
        format!("{length}{rest}").into_bytes()
    }

    #[test]
    fn an_archive_is_what_its_checksum_says() {
        let good = packed(&[(EntryType::Regular, "a.rego", b"package a")]);
        let read = |bytes: &[u8]| unpack(bytes, RULES).map(|entries| entries.len());
        assert_eq!(read(&good), Ok(1));
        // The last eight bytes are the checksum and the length, with four bytes
        // each. A wrong length is reported as a wrong checksum.
        for (at, reason) in [
            (8, "checksum"),
            (5, "checksum"),
            (4, "checksum"),
            (1, "checksum"),
        ] {
            let mut changed = good.clone();
            let place = changed.len() - at;
            changed[place] ^= 1;
            let error = read(&changed).expect_err("a changed byte");
            assert!(error.contains(reason), "{at}: {error}");
        }
        for missing in 1..=8 {
            assert!(read(&good[..good.len() - missing]).is_err(), "{missing}");
        }
        // In gzip, a file can consist of several parts, each with its own
        // checksum. The bytes after the first part here aren't a valid part.
        assert!(read(&[&good[..], b"rest"].concat()).is_err());
    }

    #[test]
    fn an_archive_is_read_with_limits() {
        use EntryType as Type;
        let read = |files: &[(Type, &str, &[u8])]| {
            unpack(&packed(files)[..], RULES).map(|entries| {
                let line =
                    |entry: &Entry| format!("{}={}", entry.names.join("/"), entry.text().unwrap());
                entries.iter().map(line).collect::<Vec<_>>().join(" ")
            })
        };
        let long = "n".repeat(300);
        let pax = property("path", &format!("/./{long}/data.json"));
        let gnu = format!("{long}/data.json\0");
        assert_eq!(
            read(&[
                (Type::Directory, "a", b""),
                (Type::Regular, "a/data.json", b"1"),
                (Type::Regular, "a/README.md", &[0xff; 2000]),
                (Type::Symlink, "a/link", b""),
                (Type::XHeader, "x", &pax),
                (Type::Regular, "short.json", b"2"),
                (Type::Regular, "p.rego", b"3"),
            ]),
            Ok(format!("a/data.json=1 {long}/data.json=2 p.rego=3"))
        );
        assert_eq!(
            read(&[
                (Type::GNULongName, "x", gnu.as_bytes()),
                (Type::Regular, "short", b"2")
            ]),
            Ok(format!("{long}/data.json=2"))
        );
        let deep = property("path", &format!("{}data.json", "a/".repeat(100_000)));
        let many = [property("comment", &"c".repeat(900_000)), pax.clone()].concat();
        let too_many = [many.clone(), many.clone()].concat();
        let sized = property("size", "7");
        for (files, message) in [
            (vec![(Type::Symlink, "deny.rego", &b""[..])], "plain file"),
            (vec![(Type::GNUSparse, "a/data.json", b"1")], "plain file"),
            (
                vec![(Type::XHeader, "x", &deep), (Type::Regular, "y", b"")],
                "deeper",
            ),
            (vec![(Type::XHeader, "x", &too_many)], "properties"),
            (vec![(Type::XHeader, "x", &sized)], "sparse"),
            (vec![(Type::XHeader, "x", b"3 a")], "broken"),
            (vec![(Type::Regular, "data.json", &[b' '; 1001])], "limit"),
            (
                vec![
                    (Type::Regular, "data.json", b"1"),
                    (Type::Regular, "./data.json", b"1"),
                ],
                "twice",
            ),
        ] {
            let error = read(&files).unwrap_err();
            assert!(error.contains(message), "{message}: {error}");
        }
        assert!(read(&[(Type::XHeader, "x", &many), (Type::Regular, "y", b"")]).is_ok());
        let whole = packed(&[(Type::Regular, "p.rego", b"package a")]);
        for end in [0, 1, 20, whole.len() - 20] {
            assert!(unpack(&whole[..end], RULES).is_err(), "{end}");
        }
    }

    #[test]
    fn many_roots_and_files_take_little_time() {
        let started = std::time::Instant::now();
        let all: Vec<_> = (0..100_000)
            .map(|n| vec!["a".into(), format!("{n}")])
            .collect();
        let roots = Roots::new(all).unwrap();
        assert!(roots.have(&root("a/7/x")) && !roots.have(&root("a")) && !roots.have(&root("b")));
        assert!(
            roots.are_below(&root("a")) && roots.are_below(&[]) && !roots.are_below(&root("a/x"))
        );
        let member = |n: usize| (format!("{n}").into(), Value::null());
        let value = Value::object((0..100_000).map(member).collect());
        assert_eq!(check_inside(&root("a"), &value, &roots), Ok(()));
        let names: Vec<_> = (0..MOST_FILES).map(|n| format!("{n}/data.json")).collect();
        let file = |name| (EntryType::Regular, name, &b"1"[..]);
        let files: Vec<_> = names.iter().map(|name| file(name.as_str())).collect();
        assert_eq!(
            unpack(
                &packed(&files)[..],
                Rules {
                    most: 1 << 20,
                    policies: 1 << 20,
                    keys: None
                }
            )
            .unwrap()
            .len(),
            MOST_FILES
        );
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }

    fn load(files: &[(&str, &str)]) -> Result<Contents, String> {
        let entry = |(path, text): &(&str, &str)| Entry {
            names: root(path),
            bytes: (*text).into(),
        };
        contents(files.iter().map(entry).collect(), "b".into(), RULES)
    }

    #[test]
    fn a_bundle_keeps_to_its_roots() {
        let of = |roots: &str| format!(r#"{{"revision":"r1","roots":{roots}}}"#);
        let both = of(r#"["a","d/x"]"#);
        let good = load(&[
            (".manifest", &both),
            ("a/p.rego", "package a.b"),
            ("data.json", r#"{"a":1,"d":{"x":2}}"#),
            ("d/x/y/data.yaml", "1"),
        ])
        .unwrap();
        assert_eq!(good.bundle.revision.as_deref(), Some("r1"));
        assert_eq!(good.modules, [Module::new("b/a/p.rego", "package a.b")]);
        assert_eq!(good.data.len(), 2);
        for wrong in [
            ("p.rego", "package d"),
            ("p.rego", "package d[`y`]"),
            ("p.rego", "package d[ # c\n\"y\"]"),
            ("p.rego", "package data.a"),
            ("data.json", r#"{"d":{"y":1}}"#),
            ("data.json", r#"{"d":1}"#),
            ("e/data.json", "1"),
        ] {
            assert!(
                load(&[(".manifest", &both), wrong])
                    .unwrap_err()
                    .contains("outside"),
                "{wrong:?}"
            );
        }
        assert!(load(&[plain(), ("data.json", r#"{"any":1}"#)]).is_ok());
        for wrong in [
            of(r#"["a","a/b"]"#),
            of(r#"["","a"]"#),
            of("1"),
            of("[1]"),
            "[]".into(),
            "{".into(),
            r#"{"rego_version":0}"#.into(),
            r#"{"file_rego_versions":{"/a.rego":0}}"#.into(),
            r#"{"wasm":[{"entrypoint":"a"}]}"#.into(),
            r#"{"revision":1}"#.into(),
        ] {
            assert!(load(&[(".manifest", &wrong)]).is_err(), "{wrong}");
        }
    }

    fn plain() -> (&'static str, &'static str) {
        (
            ".manifest",
            r#"{"rego_version":1,"wasm":[],"metadata":{"a":1}}"#,
        )
    }

    #[test]
    fn a_change_below_or_above_a_root_is_the_bundles() {
        let bundle = Bundle {
            name: "b".into(),
            revision: None,
            roots: Roots([root("a/b")].into()),
        };
        for path in ["a/b", "a/b/c", "a", ""] {
            assert!(bundle.owns(&root(path)), "{path}");
        }
        for path in ["b", "a/c", "a/bc"] {
            assert!(!bundle.owns(&root(path)), "{path}");
        }
    }
}
