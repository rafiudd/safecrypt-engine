//! Native NFSv3 server exposing a SafeCrypt vault — the macOS counterpart of
//! the Dokan interceptor in `bin/vault_mount.rs`.
//!
//! Both are thin adapters over the same platform-neutral `browse` API, so
//! encryption, filename handling and on-disk layout are identical across
//! platforms; only the interceptor differs.
//!
//! NFS rather than FUSE, and native rather than CBFS:
//!
//! * macOS ships an NFS client in the base system, so a vault mounts with no
//!   kernel extension, no Reduced Security and no reboot — none of which are
//!   available on Apple silicon without reconfiguring the machine.
//! * The server is pure Rust, so there is no licensed SDK and no runtime
//!   library to redistribute alongside the binary.
//!
//! NFS addresses files by `fileid`, so this keeps a table mapping ids to the
//! vault's own addressing (a parent directory ID plus a name), assigning ids
//! lazily as paths are looked up.

use crate::browse::{self, DirEntry as VaultEntry};
use crate::vault::Vault;
use async_trait::async_trait;
use nfsserve::nfs::{
    fattr3, fileid3, filename3, ftype3, nfspath3, nfsstat3, nfstime3, sattr3, specdata3,
};
use nfsserve::vfs::{DirEntry, NFSFileSystem, ReadDirResult, VFSCapabilities};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// NFS reserves fileid 0, so the root gets 1.
const ROOT_ID: fileid3 = 1;

const BLOCK_SIZE: u64 = 4096;

/// What a fileid refers to inside the vault.
#[derive(Clone, Debug)]
struct Node {
    /// Directory ID of the *containing* directory. The empty string is the
    /// vault root, matching `browse`'s own convention.
    parent_dir_id: String,
    /// Entry name within that directory. Empty for the root itself.
    name: String,
    /// For directories, the directory's own ID; `None` for files.
    dir_id: Option<String>,
}

impl Node {
    fn is_dir(&self) -> bool {
        self.dir_id.is_some()
    }
}

struct Ids {
    nodes: HashMap<fileid3, Node>,
    /// (parent_dir_id, name) -> fileid, so repeated lookups of one path return
    /// a stable id. NFS clients cache aggressively and assume this.
    by_key: HashMap<(String, String), fileid3>,
    next: fileid3,
}

impl Ids {
    fn new() -> Self {
        let mut nodes = HashMap::new();
        nodes.insert(
            ROOT_ID,
            Node {
                parent_dir_id: String::new(),
                name: String::new(),
                dir_id: Some(String::new()),
            },
        );
        Self { nodes, by_key: HashMap::new(), next: ROOT_ID + 1 }
    }

    fn get(&self, id: fileid3) -> Option<Node> {
        self.nodes.get(&id).cloned()
    }

    fn intern(&mut self, parent_dir_id: &str, entry: &VaultEntry) -> fileid3 {
        let key = (parent_dir_id.to_string(), entry.name.clone());

        if let Some(&id) = self.by_key.get(&key) {
            // An entry can change kind (deleted, then recreated as the other
            // kind) — refresh rather than serve a stale answer.
            if let Some(n) = self.nodes.get_mut(&id) {
                n.dir_id = entry.dir_id.clone();
            }
            return id;
        }

        let id = self.next;
        self.next += 1;
        self.nodes.insert(
            id,
            Node {
                parent_dir_id: parent_dir_id.to_string(),
                name: entry.name.clone(),
                dir_id: entry.dir_id.clone(),
            },
        );
        self.by_key.insert(key, id);
        id
    }

    fn forget(&mut self, parent_dir_id: &str, name: &str) {
        if let Some(id) = self.by_key.remove(&(parent_dir_id.to_string(), name.to_string())) {
            self.nodes.remove(&id);
        }
    }

    /// Re-keys an id after a rename, so a client holding it keeps resolving to
    /// the same file in its new location.
    fn rekey(&mut self, old_parent: &str, old_name: &str, new_parent: &str, new_name: &str) {
        if let Some(id) = self.by_key.remove(&(old_parent.to_string(), old_name.to_string())) {
            if let Some(n) = self.nodes.get_mut(&id) {
                n.parent_dir_id = new_parent.to_string();
                n.name = new_name.to_string();
            }
            self.by_key.insert((new_parent.to_string(), new_name.to_string()), id);
        }
    }
}

pub struct VaultNfs {
    vault: Vault,
    ids: Mutex<Ids>,
    uid: u32,
    gid: u32,
}

impl VaultNfs {
    pub fn new(vault: Vault) -> Self {
        Self {
            vault,
            ids: Mutex::new(Ids::new()),
            // SAFETY: getuid/getgid cannot fail and touch no shared state.
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        }
    }

    fn now() -> nfstime3 {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        nfstime3 { seconds: secs as u32, nseconds: 0 }
    }

    fn attr(&self, id: fileid3, is_dir: bool, size: u64) -> fattr3 {
        let t = Self::now();
        fattr3 {
            ftype: if is_dir { ftype3::NF3DIR } else { ftype3::NF3REG },
            // Owner-only: a mounted vault's decrypted contents must not be
            // readable by other users on the machine.
            mode: if is_dir { 0o700 } else { 0o600 },
            nlink: if is_dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            size,
            used: size.div_ceil(BLOCK_SIZE) * BLOCK_SIZE,
            rdev: specdata3::default(),
            fsid: 0,
            fileid: id,
            atime: t,
            mtime: t,
            ctime: t,
        }
    }

    fn node(&self, id: fileid3) -> Result<Node, nfsstat3> {
        self.ids.lock().unwrap().get(id).ok_or(nfsstat3::NFS3ERR_NOENT)
    }

    /// Plaintext size of an entry, resolved through the vault rather than the
    /// encrypted file's length on disk.
    fn size_of(&self, node: &Node) -> u64 {
        if node.is_dir() {
            return 0;
        }
        browse::file_size(&self.vault, &node.parent_dir_id, &node.name).unwrap_or(0)
    }

    fn entry_named(&self, dir_id: &str, name: &str) -> Option<VaultEntry> {
        browse::list_entries(&self.vault, dir_id)
            .ok()?
            .into_iter()
            .find(|e| e.name == name)
    }
}

fn name_to_string(f: &filename3) -> Result<String, nfsstat3> {
    std::str::from_utf8(f)
        .map(|s| s.to_string())
        .map_err(|_| nfsstat3::NFS3ERR_INVAL)
}

/// Metadata files macOS writes beside real ones, which have no business
/// inside a vault.
///
/// NFSv3 has no extended attributes, so macOS falls back to AppleDouble: it
/// writes a "._name" sidecar carrying things like com.apple.provenance, and a
/// .DS_Store per folder for Finder's window state. Inside a vault they are
/// encrypted like real content and surface as junk in every other client -
/// five appeared in an iOS vault after a single Finder visit here.
///
/// Refusing them at the server is the only lever that works. noappledouble is
/// a FUSE option; mount_nfs answers "option not known" and mounts anyway.
fn is_macos_metadata(name: &str) -> bool {
    name == ".DS_Store" || name.starts_with("._")
}

impl VaultNfs {
    /// Create is refused rather than accepted-and-discarded. Silently
    /// swallowing the write would have Finder believe the sidecar exists, and
    /// the read that follows would fail more confusingly than the write did.
    /// Finder treats these as best-effort and carries on.
    fn reject_metadata(name: &str) -> Result<(), nfsstat3> {
        if is_macos_metadata(name) {
            return Err(nfsstat3::NFS3ERR_PERM);
        }
        Ok(())
    }
}

#[async_trait]
impl NFSFileSystem for VaultNfs {
    fn root_dir(&self) -> fileid3 {
        ROOT_ID
    }

    fn capabilities(&self) -> VFSCapabilities {
        VFSCapabilities::ReadWrite
    }

    async fn lookup(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3> {
        let name = name_to_string(filename)?;
        let node = self.node(dirid)?;
        let dir_id = node.dir_id.clone().ok_or(nfsstat3::NFS3ERR_NOTDIR)?;

        // "." and ".." are the server's job; the vault doesn't store them.
        if name == "." {
            return Ok(dirid);
        }
        if name == ".." {
            return Ok(ROOT_ID);
        }

        let entry = self.entry_named(&dir_id, &name).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        Ok(self.ids.lock().unwrap().intern(&dir_id, &entry))
    }

    async fn getattr(&self, id: fileid3) -> Result<fattr3, nfsstat3> {
        let node = self.node(id)?;
        let size = self.size_of(&node);
        Ok(self.attr(id, node.is_dir(), size))
    }

    async fn setattr(&self, id: fileid3, setattr: sattr3) -> Result<fattr3, nfsstat3> {
        let node = self.node(id)?;

        // Only size changes are meaningful: mode/uid/gid are fixed by policy
        // (owner-only), and the vault stores no per-entry timestamps.
        if let nfsserve::nfs::set_size3::size(new_size) = setattr.size {
            if !node.is_dir() {
                let mut stream = browse::open_stream(&self.vault, &node.parent_dir_id, &node.name)
                    .map_err(|_| nfsstat3::NFS3ERR_IO)?;
                stream.set_len(new_size).map_err(|_| nfsstat3::NFS3ERR_IO)?;
            }
        }

        let size = self.size_of(&node);
        Ok(self.attr(id, node.is_dir(), size))
    }

    async fn read(&self, id: fileid3, offset: u64, count: u32) -> Result<(Vec<u8>, bool), nfsstat3> {
        let node = self.node(id)?;
        if node.is_dir() {
            return Err(nfsstat3::NFS3ERR_ISDIR);
        }

        let mut stream = browse::open_stream(&self.vault, &node.parent_dir_id, &node.name)
            .map_err(|_| nfsstat3::NFS3ERR_IO)?;

        let mut buf = vec![0u8; count as usize];
        let n = stream.read_at(offset, &mut buf).map_err(|_| nfsstat3::NFS3ERR_IO)?;
        buf.truncate(n);

        // eof when the read came up short of what was asked for.
        Ok((buf, n < count as usize))
    }

    async fn write(&self, id: fileid3, offset: u64, data: &[u8]) -> Result<fattr3, nfsstat3> {
        let node = self.node(id)?;
        if node.is_dir() {
            return Err(nfsstat3::NFS3ERR_ISDIR);
        }

        let mut stream = browse::open_stream(&self.vault, &node.parent_dir_id, &node.name)
            .map_err(|_| nfsstat3::NFS3ERR_IO)?;
        stream.write_at(offset, data).map_err(|_| nfsstat3::NFS3ERR_IO)?;

        let size = self.size_of(&node);
        Ok(self.attr(id, false, size))
    }

    async fn create(
        &self,
        dirid: fileid3,
        filename: &filename3,
        _attr: sattr3,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        let name = name_to_string(filename)?;
        Self::reject_metadata(&name)?;
        let node = self.node(dirid)?;
        let dir_id = node.dir_id.clone().ok_or(nfsstat3::NFS3ERR_NOTDIR)?;

        browse::create_file(&self.vault, &dir_id, &name, &[]).map_err(|_| nfsstat3::NFS3ERR_IO)?;

        let entry = VaultEntry { name, is_dir: false, size: 0, dir_id: None };
        let id = self.ids.lock().unwrap().intern(&dir_id, &entry);
        Ok((id, self.attr(id, false, 0)))
    }

    async fn create_exclusive(
        &self,
        dirid: fileid3,
        filename: &filename3,
    ) -> Result<fileid3, nfsstat3> {
        let name = name_to_string(filename)?;
        Self::reject_metadata(&name)?;
        let node = self.node(dirid)?;
        let dir_id = node.dir_id.clone().ok_or(nfsstat3::NFS3ERR_NOTDIR)?;

        // Exclusive create must fail if the name is already taken.
        if browse::file_exists(&self.vault, &dir_id, &name) {
            return Err(nfsstat3::NFS3ERR_EXIST);
        }
        browse::create_file(&self.vault, &dir_id, &name, &[]).map_err(|_| nfsstat3::NFS3ERR_IO)?;

        let entry = VaultEntry { name, is_dir: false, size: 0, dir_id: None };
        Ok(self.ids.lock().unwrap().intern(&dir_id, &entry))
    }

    async fn mkdir(
        &self,
        dirid: fileid3,
        dirname: &filename3,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        let name = name_to_string(dirname)?;
        Self::reject_metadata(&name)?;
        let node = self.node(dirid)?;
        let dir_id = node.dir_id.clone().ok_or(nfsstat3::NFS3ERR_NOTDIR)?;

        let new_id =
            browse::create_folder(&self.vault, &dir_id, &name).map_err(|_| nfsstat3::NFS3ERR_IO)?;

        let entry = VaultEntry { name, is_dir: true, size: 0, dir_id: Some(new_id) };
        let id = self.ids.lock().unwrap().intern(&dir_id, &entry);
        Ok((id, self.attr(id, true, 0)))
    }

    async fn remove(&self, dirid: fileid3, filename: &filename3) -> Result<(), nfsstat3> {
        let name = name_to_string(filename)?;
        let node = self.node(dirid)?;
        let dir_id = node.dir_id.clone().ok_or(nfsstat3::NFS3ERR_NOTDIR)?;

        let entry = self.entry_named(&dir_id, &name).ok_or(nfsstat3::NFS3ERR_NOENT)?;

        // NFS uses one call for files and directories; a non-empty directory
        // must report NOTEMPTY rather than a generic failure.
        let child = entry.dir_id.clone();
        if let Some(child_id) = &child {
            match browse::dir_is_empty(&self.vault, child_id) {
                Ok(true) => {}
                Ok(false) => return Err(nfsstat3::NFS3ERR_NOTEMPTY),
                Err(_) => return Err(nfsstat3::NFS3ERR_IO),
            }
        }

        browse::delete_entry(&self.vault, &dir_id, &name, child.as_deref())
            .map_err(|_| nfsstat3::NFS3ERR_IO)?;

        self.ids.lock().unwrap().forget(&dir_id, &name);
        Ok(())
    }

    async fn rename(
        &self,
        from_dirid: fileid3,
        from_filename: &filename3,
        to_dirid: fileid3,
        to_filename: &filename3,
    ) -> Result<(), nfsstat3> {
        let from_name = name_to_string(from_filename)?;
        let to_name = name_to_string(to_filename)?;

        let from_dir = self.node(from_dirid)?.dir_id.clone().ok_or(nfsstat3::NFS3ERR_NOTDIR)?;
        let to_dir = self.node(to_dirid)?.dir_id.clone().ok_or(nfsstat3::NFS3ERR_NOTDIR)?;

        browse::rename_entry(&self.vault, &from_dir, &from_name, &to_dir, &to_name)
            .map_err(|_| nfsstat3::NFS3ERR_IO)?;

        self.ids.lock().unwrap().rekey(&from_dir, &from_name, &to_dir, &to_name);
        Ok(())
    }

    async fn readdir(
        &self,
        dirid: fileid3,
        start_after: fileid3,
        max_entries: usize,
    ) -> Result<ReadDirResult, nfsstat3> {
        let node = self.node(dirid)?;
        let dir_id = node.dir_id.clone().ok_or(nfsstat3::NFS3ERR_NOTDIR)?;

        // Hidden, not deleted. A vault written before this existed still holds
        // sidecars, and they should not be shown as though they were the
        // user's files. lookup and remove still resolve them, so `rm ._foo`
        // from a terminal continues to work for cleaning one out.
        let entries: Vec<_> = browse::list_entries(&self.vault, &dir_id)
            .map_err(|_| nfsstat3::NFS3ERR_IO)?
            .into_iter()
            .filter(|e| !is_macos_metadata(&e.name))
            .collect();

        // Assign ids up front so the resume point can be located by id.
        let ids: Vec<fileid3> = {
            let mut table = self.ids.lock().unwrap();
            entries.iter().map(|e| table.intern(&dir_id, e)).collect()
        };

        let begin = if start_after == 0 {
            0
        } else {
            match ids.iter().position(|&i| i == start_after) {
                Some(p) => p + 1,
                // A resume point we no longer recognise (the directory changed
                // under the client) — restart rather than fail the listing.
                None => 0,
            }
        };

        let mut out = Vec::new();
        let mut end = true;
        for (entry, &id) in entries.iter().zip(ids.iter()).skip(begin) {
            if out.len() >= max_entries {
                end = false;
                break;
            }
            out.push(DirEntry {
                fileid: id,
                name: entry.name.as_bytes().into(),
                attr: self.attr(id, entry.is_dir, entry.size),
            });
        }

        Ok(ReadDirResult { entries: out, end })
    }

    async fn symlink(
        &self,
        _dirid: fileid3,
        _linkname: &filename3,
        _symlink: &nfspath3,
        _attr: &sattr3,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        // The vault format has no symlink representation, so refuse rather
        // than silently creating a regular file in its place.
        Err(nfsstat3::NFS3ERR_NOTSUPP)
    }

    async fn readlink(&self, _id: fileid3) -> Result<nfspath3, nfsstat3> {
        Err(nfsstat3::NFS3ERR_NOTSUPP)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> VaultEntry {
        VaultEntry { name: name.into(), is_dir: false, size: 0, dir_id: None }
    }
    fn dir(name: &str, id: &str) -> VaultEntry {
        VaultEntry { name: name.into(), is_dir: true, size: 0, dir_id: Some(id.into()) }
    }

    #[test]
    fn root_is_a_directory_with_a_non_reserved_id() {
        let t = Ids::new();
        let root = t.get(ROOT_ID).expect("root must exist");
        assert!(root.is_dir());
        assert_eq!(root.dir_id.as_deref(), Some(""), "root maps to the vault root id");
        assert_ne!(ROOT_ID, 0, "NFS reserves fileid 0");
    }

    #[test]
    fn ids_are_stable_across_lookups() {
        let mut t = Ids::new();
        assert_eq!(
            t.intern("", &file("a.txt")),
            t.intern("", &file("a.txt")),
            "NFS clients cache ids and assume they are stable"
        );
    }

    #[test]
    fn same_name_in_two_directories_gets_distinct_ids() {
        let mut t = Ids::new();
        assert_ne!(t.intern("", &file("a.txt")), t.intern("d1", &file("a.txt")));
    }

    #[test]
    fn recreated_entry_refreshes_its_kind() {
        let mut t = Ids::new();
        let id = t.intern("", &file("thing"));
        assert!(!t.get(id).unwrap().is_dir());
        assert_eq!(t.intern("", &dir("thing", "d9")), id);
        assert!(t.get(id).unwrap().is_dir(), "kind must not go stale");
    }

    #[test]
    fn forget_removes_both_mappings() {
        let mut t = Ids::new();
        let id = t.intern("", &file("gone"));
        t.forget("", "gone");
        assert!(t.get(id).is_none());
        assert_ne!(t.intern("", &file("gone")), id, "a new file gets a fresh id");
    }

    #[test]
    fn rename_moves_the_id_rather_than_orphaning_it() {
        let mut t = Ids::new();
        let id = t.intern("", &file("old"));
        t.rekey("", "old", "d2", "new");

        let n = t.get(id).expect("id survives");
        assert_eq!((n.parent_dir_id.as_str(), n.name.as_str()), ("d2", "new"));
        assert_eq!(t.intern("d2", &file("new")), id);
        assert_ne!(t.intern("", &file("old")), id, "old path no longer maps to it");
    }
}
