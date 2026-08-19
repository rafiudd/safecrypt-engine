//! Chunk-level streaming access to an encrypted file, instead of
//! materializing the whole plaintext (and whole ciphertext) in memory.
//!
//! This is what `vault_mount.rs` needs to handle large files: the
//! previous whole-file-buffered design held roughly 2x the file size in
//! RAM at once (plaintext buffer + encrypted output buffer) and broke
//! down around 2GB on a 16GB-RAM machine — see the performance report.
//! The on-disk format (`header.rs` + `stream.rs`'s independently
//! encrypted 32KB chunks) already supports random access; this module is
//! what actually exercises that instead of decrypt-everything-then-slice.
//!
//! Peak memory per open file here is O(1) — one or two 32KB chunk
//! buffers — regardless of file size.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::header::{FileHeader, HEADER_SIZE};
use crate::stream::{
    decrypt_chunk, encrypt_chunk, plaintext_size, CHUNK_MAC_SIZE, CHUNK_NONCE_SIZE,
    CHUNK_PAYLOAD_SIZE,
};

/// FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE — without this,
/// a Dokan delete-on-close (or a plain rename) issued while this handle
/// is still open would fail: Rust's default Windows file open doesn't
/// share delete access, but a filesystem's open handles routinely
/// outlive individual Dokan operations.
#[cfg(windows)]
fn open_options() -> OpenOptions {
    use std::os::windows::fs::OpenOptionsExt;
    let mut opts = OpenOptions::new();
    opts.share_mode(0x00000001 | 0x00000002 | 0x00000004);
    opts
}

#[cfg(not(windows))]
fn open_options() -> OpenOptions {
    OpenOptions::new()
}

/// Write `buf` at `offset` without touching the file's shared cursor —
/// unlike `Seek`+`Write`, this is safe to call concurrently from multiple
/// threads on the same `File` (see `write_full_chunks_parallel`).
#[cfg(windows)]
fn positioned_write(file: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "wrote 0 bytes"));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}
#[cfg(unix)]
fn positioned_write(file: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.write_at(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "wrote 0 bytes"));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

/// Read into `buf` at `offset` without touching the file's shared cursor,
/// same reasoning as `positioned_write`. Returns bytes actually read —
/// short if `offset` is near/at EOF, same as a plain `read`.
#[cfg(windows)]
fn positioned_read(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;
    let mut filled = 0usize;
    loop {
        match file.seek_read(&mut buf[filled..], offset + filled as u64) {
            Ok(0) => return Ok(filled),
            Ok(n) => {
                filled += n;
                if filled == buf.len() {
                    return Ok(filled);
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
#[cfg(unix)]
fn positioned_read(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut filled = 0usize;
    loop {
        match file.read_at(&mut buf[filled..], offset + filled as u64) {
            Ok(0) => return Ok(filled),
            Ok(n) => {
                filled += n;
                if filled == buf.len() {
                    return Ok(filled);
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Chunks are independently encrypted/MAC'd (the chunk index feeds the
/// MAC, but nothing chains between chunks), so processing several at once
/// across threads produces byte-identical output to doing them one at a
/// time — this is purely a throughput optimization, not a format change.
/// Worth doing because HMAC-SHA256 (not AES-CTR, not disk I/O) is the
/// actual bottleneck on this hardware — see the performance report.
const PARALLEL_CHUNK_THRESHOLD: usize = 4;

pub struct StreamCipherFile {
    file: File,
    header: FileHeader,
    mac_key: [u8; 32],
    /// Bytes before the crypto header — 0 for a normal `.c9r` file, or
    /// `4 + real_encrypted_name.len()` for a shortened `.c9s` file (see
    /// `browse.rs`'s `wrap_shortened`).
    base_offset: u64,
    /// Current plaintext length, tracked incrementally.
    len: u64,
}

impl StreamCipherFile {
    /// Create a brand-new empty encrypted file, writing just the header
    /// (after `base_offset` bytes of caller-supplied prefix, if any —
    /// the caller is responsible for having already written that prefix).
    pub fn create(
        path: &Path,
        encrypt_key: &[u8; 32],
        mac_key: &[u8; 32],
        base_offset: u64,
    ) -> Result<Self, String> {
        let header = FileHeader::new();
        let header_bytes = header.marshal(encrypt_key, mac_key)?;
        let mut file = open_options()
            .create(true)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("create: {e}"))?;
        file.seek(SeekFrom::Start(base_offset))
            .map_err(|e| format!("seek: {e}"))?;
        file.write_all(&header_bytes)
            .map_err(|e| format!("write header: {e}"))?;
        file.set_len(base_offset + HEADER_SIZE as u64)
            .map_err(|e| format!("truncate new file: {e}"))?;
        Ok(Self {
            file,
            header,
            mac_key: *mac_key,
            base_offset,
            len: 0,
        })
    }

    /// Open an existing encrypted file for streaming read/write.
    pub fn open(
        path: &Path,
        encrypt_key: &[u8; 32],
        mac_key: &[u8; 32],
        base_offset: u64,
    ) -> Result<Self, String> {
        let mut file = open_options()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("open: {e}"))?;
        file.seek(SeekFrom::Start(base_offset))
            .map_err(|e| format!("seek: {e}"))?;
        let mut header_bytes = [0u8; HEADER_SIZE];
        file.read_exact(&mut header_bytes)
            .map_err(|e| format!("read header: {e}"))?;
        let header = FileHeader::unmarshal(&header_bytes, encrypt_key, mac_key)?;
        let total_len = file.metadata().map_err(|e| format!("stat: {e}"))?.len();
        let ciphertext_content_len = total_len.saturating_sub(base_offset);
        let len = plaintext_size(ciphertext_content_len)?;
        Ok(Self {
            file,
            header,
            mac_key: *mac_key,
            base_offset,
            len,
        })
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    fn chunk_offset_on_disk(&self, chunk_num: u64) -> u64 {
        self.base_offset + HEADER_SIZE as u64 + chunk_num * (CHUNK_NONCE_SIZE + CHUNK_PAYLOAD_SIZE + CHUNK_MAC_SIZE) as u64
    }

    /// Read and decrypt one chunk by index. Empty if the chunk doesn't
    /// exist yet (past current EOF).
    ///
    /// A chunk inside a *hole* — a region the logical length covers but
    /// nothing was ever written to (see `set_len`'s sparse growth) —
    /// reads back as plaintext zeros rather than erroring. Holes are
    /// identified by their raw bytes being absent (short read) or all
    /// zero, which a real chunk never is: every chunk carries a random
    /// 16-byte nonce plus a MAC, so all-zero ciphertext is not a value
    /// `encrypt_chunk` can produce.
    fn read_chunk(&mut self, chunk_num: u64) -> Result<Vec<u8>, String> {
        let chunk_start = chunk_num * CHUNK_PAYLOAD_SIZE as u64;
        if chunk_start >= self.len {
            return Ok(Vec::new());
        }
        let this_chunk_plain_len =
            std::cmp::min(CHUNK_PAYLOAD_SIZE as u64, self.len - chunk_start) as usize;
        let encrypted_len = this_chunk_plain_len + CHUNK_NONCE_SIZE + CHUNK_MAC_SIZE;
        let mut buf = vec![0u8; encrypted_len];
        self.file
            .seek(SeekFrom::Start(self.chunk_offset_on_disk(chunk_num)))
            .map_err(|e| format!("seek: {e}"))?;

        let mut filled = 0usize;
        loop {
            match self.file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => {
                    filled += n;
                    if filled == encrypted_len {
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read chunk {chunk_num}: {e}")),
            }
        }

        if filled < encrypted_len || buf.iter().all(|&b| b == 0) {
            return Ok(vec![0u8; this_chunk_plain_len]);
        }

        decrypt_chunk(
            &buf,
            chunk_num,
            false,
            &self.header.content_key,
            &self.header.nonce,
            &self.mac_key,
        )
    }

    fn write_chunk(&mut self, chunk_num: u64, plaintext: &[u8]) -> Result<(), String> {
        let encrypted = encrypt_chunk(
            plaintext,
            chunk_num,
            false,
            &self.header.content_key,
            &self.header.nonce,
            &self.mac_key,
        )?;
        self.file
            .seek(SeekFrom::Start(self.chunk_offset_on_disk(chunk_num)))
            .map_err(|e| format!("seek: {e}"))?;
        self.file
            .write_all(&encrypted)
            .map_err(|e| format!("write chunk {chunk_num}: {e}"))?;
        Ok(())
    }

    /// Read up to `buf.len()` plaintext bytes starting at `offset`.
    /// Returns bytes actually read (0 at/after EOF).
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        if offset >= self.len {
            return Ok(0);
        }
        let to_read = std::cmp::min(buf.len() as u64, self.len - offset) as usize;

        let mut pos = offset;
        let mut written = 0usize;

        // Fast path: decrypt as many chunk-aligned FULL chunks as
        // possible in parallel across threads before falling back to the
        // sequential path for the remainder. Deliberately excludes the
        // file's own final chunk when it's short (`self.len` isn't
        // chunk-aligned) — that one needs read_chunk's
        // this_chunk_plain_len handling, not a blind full-chunk read.
        if pos % CHUNK_PAYLOAD_SIZE as u64 == 0 {
            let full_chunk_region_end =
                (self.len / CHUNK_PAYLOAD_SIZE as u64) * CHUNK_PAYLOAD_SIZE as u64;
            let read_end = offset + to_read as u64;
            let parallel_end = std::cmp::min(read_end, full_chunk_region_end);
            if parallel_end > pos {
                let full_chunks = ((parallel_end - pos) / CHUNK_PAYLOAD_SIZE as u64) as usize;
                if full_chunks >= PARALLEL_CHUNK_THRESHOLD {
                    let n = full_chunks * CHUNK_PAYLOAD_SIZE;
                    self.read_full_chunks_parallel(pos, &mut buf[written..written + n])?;
                    written += n;
                    pos += n as u64;
                }
            }
        }

        while written < to_read {
            let chunk_num = pos / CHUNK_PAYLOAD_SIZE as u64;
            let chunk_off = (pos % CHUNK_PAYLOAD_SIZE as u64) as usize;
            let chunk = self.read_chunk(chunk_num)?;
            if chunk_off >= chunk.len() {
                break;
            }
            let n = std::cmp::min(to_read - written, chunk.len() - chunk_off);
            buf[written..written + n].copy_from_slice(&chunk[chunk_off..chunk_off + n]);
            written += n;
            pos += n as u64;
        }
        Ok(written)
    }

    /// Decrypts `buf.len() / CHUNK_PAYLOAD_SIZE` whole chunks starting at
    /// `offset` (must be chunk-aligned, `buf.len()` must be a multiple of
    /// `CHUNK_PAYLOAD_SIZE`) across multiple threads. See the
    /// `PARALLEL_CHUNK_THRESHOLD` doc comment for why this is safe.
    fn read_full_chunks_parallel(&self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let num_chunks = buf.len() / CHUNK_PAYLOAD_SIZE;
        let start_chunk = offset / CHUNK_PAYLOAD_SIZE as u64;
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(num_chunks)
            .max(1);
        let per_worker_chunks = num_chunks.div_ceil(workers);
        let stride = per_worker_chunks * CHUNK_PAYLOAD_SIZE;

        let content_key = &self.header.content_key;
        let header_nonce = &self.header.nonce;
        let mac_key = &self.mac_key;
        let file = &self.file;
        let base_offset = self.base_offset;

        let error: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
        let error_ref = &error;

        std::thread::scope(|scope| {
            for (w, worker_buf) in buf.chunks_mut(stride).enumerate() {
                let base_chunk_num = start_chunk + (w * per_worker_chunks) as u64;
                scope.spawn(move || {
                    for (i, chunk_buf) in worker_buf.chunks_mut(CHUNK_PAYLOAD_SIZE).enumerate() {
                        let chunk_num = base_chunk_num + i as u64;
                        let disk_offset = base_offset
                            + HEADER_SIZE as u64
                            + chunk_num
                                * (CHUNK_NONCE_SIZE + CHUNK_PAYLOAD_SIZE + CHUNK_MAC_SIZE) as u64;
                        let encrypted_len = chunk_buf.len() + CHUNK_NONCE_SIZE + CHUNK_MAC_SIZE;
                        let mut raw = vec![0u8; encrypted_len];
                        let result = positioned_read(file, &mut raw, disk_offset)
                            .map_err(|e| format!("read chunk {chunk_num}: {e}"))
                            .and_then(|filled| {
                                if filled < encrypted_len || raw.iter().all(|&b| b == 0) {
                                    chunk_buf.fill(0);
                                    return Ok(());
                                }
                                decrypt_chunk(&raw, chunk_num, false, content_key, header_nonce, mac_key)
                                    .map(|plain| chunk_buf.copy_from_slice(&plain))
                            });
                        if let Err(e) = result {
                            let mut guard = error_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                            return;
                        }
                    }
                });
            }
        });

        match error.into_inner().unwrap() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Encrypts `data.len() / CHUNK_PAYLOAD_SIZE` whole chunks starting
    /// at `offset` (must be chunk-aligned, `data.len()` must be a
    /// multiple of `CHUNK_PAYLOAD_SIZE`) across multiple threads and
    /// writes each directly to its final position. Always a full
    /// overwrite of each chunk — never a read-modify-write — same as the
    /// sequential path's `chunk_off == 0 && n == CHUNK_PAYLOAD_SIZE` case.
    fn write_full_chunks_parallel(&self, offset: u64, data: &[u8]) -> Result<(), String> {
        let num_chunks = data.len() / CHUNK_PAYLOAD_SIZE;
        let start_chunk = offset / CHUNK_PAYLOAD_SIZE as u64;
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(num_chunks)
            .max(1);
        let per_worker = num_chunks.div_ceil(workers);

        let content_key = &self.header.content_key;
        let header_nonce = &self.header.nonce;
        let mac_key = &self.mac_key;
        let file = &self.file;
        let base_offset = self.base_offset;

        let error: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
        let error_ref = &error;

        std::thread::scope(|scope| {
            for (w, data_chunk) in data.chunks(per_worker * CHUNK_PAYLOAD_SIZE).enumerate() {
                let base_chunk_num = start_chunk + (w * per_worker) as u64;
                scope.spawn(move || {
                    for (i, plain) in data_chunk.chunks(CHUNK_PAYLOAD_SIZE).enumerate() {
                        let chunk_num = base_chunk_num + i as u64;
                        let result = encrypt_chunk(plain, chunk_num, false, content_key, header_nonce, mac_key)
                            .and_then(|encrypted| {
                                let disk_offset = base_offset
                                    + HEADER_SIZE as u64
                                    + chunk_num
                                        * (CHUNK_NONCE_SIZE + CHUNK_PAYLOAD_SIZE + CHUNK_MAC_SIZE) as u64;
                                positioned_write(file, &encrypted, disk_offset)
                                    .map_err(|e| format!("write chunk {chunk_num}: {e}"))
                            });
                        if let Err(e) = result {
                            let mut guard = error_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                            return;
                        }
                    }
                });
            }
        });

        match error.into_inner().unwrap() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Write `data` at `offset`. Zero-fills any gap if `offset` is past
    /// the current end (sparse write), matching normal file semantics.
    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        if offset > self.len {
            self.set_len(offset)?;
        }

        let mut offset = offset;
        let mut data = data;

        // Fast path: same reasoning as read_at's — encrypt/write as many
        // chunk-aligned full chunks as possible in parallel, then let the
        // existing sequential loop handle whatever partial chunk is left.
        if offset % CHUNK_PAYLOAD_SIZE as u64 == 0 {
            let full_chunks = data.len() / CHUNK_PAYLOAD_SIZE;
            if full_chunks >= PARALLEL_CHUNK_THRESHOLD {
                let parallel_len = full_chunks * CHUNK_PAYLOAD_SIZE;
                self.write_full_chunks_parallel(offset, &data[..parallel_len])?;
                let new_end = offset + parallel_len as u64;
                if new_end > self.len {
                    self.len = new_end;
                }
                offset += parallel_len as u64;
                data = &data[parallel_len..];
                if data.is_empty() {
                    return Ok(());
                }
            }
        }

        let mut done = 0usize;
        while done < data.len() {
            let pos = offset + done as u64;
            let chunk_num = pos / CHUNK_PAYLOAD_SIZE as u64;
            let chunk_off = (pos % CHUNK_PAYLOAD_SIZE as u64) as usize;
            let space_in_chunk = CHUNK_PAYLOAD_SIZE - chunk_off;
            let n = std::cmp::min(data.len() - done, space_in_chunk);

            let chunk_buf = if chunk_off == 0 && n == CHUNK_PAYLOAD_SIZE {
                data[done..done + n].to_vec()
            } else {
                // Partial-chunk write: read-modify-write. `read_chunk`
                // already returns the chunk at its current length, so
                // bytes beyond `chunk_off + n` are preserved as-is.
                let mut existing = self.read_chunk(chunk_num)?;
                let needed_len = std::cmp::max(existing.len(), chunk_off + n);
                if existing.len() < needed_len {
                    existing.resize(needed_len, 0);
                }
                existing[chunk_off..chunk_off + n].copy_from_slice(&data[done..done + n]);
                existing
            };

            self.write_chunk(chunk_num, &chunk_buf)?;
            done += n;

            let new_end = pos + n as u64;
            if new_end > self.len {
                self.len = new_end;
            }
        }
        Ok(())
    }

    /// Resize to `new_len` — zero-extends (writing real zero-filled
    /// chunks) or truncates (re-encrypting the new last chunk with a
    /// fresh nonce and shrinking the on-disk file) as needed.
    pub fn set_len(&mut self, new_len: u64) -> Result<(), String> {
        use std::cmp::Ordering;
        match new_len.cmp(&self.len) {
            Ordering::Equal => Ok(()),
            Ordering::Greater => {
                // Sparse growth: extend the on-disk file as a metadata
                // operation and leave the new region as a hole, rather
                // than encrypting and writing zeros across it.
                //
                // This is what makes preallocation cheap. Windows'
                // copy engine sets the destination's full size up front,
                // so materializing the gap meant encrypting the entire
                // file's worth of zeros before the first real byte could
                // be written — a 100MB copy sat at 0% for minutes doing
                // nothing useful, then overwrote all of it. `read_chunk`
                // maps holes back to zeros, so the semantics are
                // unchanged.
                // If the current end lands mid-chunk, that chunk is
                // stored shorter than a full one. Growing past it would
                // make `read_chunk` expect more ciphertext than is
                // actually there — neither absent nor all-zero, so it
                // would fail its MAC rather than read as a hole. Re-write
                // it zero-padded to its new required length first, then
                // let everything beyond become a hole.
                if self.len % CHUNK_PAYLOAD_SIZE as u64 != 0 {
                    let last_chunk_num = self.len / CHUNK_PAYLOAD_SIZE as u64;
                    let chunk_start = last_chunk_num * CHUNK_PAYLOAD_SIZE as u64;
                    let mut chunk = self.read_chunk(last_chunk_num)?;
                    let needed = std::cmp::min(
                        CHUNK_PAYLOAD_SIZE as u64,
                        new_len - chunk_start,
                    ) as usize;
                    chunk.resize(needed, 0);
                    self.write_chunk(last_chunk_num, &chunk)?;
                }

                let new_ciphertext_len = self.base_offset + crate::stream::encrypted_size(new_len);
                self.file
                    .set_len(new_ciphertext_len)
                    .map_err(|e| format!("extend: {e}"))?;
                self.len = new_len;
                Ok(())
            }
            Ordering::Less => {
                let last_chunk_num = if new_len == 0 {
                    0
                } else {
                    (new_len - 1) / CHUNK_PAYLOAD_SIZE as u64
                };
                let last_chunk_start = last_chunk_num * CHUNK_PAYLOAD_SIZE as u64;
                let keep_in_last_chunk = (new_len - last_chunk_start) as usize;

                let new_ciphertext_len = if new_len == 0 {
                    self.base_offset + HEADER_SIZE as u64
                } else {
                    let mut chunk = self.read_chunk(last_chunk_num)?;
                    chunk.truncate(keep_in_last_chunk);
                    self.write_chunk(last_chunk_num, &chunk)?;
                    self.chunk_offset_on_disk(last_chunk_num)
                        + (CHUNK_NONCE_SIZE + keep_in_last_chunk + CHUNK_MAC_SIZE) as u64
                };
                self.file
                    .set_len(new_ciphertext_len)
                    .map_err(|e| format!("truncate: {e}"))?;
                self.len = new_len;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const EK: [u8; 32] = [0x11; 32];
    const MK: [u8; 32] = [0x22; 32];

    #[test]
    fn sequential_write_read_round_trip_across_chunks() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("f.c9r");
        let mut f = StreamCipherFile::create(&path, &EK, &MK, 0).unwrap();

        // Spans multiple 32KB chunks plus a partial last one.
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 256) as u8).collect();
        f.write_at(0, &data).unwrap();
        assert_eq!(f.len(), data.len() as u64);

        let mut readback = vec![0u8; data.len()];
        let n = f.read_at(0, &mut readback).unwrap();
        assert_eq!(n, data.len());
        assert_eq!(readback, data);
    }

    #[test]
    fn reopen_and_random_access_read() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("f.c9r");
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        {
            let mut f = StreamCipherFile::create(&path, &EK, &MK, 0).unwrap();
            f.write_at(0, &data).unwrap();
        }

        let mut f = StreamCipherFile::open(&path, &EK, &MK, 0).unwrap();
        assert_eq!(f.len(), data.len() as u64);

        // Random-access read in the middle, spanning a chunk boundary.
        let mut buf = vec![0u8; 5000];
        let n = f.read_at(32_000, &mut buf).unwrap();
        assert_eq!(n, 5000);
        assert_eq!(buf, data[32_000..37_000]);
    }

    #[test]
    fn partial_chunk_overwrite_preserves_rest_of_chunk() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("f.c9r");
        let mut f = StreamCipherFile::create(&path, &EK, &MK, 0).unwrap();

        let original = vec![0xAAu8; 10_000];
        f.write_at(0, &original).unwrap();

        // Overwrite a small slice in the middle.
        f.write_at(100, &[0xBBu8; 50]).unwrap();

        let mut readback = vec![0u8; 10_000];
        f.read_at(0, &mut readback).unwrap();
        assert_eq!(&readback[..100], &original[..100]);
        assert_eq!(&readback[100..150], &[0xBBu8; 50][..]);
        assert_eq!(&readback[150..], &original[150..]);
    }

    #[test]
    fn sparse_write_zero_fills_gap() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("f.c9r");
        let mut f = StreamCipherFile::create(&path, &EK, &MK, 0).unwrap();

        f.write_at(50_000, &[0x42u8; 10]).unwrap();
        assert_eq!(f.len(), 50_010);

        let mut buf = vec![0xFFu8; 50_000];
        f.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        let mut tail = [0u8; 10];
        f.read_at(50_000, &mut tail).unwrap();
        assert_eq!(tail, [0x42u8; 10]);
    }

    #[test]
    fn truncate_shrinks_and_reencrypts_last_chunk() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("f.c9r");
        let mut f = StreamCipherFile::create(&path, &EK, &MK, 0).unwrap();

        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 256) as u8).collect();
        f.write_at(0, &data).unwrap();

        f.set_len(40_000).unwrap();
        assert_eq!(f.len(), 40_000);

        let mut readback = vec![0u8; 40_000];
        f.read_at(0, &mut readback).unwrap();
        assert_eq!(readback, data[..40_000]);

        // Reading past the new EOF returns nothing.
        let mut past = [0u8; 10];
        assert_eq!(f.read_at(40_000, &mut past).unwrap(), 0);
    }

    #[test]
    fn truncate_then_grow_again() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("f.c9r");
        let mut f = StreamCipherFile::create(&path, &EK, &MK, 0).unwrap();

        f.write_at(0, &vec![0x11u8; 50_000]).unwrap();
        f.set_len(1000).unwrap();
        f.set_len(2000).unwrap(); // grow back — the extension must be real zeros

        let mut buf = vec![0u8; 2000];
        f.read_at(0, &mut buf).unwrap();
        assert!(buf[..1000].iter().all(|&b| b == 0x11));
        assert!(buf[1000..].iter().all(|&b| b == 0));
    }

    #[test]
    fn shortened_file_base_offset_round_trips() {
        // Simulates browse::create_stream's shortened-name prefix layout.
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("f.c9s");
        let fake_name = "x".repeat(230);
        let prefix_len = 4 + fake_name.len() as u64;
        {
            let mut prefix = Vec::new();
            prefix.extend_from_slice(&(fake_name.len() as u32).to_le_bytes());
            prefix.extend_from_slice(fake_name.as_bytes());
            std::fs::write(&path, &prefix).unwrap();
        }

        let data = b"content behind a long shortened name".to_vec();
        {
            let mut f = StreamCipherFile::create(&path, &EK, &MK, prefix_len).unwrap();
            f.write_at(0, &data).unwrap();
        }

        let mut f = StreamCipherFile::open(&path, &EK, &MK, prefix_len).unwrap();
        let mut readback = vec![0u8; data.len()];
        f.read_at(0, &mut readback).unwrap();
        assert_eq!(readback, data);

        // The name prefix itself must be untouched.
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[4..4 + fake_name.len()], fake_name.as_bytes());
    }

    /// Diagnostic, not a correctness test — run explicitly with
    /// `cargo test --release --lib -- --ignored --nocapture bench_write_100mb`.
    /// Isolates streamfile.rs's own overhead (real disk, no CBFS/Dokan/
    /// Explorer in the loop) from whatever the mount adds on top, and
    /// separately isolates pure encrypt_chunk cost from the full
    /// seek+write path, to find out where a 100MB write actually spends
    /// its time.
    #[test]
    #[ignore]
    fn bench_write_100mb() {
        use std::time::Instant;
        let size = 100 * 1024 * 1024usize;
        let data = vec![0x5Au8; size];

        // Pure crypto: encrypt_chunk in a loop, no I/O at all.
        {
            let chunks = size / crate::stream::CHUNK_PAYLOAD_SIZE;
            let start = Instant::now();
            for i in 0..chunks {
                let off = i * crate::stream::CHUNK_PAYLOAD_SIZE;
                let _ = crate::stream::encrypt_chunk(
                    &data[off..off + crate::stream::CHUNK_PAYLOAD_SIZE],
                    i as u64,
                    false,
                    &EK,
                    &[0u8; 16],
                    &MK,
                )
                .unwrap();
            }
            let elapsed = start.elapsed();
            println!(
                "encrypt_chunk only: {:.3}s, {:.1} MB/s ({} chunks of {} bytes)",
                elapsed.as_secs_f64(),
                size as f64 / 1024.0 / 1024.0 / elapsed.as_secs_f64(),
                chunks,
                crate::stream::CHUNK_PAYLOAD_SIZE,
            );
        }

        // Full path: StreamCipherFile::write_at through a real file on
        // disk, same as what the mount's on_write_file calls.
        {
            let tmp = tempdir().unwrap();
            let path = tmp.path().join("bench.c9r");
            let mut f = StreamCipherFile::create(&path, &EK, &MK, 0).unwrap();
            let start = Instant::now();
            f.write_at(0, &data).unwrap();
            let elapsed = start.elapsed();
            println!(
                "write_at (real file, {} byte chunks): {:.3}s, {:.1} MB/s",
                crate::stream::CHUNK_PAYLOAD_SIZE,
                elapsed.as_secs_f64(),
                size as f64 / 1024.0 / 1024.0 / elapsed.as_secs_f64(),
            );

            let start = Instant::now();
            let mut buf = vec![0u8; size];
            f.read_at(0, &mut buf).unwrap();
            let elapsed = start.elapsed();
            println!(
                "read_at (real file, {} byte chunks):  {:.3}s, {:.1} MB/s",
                crate::stream::CHUNK_PAYLOAD_SIZE,
                elapsed.as_secs_f64(),
                size as f64 / 1024.0 / 1024.0 / elapsed.as_secs_f64(),
            );
            assert_eq!(buf, data);
        }
    }

    /// Diagnostic: breaks encrypt_chunk's 81 MB/s down into its parts —
    /// AES-CTR keystream, HMAC-SHA256, per-chunk object construction
    /// (new cipher + new HMAC instance every chunk), and RNG — to find
    /// which one is actually the bottleneck rather than guessing.
    /// `cargo test --release --lib -- --ignored --nocapture bench_crypto_breakdown`
    #[test]
    #[ignore]
    fn bench_crypto_breakdown() {
        use std::time::Instant;
        use aes::Aes256;
        use cipher::{KeyIvInit, StreamCipher};
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type Aes256Ctr = ctr::Ctr128BE<Aes256>;
        type HmacSha256 = Hmac<Sha256>;

        let size = 100 * 1024 * 1024usize;
        let chunk = 32 * 1024usize;
        let chunks = size / chunk;
        let data = vec![0x5Au8; chunk];
        let mb = size as f64 / 1024.0 / 1024.0;

        // 1. AES-CTR only: new cipher object per chunk (matches encrypt_chunk).
        {
            let start = Instant::now();
            for i in 0..chunks {
                let mut buf = data.clone();
                let nonce = [i as u8; 16];
                let mut cipher = Aes256Ctr::new((&EK).into(), (&nonce).into());
                cipher.apply_keystream(&mut buf);
                std::hint::black_box(&buf);
            }
            let el = start.elapsed();
            println!("AES-CTR only (new cipher/chunk):  {:.3}s, {:.1} MB/s", el.as_secs_f64(), mb / el.as_secs_f64());
        }

        // 2. AES-CTR with ONE cipher reused across all chunks (no per-chunk re-init).
        {
            let start = Instant::now();
            let mut cipher = Aes256Ctr::new((&EK).into(), (&[0u8; 16]).into());
            for _ in 0..chunks {
                let mut buf = data.clone();
                cipher.apply_keystream(&mut buf);
                std::hint::black_box(&buf);
            }
            let el = start.elapsed();
            println!("AES-CTR only (cipher reused):      {:.3}s, {:.1} MB/s", el.as_secs_f64(), mb / el.as_secs_f64());
        }

        // 3. HMAC-SHA256 only: new instance per chunk (matches encrypt_chunk).
        {
            let start = Instant::now();
            for _ in 0..chunks {
                let mut hmac = HmacSha256::new_from_slice(&MK).unwrap();
                hmac.update(&data);
                let mac = hmac.finalize().into_bytes();
                std::hint::black_box(&mac);
            }
            let el = start.elapsed();
            println!("HMAC-SHA256 only (new/chunk):      {:.3}s, {:.1} MB/s", el.as_secs_f64(), mb / el.as_secs_f64());
        }

        // 4. rand::thread_rng().fill_bytes(16) only, isolated.
        {
            use rand::RngCore;
            let start = Instant::now();
            let mut nonce = [0u8; 16];
            for _ in 0..chunks {
                let mut rng = rand::thread_rng();
                rng.fill_bytes(&mut nonce);
                std::hint::black_box(&nonce);
            }
            let el = start.elapsed();
            println!("thread_rng().fill_bytes(16)/chunk: {:.3}s ({:.1} us/call)", el.as_secs_f64(), el.as_secs_f64() * 1e6 / chunks as f64);
        }

        // 5. Just the allocations encrypt_chunk does per chunk (to_vec + Vec::with_capacity), no crypto.
        {
            let start = Instant::now();
            for _ in 0..chunks {
                let ciphertext = data.clone();
                let mut output = Vec::with_capacity(16 + ciphertext.len() + 32);
                output.extend_from_slice(&[0u8; 16]);
                output.extend_from_slice(&ciphertext);
                output.extend_from_slice(&[0u8; 32]);
                std::hint::black_box(&output);
            }
            let el = start.elapsed();
            println!("Allocations only (no crypto):      {:.3}s, {:.1} MB/s", el.as_secs_f64(), mb / el.as_secs_f64());
        }
    }
}
