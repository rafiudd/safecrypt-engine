//! `streamfile.rs` forked onto `stream_gcm.rs`/`header_gcm.rs` — same
//! chunk-level streaming design (including the parallel bulk read/write
//! fast path), different cipher underneath. See `stream_gcm.rs`'s module
//! doc for why this exists and its compatibility caveats: this is a
//! benchmarking fork, not a drop-in replacement for `streamfile.rs`.
//!
//! `encrypt_chunk`/`decrypt_chunk` here don't take a `header_nonce`
//! parameter the way `stream.rs`'s do — GCM's chunk nonce is already
//! randomly generated per chunk (96 bits of entropy), so binding in the
//! header's nonce as well isn't cryptographically necessary the way it
//! was for CTR mode's fully-deterministic keystream.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::header_gcm::{FileHeaderGcm, HEADER_SIZE};
use crate::stream_gcm::{decrypt_chunk, encrypt_chunk, plaintext_size, CHUNK_NONCE_SIZE, CHUNK_PAYLOAD_SIZE, CHUNK_TAG_SIZE};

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

const PARALLEL_CHUNK_THRESHOLD: usize = 4;

pub struct StreamCipherFileGcm {
    file: File,
    header: FileHeaderGcm,
    mac_key: [u8; 32],
    base_offset: u64,
    len: u64,
}

impl StreamCipherFileGcm {
    pub fn create(
        path: &Path,
        encrypt_key: &[u8; 32],
        mac_key: &[u8; 32],
        base_offset: u64,
    ) -> Result<Self, String> {
        let header = FileHeaderGcm::new();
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
        let header = FileHeaderGcm::unmarshal(&header_bytes, encrypt_key, mac_key)?;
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
        self.base_offset + HEADER_SIZE as u64 + chunk_num * (CHUNK_NONCE_SIZE + CHUNK_PAYLOAD_SIZE + CHUNK_TAG_SIZE) as u64
    }

    fn read_chunk(&mut self, chunk_num: u64) -> Result<Vec<u8>, String> {
        let chunk_start = chunk_num * CHUNK_PAYLOAD_SIZE as u64;
        if chunk_start >= self.len {
            return Ok(Vec::new());
        }
        let this_chunk_plain_len =
            std::cmp::min(CHUNK_PAYLOAD_SIZE as u64, self.len - chunk_start) as usize;
        let encrypted_len = this_chunk_plain_len + CHUNK_NONCE_SIZE + CHUNK_TAG_SIZE;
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

        decrypt_chunk(&buf, chunk_num, &self.header.content_key, &self.mac_key)
    }

    fn write_chunk(&mut self, chunk_num: u64, plaintext: &[u8]) -> Result<(), String> {
        let encrypted = encrypt_chunk(plaintext, chunk_num, &self.header.content_key, &self.mac_key)?;
        self.file
            .seek(SeekFrom::Start(self.chunk_offset_on_disk(chunk_num)))
            .map_err(|e| format!("seek: {e}"))?;
        self.file
            .write_all(&encrypted)
            .map_err(|e| format!("write chunk {chunk_num}: {e}"))?;
        Ok(())
    }

    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        if offset >= self.len {
            return Ok(0);
        }
        let to_read = std::cmp::min(buf.len() as u64, self.len - offset) as usize;

        let mut pos = offset;
        let mut written = 0usize;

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
                            + chunk_num * (CHUNK_NONCE_SIZE + CHUNK_PAYLOAD_SIZE + CHUNK_TAG_SIZE) as u64;
                        let encrypted_len = chunk_buf.len() + CHUNK_NONCE_SIZE + CHUNK_TAG_SIZE;
                        let mut raw = vec![0u8; encrypted_len];
                        let result = positioned_read(file, &mut raw, disk_offset)
                            .map_err(|e| format!("read chunk {chunk_num}: {e}"))
                            .and_then(|filled| {
                                if filled < encrypted_len || raw.iter().all(|&b| b == 0) {
                                    chunk_buf.fill(0);
                                    return Ok(());
                                }
                                decrypt_chunk(&raw, chunk_num, content_key, mac_key)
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
                        let result = encrypt_chunk(plain, chunk_num, content_key, mac_key)
                            .and_then(|encrypted| {
                                let disk_offset = base_offset
                                    + HEADER_SIZE as u64
                                    + chunk_num * (CHUNK_NONCE_SIZE + CHUNK_PAYLOAD_SIZE + CHUNK_TAG_SIZE) as u64;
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

    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        if offset > self.len {
            self.set_len(offset)?;
        }

        let mut offset = offset;
        let mut data = data;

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

    pub fn set_len(&mut self, new_len: u64) -> Result<(), String> {
        use std::cmp::Ordering;
        match new_len.cmp(&self.len) {
            Ordering::Equal => Ok(()),
            Ordering::Greater => {
                if self.len % CHUNK_PAYLOAD_SIZE as u64 != 0 {
                    let last_chunk_num = self.len / CHUNK_PAYLOAD_SIZE as u64;
                    let chunk_start = last_chunk_num * CHUNK_PAYLOAD_SIZE as u64;
                    let mut chunk = self.read_chunk(last_chunk_num)?;
                    let needed = std::cmp::min(CHUNK_PAYLOAD_SIZE as u64, new_len - chunk_start) as usize;
                    chunk.resize(needed, 0);
                    self.write_chunk(last_chunk_num, &chunk)?;
                }

                let new_ciphertext_len = self.base_offset + crate::stream_gcm::encrypted_size(new_len);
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
                        + (CHUNK_NONCE_SIZE + keep_in_last_chunk + CHUNK_TAG_SIZE) as u64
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
        let mut f = StreamCipherFileGcm::create(&path, &EK, &MK, 0).unwrap();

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
            let mut f = StreamCipherFileGcm::create(&path, &EK, &MK, 0).unwrap();
            f.write_at(0, &data).unwrap();
        }

        let mut f = StreamCipherFileGcm::open(&path, &EK, &MK, 0).unwrap();
        assert_eq!(f.len(), data.len() as u64);

        let mut buf = vec![0u8; 5000];
        let n = f.read_at(32_000, &mut buf).unwrap();
        assert_eq!(n, 5000);
        assert_eq!(buf, data[32_000..37_000]);
    }

    #[test]
    fn partial_chunk_overwrite_preserves_rest_of_chunk() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("f.c9r");
        let mut f = StreamCipherFileGcm::create(&path, &EK, &MK, 0).unwrap();

        let original = vec![0xAAu8; 10_000];
        f.write_at(0, &original).unwrap();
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
        let mut f = StreamCipherFileGcm::create(&path, &EK, &MK, 0).unwrap();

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
        let mut f = StreamCipherFileGcm::create(&path, &EK, &MK, 0).unwrap();

        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 256) as u8).collect();
        f.write_at(0, &data).unwrap();

        f.set_len(40_000).unwrap();
        assert_eq!(f.len(), 40_000);

        let mut readback = vec![0u8; 40_000];
        f.read_at(0, &mut readback).unwrap();
        assert_eq!(readback, data[..40_000]);

        let mut past = [0u8; 10];
        assert_eq!(f.read_at(40_000, &mut past).unwrap(), 0);
    }

    #[test]
    fn truncate_then_grow_again() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("f.c9r");
        let mut f = StreamCipherFileGcm::create(&path, &EK, &MK, 0).unwrap();

        f.write_at(0, &vec![0x11u8; 50_000]).unwrap();
        f.set_len(1000).unwrap();
        f.set_len(2000).unwrap();

        let mut buf = vec![0u8; 2000];
        f.read_at(0, &mut buf).unwrap();
        assert!(buf[..1000].iter().all(|&b| b == 0x11));
        assert!(buf[1000..].iter().all(|&b| b == 0));
    }

    /// Diagnostic — not a correctness test. Directly comparable to
    /// `streamfile::tests::bench_write_100mb`: same size, same chunk
    /// size, same real-disk path, only the cipher differs.
    /// `cargo test --release --lib -- --ignored --nocapture bench_write_100mb_gcm`
    #[test]
    #[ignore]
    fn bench_write_100mb_gcm() {
        use std::time::Instant;
        let size = 100 * 1024 * 1024usize;
        let data = vec![0x5Au8; size];

        {
            let chunks = size / CHUNK_PAYLOAD_SIZE;
            let start = Instant::now();
            for i in 0..chunks {
                let off = i * CHUNK_PAYLOAD_SIZE;
                let _ = encrypt_chunk(&data[off..off + CHUNK_PAYLOAD_SIZE], i as u64, &EK, &MK).unwrap();
            }
            let elapsed = start.elapsed();
            println!(
                "encrypt_chunk (GCM) only: {:.3}s, {:.1} MB/s ({} chunks of {} bytes)",
                elapsed.as_secs_f64(),
                size as f64 / 1024.0 / 1024.0 / elapsed.as_secs_f64(),
                chunks,
                CHUNK_PAYLOAD_SIZE,
            );
        }

        {
            let tmp = tempdir().unwrap();
            let path = tmp.path().join("bench.c9r");
            let mut f = StreamCipherFileGcm::create(&path, &EK, &MK, 0).unwrap();
            let start = Instant::now();
            f.write_at(0, &data).unwrap();
            let elapsed = start.elapsed();
            println!(
                "write_at (GCM, real file, {} byte chunks): {:.3}s, {:.1} MB/s",
                CHUNK_PAYLOAD_SIZE,
                elapsed.as_secs_f64(),
                size as f64 / 1024.0 / 1024.0 / elapsed.as_secs_f64(),
            );

            let start = Instant::now();
            let mut buf = vec![0u8; size];
            f.read_at(0, &mut buf).unwrap();
            let elapsed = start.elapsed();
            println!(
                "read_at (GCM, real file, {} byte chunks):  {:.3}s, {:.1} MB/s",
                CHUNK_PAYLOAD_SIZE,
                elapsed.as_secs_f64(),
                size as f64 / 1024.0 / 1024.0 / elapsed.as_secs_f64(),
            );
            assert_eq!(buf, data);
        }
    }
}
