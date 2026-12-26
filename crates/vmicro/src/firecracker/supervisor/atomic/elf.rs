//! Bounded held ELF64 reader; never execute a script or dynamic loader.
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

fn hold() -> io::Error {
    io::Error::other("HOLD: jailer is not exact static AArch64 ELF64")
}

fn word<const N: usize>(raw: &[u8], offset: usize) -> io::Result<[u8; N]> {
    raw.get(offset..offset.checked_add(N).ok_or_else(hold)?)
        .ok_or_else(hold)?
        .try_into()
        .map_err(io::Error::other)
}
fn u16_at(raw: &[u8], offset: usize) -> io::Result<u16> {
    Ok(u16::from_le_bytes(word(raw, offset)?))
}
fn u32_at(raw: &[u8], offset: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(word(raw, offset)?))
}
fn u64_at(raw: &[u8], offset: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(word(raw, offset)?))
}

fn check_dynamic(file: &File, offset: u64, length: u64) -> io::Result<()> {
    if length == 0 || length > 65_536 || !length.is_multiple_of(16) {
        return Err(hold());
    }
    let mut entry = [0_u8; 16];
    for pos in (0..length).step_by(16) {
        file.read_exact_at(&mut entry, offset.checked_add(pos).ok_or_else(hold)?)?;
        match u64_at(&entry, 0)? {
            0 => return Ok(()),      // DT_NULL
            1 => return Err(hold()), // DT_NEEDED
            _ => {}
        }
    }
    Err(hold())
}

pub(in crate::firecracker) fn verify_static_aarch64(file: &File) -> io::Result<()> {
    let length = file.metadata()?.len();
    if !(64..=128 * 1024 * 1024).contains(&length) {
        return Err(hold());
    }
    let mut header = [0_u8; 64];
    file.read_exact_at(&mut header, 0)?;
    if header[..7] != [0x7f, b'E', b'L', b'F', 2, 1, 1]
        || !matches!(u16_at(&header, 16)?, 2 | 3)
        || u16_at(&header, 18)? != 183
        || u32_at(&header, 20)? != 1
        || u16_at(&header, 52)? != 64
        || u16_at(&header, 54)? != 56
    {
        return Err(hold());
    }
    let start = u64_at(&header, 32)?;
    let count = u64::from(u16_at(&header, 56)?);
    let entry = u64_at(&header, 24)?;
    if start < 64
        || !(1..=128).contains(&count)
        || start.checked_add(count * 56).ok_or_else(hold)? > length
    {
        return Err(hold());
    }
    let mut executable_entry = false;
    for index in 0..count {
        let mut row = [0_u8; 56];
        file.read_exact_at(&mut row, start + index * 56)?;
        let kind = u32_at(&row, 0)?;
        let flags = u32_at(&row, 4)?;
        let offset = u64_at(&row, 8)?;
        let address = u64_at(&row, 16)?;
        let bytes = u64_at(&row, 32)?;
        let memory = u64_at(&row, 40)?;
        if offset.checked_add(bytes).ok_or_else(hold)? > length {
            return Err(hold());
        }
        match kind {
            1 if bytes > memory => return Err(hold()),
            1 if flags & 1 != 0 && bytes > 0 => {
                executable_entry |=
                    entry >= address && entry < address.checked_add(bytes).ok_or_else(hold)?;
            }
            2 => check_dynamic(file, offset, bytes)?,
            3 => return Err(hold()), // PT_INTERP
            _ => {}
        }
    }
    if executable_entry {
        Ok(())
    } else {
        Err(hold())
    }
}
