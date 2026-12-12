/// Validate OCF framing/counts and decompression *before* native readers allocate
/// decoded blocks. Encoded bytes alone do not bound compressed Avro metadata.
pub fn avro_budget(bytes: &[u8], remaining: &mut u64, entries: &mut usize) -> Result<(), String> {
    use std::io::Read;
    struct Cursor<'a> {
        bytes: &'a [u8],
        position: usize,
    }
    impl<'a> Cursor<'a> {
        fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
            let end = self
                .position
                .checked_add(length)
                .ok_or("Invalid Avro length")?;
            let value = self
                .bytes
                .get(self.position..end)
                .ok_or("Truncated Avro metadata")?;
            self.position = end;
            Ok(value)
        }
        fn long(&mut self) -> Result<i64, String> {
            let mut value = 0_u64;
            for shift in (0..70).step_by(7) {
                let byte = self.take(1)?[0];
                if shift == 63 && byte > 1 {
                    return Err("Invalid Avro integer".into());
                }
                value |= u64::from(byte & 0x7f) << shift;
                if byte & 0x80 == 0 {
                    return Ok(((value >> 1) as i64) ^ -((value & 1) as i64));
                }
            }
            Err("Invalid Avro integer".into())
        }
        fn blob(&mut self) -> Result<&'a [u8], String> {
            let length = usize::try_from(self.long()?).map_err(|_| "Invalid Avro length")?;
            self.take(length)
        }
    }
    let mut cursor = Cursor { bytes, position: 0 };
    if cursor.take(4)? != b"Obj\x01" {
        return Err("Invalid Avro magic".into());
    }
    let mut codec = None;
    let mut header_entries = 0_usize;
    loop {
        let count = cursor.long()?;
        if count == 0 {
            break;
        }
        let (count, block_end) = if count < 0 {
            let count = count.checked_neg().ok_or("Invalid Avro map count")?;
            let size = usize::try_from(cursor.long()?).map_err(|_| "Invalid Avro map size")?;
            let end = cursor
                .position
                .checked_add(size)
                .filter(|end| *end <= bytes.len())
                .ok_or("Invalid Avro map size")?;
            (count, Some(end))
        } else {
            (count, None)
        };
        header_entries = header_entries
            .checked_add(usize::try_from(count).map_err(|_| "Invalid Avro map count")?)
            .ok_or("Avro header limit exceeded")?;
        if header_entries > 64 {
            return Err("Avro header limit exceeded".into());
        }
        for _ in 0..count {
            let key = cursor.blob()?;
            let value = cursor.blob()?;
            if key == b"avro.codec" {
                let name = std::str::from_utf8(value).map_err(|_| "Invalid Avro codec")?;
                if codec.replace(name).is_some() {
                    return Err("Avro header repeats its codec".into());
                }
            }
        }
        if block_end.is_some_and(|end| end != cursor.position) {
            return Err("Invalid Avro map block size".into());
        }
    }
    let sync = cursor.take(16)?;
    while cursor.position < bytes.len() {
        let count = usize::try_from(cursor.long()?).map_err(|_| "Invalid Avro block count")?;
        if count == 0 {
            return Err("Invalid empty Avro data block".into());
        }
        *entries = entries
            .checked_sub(count)
            .ok_or("decoded manifest entry limit exceeded")?;
        let block = cursor.blob()?;
        let maximum = remaining.checked_add(1).ok_or("Avro byte limit overflow")?;
        let decoded = match codec.unwrap_or("null") {
            "null" => block.len() as u64,
            "snappy" => {
                // Avro Snappy appends a four-byte checksum outside raw Snappy.
                let payload = block
                    .get(
                        ..block
                            .len()
                            .checked_sub(4)
                            .ok_or("Invalid Snappy metadata")?,
                    )
                    .ok_or("Invalid Snappy metadata")?;
                snap::raw::decompress_len(payload).map_err(|_| "Invalid Snappy metadata")? as u64
            }
            "deflate" => {
                let mut decoder = flate2::read::DeflateDecoder::new(block).take(maximum);
                std::io::copy(&mut decoder, &mut std::io::sink())
                    .map_err(|_| "Invalid Deflate metadata")?
            }
            "zstandard" => {
                let mut decoder = zstd::stream::read::Decoder::new(block)
                    .map_err(|_| "Invalid Zstandard metadata")?;
                decoder
                    .window_log_max(27)
                    .map_err(|_| "Unsupported Zstandard window")?;
                std::io::copy(&mut decoder.take(maximum), &mut std::io::sink())
                    .map_err(|_| "Invalid Zstandard metadata")?
            }
            _ => return Err("Unsupported manifest compression".into()),
        };
        *remaining = remaining
            .checked_sub(decoded)
            .ok_or("decompressed metadata byte limit exceeded")?;
        if cursor.take(16)? != sync {
            return Err("Invalid Avro sync marker".into());
        }
    }
    Ok(())
}
