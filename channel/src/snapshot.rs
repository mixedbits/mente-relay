//! Bounded simulator snapshot framing. Each bulk packet has a routing prefix and Noise tag.
use crate::Result;

pub const MAX: usize = 1024 * 1024;
pub const CHUNK: usize = 16384 - 17 - 16;

pub fn length(header: &[u8]) -> Result<usize> {
    let size = u32::from_be_bytes(header.try_into()?) as usize;
    if !(1..=MAX).contains(&size) {
        return Err("Invalid snapshot length".into());
    }
    Ok(size)
}

pub fn append(data: &mut Vec<u8>, total: usize, chunk: &[u8]) -> Result<()> {
    if total > MAX || data.len() >= total || chunk.len() != CHUNK.min(total - data.len()) {
        return Err("Unexpected lesson chunk".into());
    }
    data.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_transfer_only() {
        for size in [1, CHUNK, CHUNK + 1, MAX] {
            assert_eq!(length(&(size as u32).to_be_bytes()).unwrap(), size);
            let mut data = vec![];
            for chunk in vec![7; size].chunks(CHUNK) {
                append(&mut data, size, chunk).unwrap();
            }
            assert_eq!(data.len(), size);
            assert!(append(&mut data, size, &[7]).is_err());
        }
        assert!(length(&[0; 4]).is_err());
        assert!(length(&[1; 3]).is_err());
        assert!(length(&((MAX + 1) as u32).to_be_bytes()).is_err());
        assert!(append(&mut vec![], CHUNK + 1, &[7]).is_err());
        assert!(append(&mut vec![], 1, &[7; 2]).is_err());
    }
}
