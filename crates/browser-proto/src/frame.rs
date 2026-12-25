//! Frames: a native-endian `u32` length, then that many bytes. Length 0 is invalid, a length over
//! the caller's cap is refused before anything of the body is read or allocated, and no error
//! carries anything of a frame's content.

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// Why a frame could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// A length of 0.
    #[error("empty frame")]
    Empty,
    /// Longer than the cap.
    #[error("frame of {len} bytes is over the limit of {max}")]
    TooLarge { len: usize, max: usize },
    /// The input ended inside a frame.
    #[error("input ended inside a frame")]
    Truncated,
    /// The reader or writer failed.
    #[error("frame input or output failed: {0}")]
    Io(#[from] io::Error),
}

/// Reads one frame of at most `max` bytes. `Ok(None)` is a clean end of input: it ended before
/// any byte of a length. The buffer is zeroed when dropped.
pub fn read_frame(
    reader: &mut impl Read,
    max: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
    let mut header = [0u8; 4];
    let mut got = 0;
    while got < header.len() {
        match reader.read(&mut header[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let len = u32::from_ne_bytes(header) as usize;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > max {
        return Err(FrameError::TooLarge { len, max });
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut body).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        _ => FrameError::Io(e),
    })?;
    Ok(Some(body))
}

/// Writes one frame and flushes. An empty frame or one over `max` bytes is refused and nothing
/// is written.
pub fn write_frame(writer: &mut impl Write, bytes: &[u8], max: usize) -> Result<(), FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::Empty);
    }
    let too_large = FrameError::TooLarge {
        len: bytes.len(),
        max,
    };
    if bytes.len() > max {
        return Err(too_large);
    }
    let len = u32::try_from(bytes.len()).map_err(|_| too_large)?;
    writer.write_all(&len.to_ne_bytes())?;
    writer.write_all(bytes)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(len: u32, body: &[u8]) -> Vec<u8> {
        let mut bytes = len.to_ne_bytes().to_vec();
        bytes.extend_from_slice(body);
        bytes
    }

    /// Gives the length and panics if anything more is asked for.
    struct HeaderOnly(Option<[u8; 4]>);

    impl Read for HeaderOnly {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let header = self.0.take().expect("the body was read");
            buf[..4].copy_from_slice(&header);
            Ok(4)
        }
    }

    #[test]
    fn frames_round_trip_one_after_another() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"{\"a\":1}", 100).unwrap();
        write_frame(&mut wire, b"{}", 100).unwrap();
        assert_eq!(wire[..4], 7u32.to_ne_bytes());
        let mut reader = &wire[..];
        let first = read_frame(&mut reader, 100).unwrap().unwrap();
        assert_eq!(first.as_slice(), b"{\"a\":1}");
        let second = read_frame(&mut reader, 100).unwrap().unwrap();
        assert_eq!(second.as_slice(), b"{}");
        assert!(read_frame(&mut reader, 100).unwrap().is_none());
    }

    #[test]
    fn a_frame_of_exactly_the_cap_is_accepted() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"abcd", 4).unwrap();
        assert!(read_frame(&mut &wire[..], 4).unwrap().is_some());
    }

    #[test]
    fn a_length_of_zero_is_an_error() {
        let wire = framed(0, b"");
        assert!(matches!(
            read_frame(&mut &wire[..], 10),
            Err(FrameError::Empty)
        ));
    }

    #[test]
    fn a_length_over_the_cap_is_refused_without_reading_the_body() {
        let mut reader = HeaderOnly(Some(u32::MAX.to_ne_bytes()));
        assert!(matches!(
            read_frame(&mut reader, 65536),
            Err(FrameError::TooLarge { max: 65536, .. })
        ));
    }

    #[test]
    fn input_ending_inside_a_length_or_a_body_is_truncation() {
        for wire in [vec![1u8, 0], framed(5, b"ab"), framed(5, b"")] {
            assert!(matches!(
                read_frame(&mut &wire[..], 10),
                Err(FrameError::Truncated)
            ));
        }
    }

    #[test]
    fn writing_refuses_empty_and_oversized_frames_and_writes_nothing() {
        let mut wire = Vec::new();
        assert!(matches!(
            write_frame(&mut wire, b"", 10),
            Err(FrameError::Empty)
        ));
        assert!(matches!(
            write_frame(&mut wire, b"secret", 5),
            Err(FrameError::TooLarge { len: 6, max: 5 })
        ));
        assert!(wire.is_empty());
    }
}
