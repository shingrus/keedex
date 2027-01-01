//! The listener's part that is the operating system's: the socket and its folder, who is at the
//! other end, and whether they are still there.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use keedex_browser_proto::{SOCKET_DIR, SOCKET_FILE};

/// Where the app listens, in its settings folder.
pub fn socket_path(config_dir: &Path) -> PathBuf {
    config_dir.join(SOCKET_DIR).join(SOCKET_FILE)
}

/// The user id of this process.
pub fn own_uid() -> u32 {
    // SAFETY: takes nothing and cannot fail.
    unsafe { libc::geteuid() }
}

/// Listen at `path`: its folder is made (0700) if need be, and a socket left there by an earlier
/// run is replaced. Nothing but a socket is ever deleted, and a socket that somebody answers
/// (another Keedex is running) is left alone: [`io::ErrorKind::AddrInUse`].
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    if path.as_os_str().len() >= max_path() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the socket's path is too long",
        ));
    }
    let folder = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if let Some(above) = folder.parent() {
        crate::recent::create_private_dir(above)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(folder) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    // Not through a link: the folder itself must be a folder, and ours.
    let meta = std::fs::symlink_metadata(folder)?;
    if !meta.is_dir() || meta.uid() != own_uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the socket's folder is not a folder of this user",
        ));
    }
    std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))?;
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => {
            // Stale only when nobody listens: any other failure says nothing about that.
            match UnixStream::connect(path) {
                Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // The socket is made with the umask's bits and narrowed right after. In between it cannot be
    // reached by another user: the folder is already closed to them.
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })?;
    Ok(listener)
}

/// The size of `sun_path`, which holds the path and a NUL.
fn max_path() -> usize {
    // SAFETY: a `sockaddr_un` is plain numbers; all zeros is a value of it.
    let address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    std::mem::size_of_val(&address.sun_path)
}

/// The user id of the process at the other end.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: the descriptor is open while `stream` is borrowed; both pointers are to locals.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

/// The user id of the process at the other end.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    // SAFETY: a `ucred` is plain numbers; all zeros is a value of it.
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the descriptor is open while `stream` is borrowed; the buffer is `length` long.
    let failed = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut peer).cast(),
            &mut length,
        )
    };
    if failed != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(peer.uid)
}

/// Whether the other end has closed, looked at without waiting and without taking anything that
/// it has sent.
pub fn peer_gone(stream: &UnixStream) -> bool {
    let mut polled = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one `pollfd`, and the count says one.
    if unsafe { libc::poll(&mut polled, 1, 0) } <= 0 {
        return false;
    }
    // A hang-up is told even while there is something unread.
    if polled.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        return true;
    }
    let mut byte = 0u8;
    // SAFETY: a buffer of one byte, and the length says one.
    let got = unsafe {
        libc::recv(
            polled.fd,
            (&raw mut byte).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    got == 0
}

/// Wait until one of the two has something to read (or has closed).
pub fn wait_readable(first: &impl AsRawFd, second: &impl AsRawFd) {
    let mut polled = [first.as_raw_fd(), second.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    // SAFETY: two `pollfd`s, and the count says two. A failure (a signal) returns at once, and
    // the caller looks again.
    unsafe { libc::poll(polled.as_mut_ptr(), 2, -1) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::scratch::Scratch;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn the_folder_and_the_socket_are_closed_to_others() {
        let dir = Scratch::new("s");
        let path = socket_path(&dir.join("cfg"));
        let listener = bind(&path).unwrap();
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert_eq!(mode(&path), 0o600);
        drop(listener);
        // A folder that was opened up is closed again, and the stale socket replaced.
        std::fs::set_permissions(
            path.parent().unwrap(),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(path.exists());
        let _again = bind(&path).unwrap();
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    #[test]
    fn a_socket_that_somebody_answers_is_not_taken_over() {
        let dir = Scratch::new("su");
        let path = socket_path(&dir);
        let _first = bind(&path).unwrap();
        assert_eq!(bind(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert!(UnixStream::connect(&path).is_ok());
    }

    #[test]
    fn a_socket_that_cannot_be_tried_is_not_deleted() {
        // Root may connect whatever the bits say.
        if own_uid() == 0 {
            return;
        }
        let dir = Scratch::new("sn");
        let path = socket_path(&dir);
        let _first = bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o0)).unwrap();
        assert_eq!(
            bind(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(path.exists());
    }

    #[test]
    fn a_file_that_is_not_a_socket_is_not_deleted() {
        let dir = Scratch::new("sf");
        let path = socket_path(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "keep me").unwrap();
        assert!(bind(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep me");
    }

    #[test]
    fn a_folder_that_is_a_link_is_refused() {
        let dir = Scratch::new("sl");
        std::fs::create_dir(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join(SOCKET_DIR)).unwrap();
        assert!(bind(&socket_path(&dir)).is_err());
        assert_eq!(std::fs::read_dir(dir.join("real")).unwrap().count(), 0);
    }

    #[test]
    fn a_path_that_does_not_fit_is_an_error_and_makes_nothing() {
        let dir = Scratch::new("sp");
        let config = dir.join("x".repeat(100));
        let error = bind(&socket_path(&config)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!config.exists());
    }

    #[test]
    fn the_peer_of_a_local_connection_is_this_user_and_its_closing_is_seen() {
        use std::io::Write;
        let (here, mut there) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&here).unwrap(), own_uid());
        assert!(!peer_gone(&here));
        there.write_all(b"more").unwrap();
        assert!(!peer_gone(&here));
        drop(there);
        assert!(peer_gone(&here), "also with bytes still unread");
        let (here, there) = UnixStream::pair().unwrap();
        drop(there);
        assert!(peer_gone(&here));
    }
}
