use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;

/// Duplicates a caller-owned descriptor for password output.
///
/// The caller must keep `fd` open and unchanged while this function runs. The
/// returned file owns only the duplicate. Descriptors referring to the same
/// file identity as stdin, stdout, or stderr are rejected conservatively.
pub(crate) fn duplicate_output(fd: i32) -> io::Result<File> {
    if fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output file descriptor must be at least 3",
        ));
    }

    // SAFETY: fcntl only reads the caller's descriptor number. On success it
    // returns a new descriptor owned by this function with close-on-exec set.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `duplicate` is a fresh descriptor returned by fcntl and ownership
    // is transferred to File exactly once below.
    let output = unsafe { File::from_raw_fd(duplicate) };
    // SAFETY: the descriptor is owned by `output` and remains open here.
    let flags = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_ACCMODE == libc::O_RDONLY {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "output file descriptor is not writable",
        ));
    }

    let output_stat = stat_fd(output.as_raw_fd())?;
    for std_fd in 0..=2 {
        let std_stat = match stat_fd(std_fd) {
            Ok(stat) => stat,
            Err(error) if error.raw_os_error() == Some(libc::EBADF) => continue,
            Err(error) => return Err(error),
        };
        if same_file(&output_stat, &std_stat) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output file descriptor aliases stdin, stdout, or stderr",
            ));
        }
    }

    Ok(output)
}

fn stat_fd(fd: i32) -> io::Result<libc::stat> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes the supplied stat structure on success.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful fstat call initialized the structure.
    Ok(unsafe { stat.assume_init() })
}

fn same_file(left: &libc::stat, right: &libc::stat) -> bool {
    left.st_dev == right.st_dev
        && left.st_ino == right.st_ino
        && left.st_mode & libc::S_IFMT == right.st_mode & libc::S_IFMT
        && left.st_rdev == right.st_rdev
}

#[cfg(test)]
mod tests {
    use super::duplicate_output;
    use std::io::{Read, Write};
    use std::os::fd::{AsFd, AsRawFd};

    #[test]
    fn duplicate_keeps_caller_fd_open_and_sets_cloexec() -> std::io::Result<()> {
        let (mut reader, mut caller_writer) = std::io::pipe()?;
        let mut output = duplicate_output(caller_writer.as_raw_fd())?;
        // SAFETY: output owns a live descriptor and fcntl only reads its flags.
        let descriptor_flags = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(descriptor_flags, -1);
        assert_ne!(descriptor_flags & libc::FD_CLOEXEC, 0);

        output.write_all(b"status")?;
        drop(output);
        // SAFETY: caller_writer still owns this open descriptor.
        assert_ne!(
            unsafe { libc::fcntl(caller_writer.as_raw_fd(), libc::F_GETFD) },
            -1
        );
        let mut bytes = [0; 6];
        reader.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"status");
        caller_writer.flush()?;
        Ok(())
    }

    #[test]
    fn rejects_standard_and_aliased_descriptors() -> std::io::Result<()> {
        assert!(duplicate_output(1).is_err());
        let stdout = std::io::stdout();
        let alias = stdout.as_fd().try_clone_to_owned()?;
        assert!(duplicate_output(alias.as_raw_fd()).is_err());
        Ok(())
    }

    #[test]
    fn rejects_invalid_and_read_only_descriptors() -> std::io::Result<()> {
        assert!(duplicate_output(i32::MAX).is_err());
        let file = std::fs::File::open("/dev/null")?;
        assert!(duplicate_output(file.as_raw_fd()).is_err());
        Ok(())
    }
}
