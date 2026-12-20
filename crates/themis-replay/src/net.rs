use std::time::Duration;

/// whether a kept-alive connection is still worth writing to - a server that closed it while it sat idle has already
/// sent its FIN and a peek sees that without waiting
#[cfg(unix)]
pub(crate) fn closed_while_idle<S: std::os::fd::AsRawFd>(stream: &S) -> bool {
    let mut byte = 0u8;
    // SAFETY: recv into one valid byte of our own - on a descriptor the stream owns for the whole call
    let n = unsafe {
        libc::recv(stream.as_raw_fd(), (&mut byte as *mut u8).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT)
    };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        return !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted);
    }
    // 0 is the FIN - and bytes nobody asked for mean the connection is out of step so it goes too
    true
}

/// as on unix - an idle keep-alive socket that polls readable holds the FIN, a reset or bytes nobody asked for, and
/// each of those ends it
#[cfg(windows)]
pub(crate) fn closed_while_idle<S: std::os::windows::io::AsRawSocket>(stream: &S) -> bool {
    #[repr(C)]
    struct PollFd {
        fd: usize,
        events: i16,
        revents: i16,
    }
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAPoll(fds: *mut PollFd, count: u32, timeout_ms: i32) -> i32;
    }
    const POLLRDNORM: i16 = 0x0100;
    let mut fd = PollFd { fd: stream.as_raw_socket() as usize, events: POLLRDNORM, revents: 0 };
    // SAFETY: one WSAPOLLFD of our own for a socket the stream owns for the whole call - a zero timeout never blocks
    let n = unsafe { WSAPoll(&mut fd, 1, 0) };
    n != 0
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn closed_while_idle<S>(_stream: &S) -> bool {
    false
}

/// closes with a reset instead of a FIN
pub(crate) fn reset_on_drop(stream: &tokio::net::TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
}

pub(crate) async fn dial(addr: std::net::SocketAddr, within: Duration) -> std::io::Result<tokio::net::TcpStream> {
    let stream = tokio::time::timeout(within, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))??;
    stream.set_nodelay(true)?;
    Ok(stream)
}
