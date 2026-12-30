//! The addresses that the server listens on: TCP addresses and Unix sockets.

use std::fmt;
use std::fs::{DirBuilder, Permissions};
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixListener, UnixStream};

use crate::events::random;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Address {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl FromStr for Address {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        match text.strip_prefix("unix:") {
            Some("") => Err(()),
            Some(path) => Ok(Address::Unix(path.into())),
            None => text.parse().map(Address::Tcp).map_err(|_| ()),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Tcp(address) => write!(f, "{address}"),
            Address::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

impl Address {
    /// Returns whether only this machine can reach the address.
    pub fn is_local(&self) -> bool {
        match self {
            Address::Tcp(address) => address.ip().is_loopback(),
            Address::Unix(_) => true,
        }
    }
}

/// A listener that accepts connections.
pub(crate) trait Accept: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static;

    /// Waits for the next connection. Returns the connection and the address of the
    /// client, if it has one.
    fn accept(&self)
    -> impl Future<Output = io::Result<(Self::Stream, Option<SocketAddr>)>> + Send;
}

/// The size of the kernel's send buffer and receive buffer for each connection. The
/// kernel reserves twice this value. Without a limit, they take up to 10 MB for each
/// connection, for as long as a client that doesn't read keeps it open. Neither
/// `buffer-bytes` nor `body-timeout` limits these buffers.
const SOCKET_BYTES: u32 = 128 << 10;

/// Listens on a TCP address.
pub(crate) fn listen(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    // Without this option, a restart would fail while connections of the previous
    // process are still closing.
    socket.set_reuseaddr(true)?;
    // Accepted connections inherit the buffer sizes from the listener.
    socket.set_send_buffer_size(SOCKET_BYTES)?;
    socket.set_recv_buffer_size(SOCKET_BYTES)?;
    socket.bind(address)?;
    socket.listen(1024)
}

impl Accept for TcpListener {
    type Stream = TcpStream;

    async fn accept(&self) -> io::Result<(TcpStream, Option<SocketAddr>)> {
        let (stream, address) = TcpListener::accept(self).await?;
        // A response is written as a whole, so delaying small writes to combine them
        // has no benefit.
        let _ = stream.set_nodelay(true);
        Ok((stream, Some(address)))
    }
}

impl Accept for UnixSocket {
    type Stream = UnixStream;

    async fn accept(&self) -> io::Result<(UnixStream, Option<SocketAddr>)> {
        Ok((self.listener.accept().await?.0, None))
    }
}

/// A Unix socket. Its file is removed when this value is dropped.
pub(crate) struct UnixSocket {
    listener: UnixListener,
    path: PathBuf,
    /// The device and inode number of the file.
    file: (u64, u64),
}

impl UnixSocket {
    /// Listens on a path. The socket is created in a folder that other users can't
    /// open, gets its mode there, and is then moved to `path`. Nobody can therefore
    /// connect before the mode is set.
    pub fn bind(path: &Path, mode: u32) -> io::Result<Self> {
        if let Ok(found) = std::fs::symlink_metadata(path) {
            // The socket was left by a server that didn't shut down properly, or
            // belongs to a server that is running.
            if !found.file_type().is_socket() {
                return Err(io::Error::other("there's a file that isn't a socket"));
            }
            match std::os::unix::net::UnixStream::connect(path) {
                // No server is listening on the socket.
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error) => {
                    return Err(io::Error::other(format!(
                        "the socket there may be in use: {error}"
                    )));
                }
            }
        }
        path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        // The name is random, because servers in separate containers can have the same
        // process ID. It's short, because the path of a socket can have only about 100
        // bytes.
        let id = random().ok_or_else(|| io::Error::other("there are no random numbers"))?;
        let closed = path.with_file_name(format!(".{}", &format!("{id:032x}")[..8]));
        DirBuilder::new().mode(0o700).create(&closed)?;
        let made = Self::bind_in(&closed, path, mode);
        let _ = std::fs::remove_dir_all(&closed);
        made
    }

    fn bind_in(closed: &Path, path: &Path, mode: u32) -> io::Result<Self> {
        let new = closed.join("s");
        let listener = UnixListener::bind(&new)?;
        std::fs::set_permissions(&new, Permissions::from_mode(mode))?;
        let made = std::fs::symlink_metadata(&new)?;
        std::fs::rename(&new, path)?;
        Ok(UnixSocket {
            listener,
            path: path.to_owned(),
            file: (made.dev(), made.ino()),
        })
    }
}

impl Drop for UnixSocket {
    fn drop(&mut self) {
        // Another server may have created its own socket at this path by now.
        let is_ours = std::fs::symlink_metadata(&self.path)
            .is_ok_and(|now| (now.dev(), now.ino()) == self.file);
        if is_ours {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
