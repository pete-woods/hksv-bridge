//! Listening sockets. An unspecified IPv6 address, `::`, listens dual-stack: on IPv6 and, through
//! mapped addresses, IPv4. Apple devices try the IPv6 addresses mDNS advertises first.

use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};

/// A TCP listener on `address`.
pub fn tcp_listener(address: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let socket = socket(address, Type::STREAM, Protocol::TCP)?;
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// A UDP socket on `address`.
pub fn udp_socket(address: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let socket = socket(address, Type::DGRAM, Protocol::UDP)?;
    socket.bind(&address.into())?;
    tokio::net::UdpSocket::from_std(socket.into())
}

fn socket(address: SocketAddr, kind: Type, protocol: Protocol) -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
    if address.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[gtest]
    #[tokio::test]
    async fn listens_on_ipv4_and_ipv6() -> Result<()> {
        let listener = tcp_listener("[::]:0".parse()?).or_fail()?;
        let port = listener.local_addr()?.port();
        for client in [format!("127.0.0.1:{port}"), format!("[::1]:{port}")] {
            let mut stream = tokio::net::TcpStream::connect(&client).await.or_fail()?;
            let (mut accepted, _) = listener.accept().await.or_fail()?;
            stream.write_all(b"x").await?;
            let mut buf = [0u8; 1];
            accepted.read_exact(&mut buf).await?;
            expect_that!(buf, eq(*b"x"), "connected over {client}");
        }

        let udp = udp_socket("[::]:0".parse()?).or_fail()?;
        let port = udp.local_addr()?.port();
        for client in ["127.0.0.1:0", "[::1]:0"] {
            let sender = tokio::net::UdpSocket::bind(client).await?;
            let target = if client.starts_with('[') {
                format!("[::1]:{port}")
            } else {
                format!("127.0.0.1:{port}")
            };
            sender.send_to(b"y", &target).await?;
            let mut buf = [0u8; 1];
            let (_, from) = udp.recv_from(&mut buf).await?;
            expect_that!(buf, eq(*b"y"), "received from {from}");
        }
        Ok(())
    }
}
