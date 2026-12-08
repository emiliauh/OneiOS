// SPDX-License-Identifier: MIT
//! OneUI-side Keystore 2 helper. The xnuhost worker owns the other end of descriptor 3.
mod keymint;
mod protocol;

use onebridges::proto::KEYSTORE_READY as READY;
use std::io::{self, IoSlice};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use xh_core::fd;
use zeroize::{Zeroize, Zeroizing};

fn send(socket: BorrowedFd<'_>, data: &[u8]) -> io::Result<()> {
    loop {
        match fd::send_with_fds(socket, &[IoSlice::new(data)], &[], libc::MSG_NOSIGNAL) {
            Ok(n) if n == data.len() => return Ok(()),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short packet")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn serve(socket: BorrowedFd<'_>, backend: &impl protocol::Backend) -> io::Result<()> {
    send(socket, READY)?;
    let mut packet = Zeroizing::new([0; protocol::MAX_PACKET]);
    loop {
        let received = match fd::recv_with_fds(socket, &mut *packet, 0, 0) {
            Ok(received) => received,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if received.truncated {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized packet or unexpected descriptors"));
        }
        if received.length == 0 {
            return Ok(());
        }
        let reply = protocol::handle(backend, &packet[..received.length])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request ID"))?;
        packet[..received.length].zeroize();
        send(socket, &reply)?;
        if !backend.healthy() {
            return Err(io::Error::other("KeyMint connection failed"));
        }
    }
}

fn socket_option(socket: BorrowedFd<'_>, opt: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: value and len are live and writable, and len is exactly the size of value.
    let result = unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, opt, (&mut value as *mut libc::c_int).cast(), &mut len)
    };
    if result == 0 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn inherited_socket() -> io::Result<OwnedFd> {
    // SAFETY: F_GETFD only checks the argument and does not transfer ownership.
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: descriptor 3 is inherited from the parent and owned only here.
    let socket = unsafe { OwnedFd::from_raw_fd(3) };
    fd::set_cloexec(socket.as_fd(), true)?;
    if socket_option(socket.as_fd(), libc::SO_DOMAIN)? != libc::AF_UNIX
        || socket_option(socket.as_fd(), libc::SO_TYPE)? != libc::SOCK_SEQPACKET
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "fd 3 must be a Unix seqpacket socket"));
    }
    // SAFETY: the kernel fills one ucred from the connected Unix socket.
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    // SAFETY: peer and len are writable for getsockopt and then the socket remains owned here.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: prctl configures only this process. Check the original socket creator after arming it.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: getppid has no preconditions. A dead parent could have left us reparented before prctl.
    if unsafe { libc::getppid() } != peer.pid {
        return Err(io::Error::new(io::ErrorKind::NotConnected, "xnuhost parent is absent"));
    }
    Ok(socket)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "probe" || cmd == "provision" => {}
        [cmd, _] if cmd == "serve" || cmd == "check" => {}
        _ => {
            return Err(
                "usage: oneios-keystore-tee probe | provision | check ALIAS | serve ALIAS (socket on fd 3)".into()
            )
        }
    }
    if !cfg!(target_os = "android") {
        return Err("the real Keystore 2 client runs on Android; use cargo test on Linux".into());
    }
    if args[0] == "serve" {
        // Reserve the inherited descriptor before the client opens Binder or starts its looper.
        let socket = inherited_socket()?;
        let service = keymint::Keystore::connect()?;
        let key = service.key(&args[1])?;
        eprintln!("oneios-keystore-tee: ready (KeyMint TRUSTED_ENVIRONMENT)");
        return Ok(serve(socket.as_fd(), &key)?);
    }
    let service = keymint::Keystore::connect()?;
    match args[0].as_str() {
        "probe" => {
            let info = service.probe_info()?;
            println!(
                "oneios-keystore-tee: Keystore 2 returned TRUSTED_ENVIRONMENT (service v{} {}, level v{} {})",
                info.service_version, info.service_hash, info.level_version, info.level_hash
            );
        }
        "check" => {
            service.key(&args[1])?;
            println!("oneios-keystore-tee: OneiOS key metadata reports TRUSTED_ENVIRONMENT");
        }
        "provision" => println!("{}", service.provision()?),
        _ => unreachable!("command validated above"),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("oneios-keystore-tee: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Backend, Error, NONCE_SIZE};

    struct Unavailable;
    impl Backend for Unavailable {
        fn seal(&self, _: &[u8], _: &[u8]) -> Result<([u8; NONCE_SIZE], Vec<u8>), Error> {
            Err(Error::Backend)
        }
        fn open(&self, _: &[u8], _: &[u8; NONCE_SIZE], _: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
            Err(Error::Backend)
        }
    }

    #[test]
    fn socket_reports_ready_and_a_failed_operation_then_exits_on_eof() {
        let (parent, child) = fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).unwrap();
        let worker = std::thread::spawn(move || serve(child.as_fd(), &Unavailable));
        let mut buf = [0; protocol::MAX_PACKET];
        let received = fd::recv_with_fds(parent.as_fd(), &mut buf, 0, 0).unwrap();
        assert_eq!(&buf[..received.length], READY);
        let mut request = [0; protocol::HEADER + 32];
        request[0] = 76; // id
        request[8] = 1; // wrap
        request[10] = 6; // class
        request[12] = 32; // size
        send(parent.as_fd(), &request).unwrap();
        let received = fd::recv_with_fds(parent.as_fd(), &mut buf, 0, 0).unwrap();
        assert_eq!(received.length, protocol::HEADER);
        assert_eq!((buf[0], buf[8], buf[10], buf[12]), (76, 2, 6, 0));
        drop(parent);
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn socket_serves_master_seal_and_open_and_rejects_bad_scope() {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::Aes256Gcm;
        use onebridges::proto::{KeystoreHeader, Wire, KEYSTORE_INVALID, KEYSTORE_OK};
        use std::cell::Cell;

        #[derive(Default)]
        struct FakeAes(Cell<u32>);
        impl Backend for FakeAes {
            fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<([u8; NONCE_SIZE], Vec<u8>), Error> {
                let mut nonce = [0; NONCE_SIZE];
                let next = self.0.get();
                self.0.set(next + 1);
                nonce[..4].copy_from_slice(&next.to_le_bytes());
                let aes = Aes256Gcm::new(&[0x42; 32].into());
                let cipher = aes.encrypt(&nonce.into(), Payload { msg: plain, aad }).map_err(|_| Error::Backend)?;
                Ok((nonce, cipher))
            }
            fn open(&self, aad: &[u8], nonce: &[u8; NONCE_SIZE], cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
                let aes = Aes256Gcm::new(&[0x42; 32].into());
                aes.decrypt(nonce.into(), Payload { msg: cipher, aad }).map(Zeroizing::new).map_err(|_| Error::Backend)
            }
        }

        let (parent, child) = fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).unwrap();
        let worker = std::thread::spawn(move || serve(child.as_fd(), &FakeAes::default()));
        let mut buf = [0; protocol::MAX_PACKET];
        let ready = fd::recv_with_fds(parent.as_fd(), &mut buf, 0, 0).unwrap();
        assert_eq!(&buf[..ready.length], READY);

        let master = [0x33u8; protocol::MASTER_KEY_SIZE];
        let mut req = KeystoreHeader {
            id: 1,
            code: protocol::OP_SEAL_MASTER,
            scope: protocol::SCOPE_MASTER,
            reserved: 0,
            length: master.len() as u32,
        }
        .to_bytes();
        req.extend_from_slice(&master);
        send(parent.as_fd(), &req).unwrap();
        let sealed_reply = fd::recv_with_fds(parent.as_fd(), &mut buf, 0, 0).unwrap();
        let hdr = KeystoreHeader::read_from(&buf[..sealed_reply.length]);
        assert_eq!((hdr.id, hdr.code, hdr.scope), (1, KEYSTORE_OK, protocol::SCOPE_MASTER));
        let envelope = buf[protocol::HEADER..sealed_reply.length].to_vec();
        assert_eq!(envelope.len(), protocol::MASTER_ENVELOPE_SIZE);

        let mut open_req = KeystoreHeader {
            id: 2,
            code: protocol::OP_OPEN_MASTER,
            scope: protocol::SCOPE_MASTER,
            reserved: 0,
            length: envelope.len() as u32,
        }
        .to_bytes();
        open_req.extend_from_slice(&envelope);
        send(parent.as_fd(), &open_req).unwrap();
        let opened_reply = fd::recv_with_fds(parent.as_fd(), &mut buf, 0, 0).unwrap();
        let hdr = KeystoreHeader::read_from(&buf[..opened_reply.length]);
        assert_eq!((hdr.id, hdr.code, hdr.scope), (2, KEYSTORE_OK, protocol::SCOPE_MASTER));
        assert_eq!(&buf[protocol::HEADER..opened_reply.length], &master);

        // OP_SEAL_MASTER with non-master scope must fail cleanly without dropping connection.
        let mut bad_req = KeystoreHeader {
            id: 3,
            code: protocol::OP_SEAL_MASTER,
            scope: 6,
            reserved: 0,
            length: master.len() as u32,
        }
        .to_bytes();
        bad_req.extend_from_slice(&master);
        send(parent.as_fd(), &bad_req).unwrap();
        let bad_reply = fd::recv_with_fds(parent.as_fd(), &mut buf, 0, 0).unwrap();
        let hdr = KeystoreHeader::read_from(&buf[..bad_reply.length]);
        assert_eq!((hdr.id, hdr.code, hdr.length), (3, KEYSTORE_INVALID, 0));

        drop(parent);
        worker.join().unwrap().unwrap();
    }
}
