use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use rand::Rng;

/// TCP flags are represented by a single byte (u8).
/// Each bit corresponds to a specific flag.
const FLAG_SYN: u8 = 1 << 0; // 0000 0001
const FLAG_ACK: u8 = 1 << 1; // 0000 0010
const FLAG_FIN: u8 = 1 << 2; // 0000 0100

/// Represents the state of the TCP connection.
#[derive(Debug, PartialEq, Clone)]
enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    TimeWait,
}

/// The TCP packet structure.
#[derive(Debug, Clone)]
struct TcpSegment {
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    payload: Vec<u8>,
}

impl TcpSegment {
    /// Serialises the segment into a byte vector for sending over UDP.
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.src_port.to_be_bytes());
        bytes.extend_from_slice(&self.dst_port.to_be_bytes());
        bytes.extend_from_slice(&self.seq_num.to_be_bytes());
        bytes.extend_from_slice(&self.ack_num.to_be_bytes());
        bytes.push(self.flags);
        bytes.extend_from_slice(&self.payload);
        bytes
    }

    /// Deserialises bytes received from UDP into a TcpSegment.
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 13 { return None; } // Header is 13 bytes
        Some(TcpSegment {
            src_port: u16::from_be_bytes([bytes[0], bytes[1]]),
            dst_port: u16::from_be_bytes([bytes[2], bytes[3]]),
            seq_num: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            ack_num: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            flags: bytes[12],
            payload: bytes[13..].to_vec(),
        })
    }
}

/// Represents a connection endpoint, managing state and communication.
struct TcpSocket {
    udp_socket: UdpSocket,
    local_addr: SocketAddr,
    peer_addr: Option<SocketAddr>,
    state: TcpState,
    // Sequence number for the next byte we send.
    send_next: u32,
    // Sequence number for the next byte we expect to receive.
    recv_next: u32,
}

impl TcpSocket {
    /// Binds a new socket to a local address.
    fn bind(addr: &str) -> std::io::Result<Self> {
        let udp_socket = UdpSocket::bind(addr)?;
        udp_socket.set_nonblocking(true)?;
        Ok(TcpSocket {
            local_addr: udp_socket.local_addr()?,
            udp_socket,
            peer_addr: None,
            state: TcpState::Closed,
            send_next: 0,
            recv_next: 0,
        })
    }

    /// Puts the socket in a listening state, ready to accept connections.
    fn listen(&mut self) {
        self.state = TcpState::Listen;
        println!("[{}] Listening on {}", self.local_addr.port(), self.local_addr);
    }

    /// The Three-Way Handshake (Server Side)
    /// Blocks until a connection is established.
    fn accept(&mut self) -> std::io::Result<()> {
        if self.state != TcpState::Listen {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, "Socket not in Listen state"));
        }

        let mut buf = [0; 1024];
        loop {
            // 1. Wait for a SYN packet from a client.
            if let Ok((_, src_addr)) = self.udp_socket.recv_from(&mut buf) {
                if let Some(segment) = TcpSegment::from_bytes(&buf) {
                    if segment.flags == FLAG_SYN {
                        println!("[{}] Received SYN from {}", self.local_addr.port(), src_addr);
                        self.peer_addr = Some(src_addr);
                        self.recv_next = segment.seq_num.wrapping_add(1);

                        // 2. Send SYN-ACK packet.
                        let mut rng = rand::rng();
                        self.send_next = rng.random(); // Initial Sequence Number (ISN)
                        let syn_ack_segment = TcpSegment {
                            src_port: self.local_addr.port(),
                            dst_port: src_addr.port(),
                            seq_num: self.send_next,
                            ack_num: self.recv_next,
                            flags: FLAG_SYN | FLAG_ACK,
                            payload: Vec::new(),
                        };
                        self.udp_socket.send_to(&syn_ack_segment.to_bytes(), src_addr)?;
                        self.state = TcpState::SynReceived;
                        self.send_next = self.send_next.wrapping_add(1);
                        println!("[{}] Sent SYN-ACK to {}", self.local_addr.port(), src_addr);
                        break;
                    }
                }
            }
        }
        
        // 3. Wait for the final ACK to establish the connection.
        loop {
             if let Ok((_, src_addr)) = self.udp_socket.recv_from(&mut buf) {
                if let Some(segment) = TcpSegment::from_bytes(&buf) {
                     if segment.flags == FLAG_ACK && segment.ack_num == self.send_next {
                        self.state = TcpState::Established;
                        println!("[{}] Connection established with {}", self.local_addr.port(), src_addr);
                        return Ok(());
                    }
                }
            }
        }
    }

    /// The Three-Way Handshake (Client Side)
    /// Initiates a connection with a peer.
    fn connect(&mut self, peer_addr_str: &str) -> std::io::Result<()> {
        let peer_addr: SocketAddr = peer_addr_str.parse().unwrap();
        self.peer_addr = Some(peer_addr);
        
        // 1. Send SYN packet.
        let mut rng = rand::rng();
        self.send_next = rng.random(); // Initial Sequence Number (ISN)
        let syn_segment = TcpSegment {
            src_port: self.local_addr.port(),
            dst_port: peer_addr.port(),
            seq_num: self.send_next,
            ack_num: 0,
            flags: FLAG_SYN,
            payload: Vec::new(),
        };
        self.udp_socket.send_to(&syn_segment.to_bytes(), peer_addr)?;
        self.state = TcpState::SynSent;
        self.send_next = self.send_next.wrapping_add(1);
        println!("[{}] Sent SYN to {}", self.local_addr.port(), peer_addr);

        // 2. Wait for SYN-ACK from the server.
        let mut buf = [0; 1024];
        loop {
            if let Ok(_) = self.udp_socket.recv_from(&mut buf) {
                if let Some(segment) = TcpSegment::from_bytes(&buf) {
                    if segment.flags == (FLAG_SYN | FLAG_ACK) && segment.ack_num == self.send_next {
                         println!("[{}] Received SYN-ACK from {}", self.local_addr.port(), peer_addr);
                        self.recv_next = segment.seq_num.wrapping_add(1);
                        
                        // 3. Send final ACK.
                        let ack_segment = TcpSegment {
                            src_port: self.local_addr.port(),
                            dst_port: peer_addr.port(),
                            seq_num: self.send_next,
                            ack_num: self.recv_next,
                            flags: FLAG_ACK,
                            payload: Vec::new(),
                        };
                        self.udp_socket.send_to(&ack_segment.to_bytes(), peer_addr)?;
                        self.state = TcpState::Established;
                        println!("[{}] Connection established with {}", self.local_addr.port(), peer_addr);
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Reliable Data Transfer (Sending)
    /// Sends data, handling retransmissions until an ACK is received.
    fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        if self.state != TcpState::Established {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, "Connection not established"));
        }

        let segment = TcpSegment {
            src_port: self.local_addr.port(),
            dst_port: self.peer_addr.unwrap().port(),
            seq_num: self.send_next,
            ack_num: self.recv_next,
            flags: FLAG_ACK, // ACK flag is almost always set after connection
            payload: data.to_vec(),
        };

        let timeout = Duration::from_secs(1);
        let mut buf = [0; 1024];
        loop {
            println!("[{}] Sending data segment (Seq={})...", self.local_addr.port(), self.send_next);
            self.udp_socket.send_to(&segment.to_bytes(), self.peer_addr.unwrap())?;
            let start_time = Instant::now();

            // Wait for the correct ACK
            while start_time.elapsed() < timeout {
                if let Ok(_) = self.udp_socket.recv_from(&mut buf) {
                     if let Some(ack_seg) = TcpSegment::from_bytes(&buf) {
                        // We are looking for an ACK that acknowledges the data.
                        // The ack_num should be the sequence number + length of data.
                        let expected_ack = self.send_next.wrapping_add(data.len() as u32);
                        if ack_seg.flags == FLAG_ACK && ack_seg.ack_num == expected_ack {
                            println!("[{}] Received ACK for Seq={}", self.local_addr.port(), self.send_next);
                            self.send_next = expected_ack; // Update the sequence number
                            return Ok(());
                        }
                    }
                }
            }
            println!("[{}] Timeout! Retransmitting Seq={}", self.local_addr.port(), self.send_next);
        }
    }
    
    /// Reliable Data Transfer (Receiving)
    /// Waits for a data segment and sends an ACK.
    fn recv(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.state != TcpState::Established {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, "Connection not established"));
        }

        let mut buf = [0; 2048]; // Larger buffer for receiving
        loop {
            if let Ok((size, _)) = self.udp_socket.recv_from(&mut buf) {
                if let Some(segment) = TcpSegment::from_bytes(&buf[..size]) {
                    // Check if it's a data packet with the sequence number we expect
                    if !segment.payload.is_empty() && segment.seq_num == self.recv_next {
                        let payload_len = segment.payload.len();
                        println!("[{}] Received data segment (Seq={})", self.local_addr.port(), segment.seq_num);

                        // Copy payload to user buffer
                        let bytes_to_copy = std::cmp::min(payload_len, buffer.len());
                        buffer[..bytes_to_copy].copy_from_slice(&segment.payload[..bytes_to_copy]);
                        
                        // Update the next expected sequence number
                        self.recv_next = self.recv_next.wrapping_add(payload_len as u32);

                        // Send an ACK for the received data
                        let ack_segment = TcpSegment {
                            src_port: self.local_addr.port(),
                            dst_port: self.peer_addr.unwrap().port(),
                            seq_num: self.send_next,
                            ack_num: self.recv_next,
                            flags: FLAG_ACK,
                            payload: Vec::new(),
                        };
                        self.udp_socket.send_to(&ack_segment.to_bytes(), self.peer_addr.unwrap())?;
                        println!("[{}] Sent ACK for data up to Seq={}", self.local_addr.port(), self.recv_next);

                        return Ok(bytes_to_copy);
                    }
                }
            }
        }
    }

    /// The Four-Way Handshake 
    fn close(&mut self) -> std::io::Result<()> {
        // Active close: Initiated by this socket.
        // 1. Send FIN
        let fin_segment = TcpSegment {
             src_port: self.local_addr.port(),
             dst_port: self.peer_addr.unwrap().port(),
             seq_num: self.send_next,
             ack_num: self.recv_next,
             flags: FLAG_FIN | FLAG_ACK,
             payload: Vec::new(),
        };
        self.udp_socket.send_to(&fin_segment.to_bytes(), self.peer_addr.unwrap())?;
        self.state = TcpState::FinWait1;
        println!("[{}] Sent FIN", self.local_addr.port());

        let mut buf = [0; 1024];

        // 2. Wait for ACK of the FIN
        loop {
            if let Ok(_) = self.udp_socket.recv_from(&mut buf) {
                if let Some(seg) = TcpSegment::from_bytes(&buf) {
                    if seg.flags == FLAG_ACK {
                        self.state = TcpState::FinWait2;
                        println!("[{}] Received ACK for FIN", self.local_addr.port());
                        break;
                    }
                }
            }
        }

        // 3. Wait for FIN from peer
         loop {
            if let Ok(_) = self.udp_socket.recv_from(&mut buf) {
                if let Some(seg) = TcpSegment::from_bytes(&buf) {
                    if seg.flags & FLAG_FIN != 0 {
                        self.recv_next = seg.seq_num.wrapping_add(1);
                        println!("[{}] Received FIN from peer", self.local_addr.port());
                        break;
                    }
                }
            }
        }

        // 4. Send final ACK
        let ack_segment = TcpSegment {
             src_port: self.local_addr.port(),
             dst_port: self.peer_addr.unwrap().port(),
             seq_num: self.send_next.wrapping_add(1),
             ack_num: self.recv_next,
             flags: FLAG_ACK,
             payload: Vec::new(),
        };
        self.udp_socket.send_to(&ack_segment.to_bytes(), self.peer_addr.unwrap())?;
        self.state = TcpState::TimeWait;
        println!("[{}] Sent final ACK. Connection closing.", self.local_addr.port());
        
        self.state = TcpState::Closed;
        Ok(())
    }
}

/// A server that listens, accepts one connection, receives a message, and sends one back.
fn server() -> std::io::Result<()> {
    let mut socket = TcpSocket::bind("127.0.0.1:8080")?;
    socket.listen();
    socket.accept()?;

    // Receive data
    let mut buffer = [0; 1024];
    let bytes_received = socket.recv(&mut buffer)?;
    println!(
        "Server received: {}",
        String::from_utf8_lossy(&buffer[..bytes_received])
    );

    // Send a response
    socket.send(b"Message received loud and clear!")?;
    
    println!("Server finished.");
    Ok(())
}

/// A client that connects, sends a message, receives a response, and closes.
fn client() -> std::io::Result<()> {
    // Bind to port 0 to let the OS choose a random ephemeral port.
    let mut socket = TcpSocket::bind("127.0.0.1:0")?;
    socket.connect("127.0.0.1:8080")?;

    // Send data
    socket.send(b"Hello, TCP world!")?;
    
    // Receive a response
    let mut buffer = [0; 1024];
    let bytes_received = socket.recv(&mut buffer)?;
    println!(
        "Client received: {}",
        String::from_utf8_lossy(&buffer[..bytes_received])
    );
    
    // Close the connection
    socket.close()?;
    println!("Client finished.");
    Ok(())
}


fn main() {
    let handle = std::thread::spawn(|| {
        if let Err(e) = server() {
            eprintln!("Server error: {}", e);
        }
    });

    std::thread::sleep(Duration::from_millis(100));

    if let Err(e) = client() {
        eprintln!("Client error: {}", e);
    }

    handle.join().unwrap();
}