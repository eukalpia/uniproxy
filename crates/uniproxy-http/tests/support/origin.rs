//! A server that does what a script says for each request: it answers bit by bit, it hangs, it goes away.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_http::io::read_head;
use uniproxy_rt::{self as rt, TcpListener};

pub enum Step {
    Send(Vec<u8>),
    Wait(u64),
    /// Waits until the client or the server is told to go on.
    Hang,
    /// Ends the connection.
    Close,
}

pub struct Origin {
    pub addr: SocketAddr,
    /// The heads of the requests.
    pub seen: Rc<RefCell<Vec<String>>>,
    /// Those that hang go on.
    pub released: Rc<Cell<bool>>,
    /// Connections that the client has ended while they were being served.
    pub left: Rc<Cell<u32>>,
}

impl Origin {
    pub fn asked(&self) -> usize {
        self.seen.borrow().len()
    }

    /// How often it was asked for `path`.
    pub fn asked_for(&self, path: &str) -> usize {
        self.seen.borrow().iter().filter(|head| head.split(' ').nth(1) == Some(path)).count()
    }

    pub async fn until_asked(&self, n: usize) {
        for _ in 0..5000 {
            if self.asked() >= n {
                return;
            }
            rt::sleep(Duration::from_millis(1)).await;
        }
        panic!("asked {} times, not {n}", self.asked());
    }
}

/// `script` gets the head of a request, and how many there were before it.
pub fn origin(script: impl Fn(&str, usize) -> Vec<Step> + 'static) -> Origin {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let (seen, released, left) = (Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new(false)), Rc::new(Cell::new(0)));
    let origin = Origin { addr, seen: seen.clone(), released: released.clone(), left: left.clone() };
    let script = Rc::new(script);
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (seen, released, left, script) = (seen.clone(), released.clone(), left.clone(), script.clone());
            rt::spawn(async move {
                let mut buf = Some(rt::buf_pool().get());
                while let Ok(n) = read_head(&s, &mut buf, 64 * 1024, Duration::from_secs(30)).await {
                    let head = String::from_utf8_lossy(&buf.as_ref().unwrap().as_slice()[..n]).into_owned();
                    buf.as_mut().unwrap().advance(n);
                    let before = seen.borrow().len();
                    seen.borrow_mut().push(head.clone());
                    for step in script(&head, before) {
                        match step {
                            Step::Send(bytes) => {
                                if s.send_all(Buf::from_vec(bytes)).await.0.is_err() {
                                    left.set(left.get() + 1);
                                    return;
                                }
                            }
                            Step::Wait(ms) => rt::sleep(Duration::from_millis(ms)).await,
                            Step::Hang => {
                                while !released.get() {
                                    rt::sleep(Duration::from_millis(2)).await;
                                }
                            }
                            Step::Close => return,
                        }
                    }
                }
            });
        }
    });
    origin
}

pub fn answer(status: &str, fields: &str, body: &[u8]) -> Step {
    Step::Send([format!("HTTP/1.1 {status}\r\n{fields}content-length: {}\r\n\r\n", body.len()).as_bytes(), body].concat())
}
