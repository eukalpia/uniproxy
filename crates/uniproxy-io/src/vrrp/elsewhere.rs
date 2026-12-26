//! The same for systems that are not Linux: nothing of it can be made.

use std::convert::Infallible;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd};

use super::{Assigned, Interface, Packet};
use crate::sockopt::unsupported;

pub fn interface(_: &str) -> io::Result<Interface> {
    Err(unsupported("vrrp"))
}

/// There is none.
#[derive(Debug)]
pub struct Receiver(Infallible);

impl Receiver {
    pub fn open(_: &str, _: u32, _: IpAddr, _: u8) -> io::Result<Receiver> {
        Err(unsupported("vrrp"))
    }

    pub fn receive(&self, _: &mut [u8]) -> io::Result<Option<Packet>> {
        match self.0 {}
    }
}

impl AsFd for Receiver {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self.0 {}
    }
}

/// There is none.
#[derive(Debug)]
pub struct Sender(Infallible);

impl Sender {
    pub fn open(_: &str, _: u32, _: IpAddr, _: u8) -> io::Result<Sender> {
        Err(unsupported("vrrp"))
    }

    pub fn send(&self, _: IpAddr, _: &[u8]) -> io::Result<()> {
        match self.0 {}
    }
}

/// There is none.
#[derive(Debug)]
pub struct Announcer(Infallible);

impl Announcer {
    pub fn open(_: &str, _: u32, _: IpAddr) -> io::Result<Announcer> {
        Err(unsupported("vrrp"))
    }

    pub fn arp(&self, _: &[u8]) -> io::Result<()> {
        match self.0 {}
    }

    pub fn neighbours(&self, _: &[u8]) -> io::Result<()> {
        match self.0 {}
    }
}

/// There is none.
#[derive(Debug)]
pub struct Addresses(Infallible);

impl Addresses {
    pub fn open() -> io::Result<Addresses> {
        Err(unsupported("vrrp"))
    }

    pub fn list(&mut self, _: u32, _: bool) -> io::Result<Vec<Assigned>> {
        match self.0 {}
    }

    pub fn put(&mut self, _: u32, _: IpAddr, _: u8, _: u32) -> io::Result<()> {
        match self.0 {}
    }

    pub fn remove(&mut self, _: u32, _: IpAddr, _: u8) -> io::Result<()> {
        match self.0 {}
    }

    pub fn may_change(&mut self, _: u32) -> io::Result<()> {
        match self.0 {}
    }
}
