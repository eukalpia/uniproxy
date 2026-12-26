//! What the cache asks of a file system. The tests have one that is full, slow or broken.

use std::io;
use std::os::unix::fs::FileExt;
use std::time::SystemTime;

use uniproxy_io::file::{Disk as Wait, File, OwnDir, Stat};

/// A directory for the files of the cache. Names are parts with slashes between them. All but
/// [`read`](Volume::read) may wait for the disk.
pub trait Volume: Send + Sync {
    /// A new file. The directories on the way are made.
    fn create(&self, name: &str) -> io::Result<Box<dyn Target>>;
    /// A file that is there, to be changed.
    fn change(&self, name: &str) -> io::Result<Box<dyn Target>>;
    /// `WouldBlock`: this would have to wait, and `wait` says that it must not.
    fn read(&self, name: &str, wait: Wait) -> io::Result<File>;
    /// Of a file or a directory.
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;
    fn remove(&self, name: &str) -> io::Result<()>;
    /// Only if it is empty.
    fn remove_dir(&self, name: &str) -> io::Result<()>;
    fn stat(&self, name: &str) -> io::Result<Stat>;
    /// Goes through the directory `name` (empty: the whole one) until `each` says that it is enough.
    fn each(&self, name: &str, each: &mut dyn FnMut(&[u8], &Stat) -> bool) -> io::Result<()>;
    /// The bytes that are free.
    fn free(&self) -> io::Result<u64>;
}

/// A file that is being written.
pub trait Target: Send {
    fn stat(&self) -> io::Result<Stat>;
    fn write(&mut self, bytes: &[u8], at: u64) -> io::Result<()>;
    /// Waits until the disk has all that was written: the system may keep it for itself for half a minute.
    fn flush(&mut self) -> io::Result<()>;
    /// Nothing more is written. Gives the file this time, and says what it takes.
    fn finish(&mut self, time: SystemTime) -> io::Result<Stat>;
}

impl Volume for OwnDir {
    fn create(&self, name: &str) -> io::Result<Box<dyn Target>> {
        OwnDir::create(self, name).map(|file| Box::new(file) as Box<dyn Target>)
    }

    fn change(&self, name: &str) -> io::Result<Box<dyn Target>> {
        OwnDir::change(self, name).map(|file| Box::new(file) as Box<dyn Target>)
    }

    fn read(&self, name: &str, wait: Wait) -> io::Result<File> {
        OwnDir::read(self, name, wait)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        OwnDir::rename(self, from, to)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        OwnDir::remove(self, name)
    }

    fn remove_dir(&self, name: &str) -> io::Result<()> {
        OwnDir::remove_dir(self, name)
    }

    fn stat(&self, name: &str) -> io::Result<Stat> {
        OwnDir::stat(self, name)
    }

    fn each(&self, name: &str, each: &mut dyn FnMut(&[u8], &Stat) -> bool) -> io::Result<()> {
        OwnDir::each(self, name, each)
    }

    fn free(&self) -> io::Result<u64> {
        OwnDir::free(self)
    }
}

impl Target for std::fs::File {
    fn stat(&self) -> io::Result<Stat> {
        Stat::of(self)
    }

    fn write(&mut self, bytes: &[u8], at: u64) -> io::Result<()> {
        self.write_all_at(bytes, at)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sync_data()
    }

    fn finish(&mut self, time: SystemTime) -> io::Result<Stat> {
        self.set_modified(time)?;
        Stat::of(self)
    }
}
