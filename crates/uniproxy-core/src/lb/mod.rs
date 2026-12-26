//! Пул серверов и алгоритмы балансировки (этап 1, задача 4).
//!
//! Общее состояние (`Pool`, `Server`) лежит в `Arc` и доступно всем потокам:
//! атомики `active` и `up`, без блокировок. Состояние алгоритма (текущие веса
//! smooth-WRR, курсор, генератор случайных чисел) живёт в `Picker`, у каждого
//! потока свой. Подробности и обоснование — в `docs/learn/07-load-balancing.md`.

mod algo;
mod checked;
mod counters;
mod dyncookie;
mod elsewhere;
mod hashed;
mod history;
mod idle;
mod keys;
mod kept;
mod lease;
mod list;
mod names;
mod picker;
mod place;
mod pool;
mod queue;
mod ranks;
mod redispatch;
mod restore;
mod rooms;
mod server;
mod strategy;
mod tables;
mod track;

pub use names::names;
pub(crate) use checked::Finding;
pub use algo::{Algo, UnsupportedBalance};
pub use hashed::{HashMethod, HashOptions, hash_func, hash_options};
pub use elsewhere::Elsewhere;
pub use history::Past;
pub use idle::{Idle, IdlePlace, IdleSpec};
pub use lease::Lease;
pub use list::Seat;
pub use picker::{Meant, PickError, Picker};
pub use queue::in_line;
pub use ranks::Stay;
pub use redispatch::redispatch_due;
pub use dyncookie::{Cookie, DynamicCookies, hash_of};
pub use pool::{NameTaken, Origin, Pool, PoolOptions, ServerSpec, Stays, auto_fullconn};
pub use place::Addrs;
pub use restore::{RUNNING, STARTING, STOPPED, STOPPING, Saved};
pub(crate) use rooms::Room;
pub use server::{AdminState, Server};
