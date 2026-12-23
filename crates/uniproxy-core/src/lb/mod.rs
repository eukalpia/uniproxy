//! Пул серверов и алгоритмы балансировки (этап 1, задача 4).
//!
//! Общее состояние (`Pool`, `Server`) лежит в `Arc` и доступно всем потокам:
//! атомики `active` и `up`, без блокировок. Состояние алгоритма (текущие веса
//! smooth-WRR, курсор, генератор случайных чисел) живёт в `Picker`, у каждого
//! потока свой. Подробности и обоснование — в `docs/learn/07-load-balancing.md`.

mod algo;
mod counters;
mod hashed;
mod history;
mod keys;
mod lease;
mod names;
mod picker;
mod place;
mod pool;
mod queue;
mod server;
mod strategy;
mod track;

pub use names::names;
pub use algo::{Algo, UnsupportedBalance};
pub use hashed::{HashMethod, HashOptions};
pub use history::Past;
pub use lease::Lease;
pub use picker::{Meant, PickError, Picker};
pub use queue::in_line;
pub use pool::{Pool, PoolOptions, ServerSpec};
pub use place::Addrs;
pub use server::{AdminState, Server};
