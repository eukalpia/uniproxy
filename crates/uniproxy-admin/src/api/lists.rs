//! Maps and the pattern lists of ACLs in the runtime API.

use std::sync::Arc;

use uniproxy_acl::lists::{Change, Columns, Entry, EntryId, List, Lists};
use uniproxy_api::{MapEntry, MapKind, MapMatch, MapRow, MapSummary, MapTable};

/// An ACL may use the keys of a map (`-M`), so `acl` commands take both.
fn is(kind: MapKind, list: &List) -> bool {
    kind == MapKind::Acl || list.columns() == Columns::KeyAndValue
}

pub(super) fn summaries(lists: &Lists, kind: MapKind) -> Vec<MapSummary> {
    let all = lists.all().into_iter().enumerate();
    let shown = all.filter(|(_, l)| (l.columns() == Columns::KeyAndValue) == (kind == MapKind::Map));
    shown
        .map(|(id, l)| {
            let (version, last_version) = l.versions();
            MapSummary { id, name: l.name().to_owned(), entries: l.len(), version, last_version }
        })
        .collect()
}

pub(super) fn by_name(lists: &Lists, kind: MapKind, name: &str) -> Option<Box<dyn MapTable>> {
    let list = lists.get(name).filter(|l| is(kind, l))?;
    Some(Box::new(Control(list)))
}

struct Control(Arc<List>);

fn row(id: EntryId, e: &Entry) -> MapRow {
    MapRow { id: id.0, key: e.key.to_vec(), value: e.value.to_vec() }
}

fn change(entry: &MapEntry) -> Change<'_> {
    match entry {
        MapEntry::Key(k) => Change::Key(k.as_bytes()),
        MapEntry::Id(id) => Change::Id(EntryId(*id)),
    }
}

impl MapTable for Control {
    fn page(&self, version: Option<u32>, from: usize, max: usize) -> Option<(Vec<MapRow>, Option<usize>)> {
        let (entries, next) = self.0.page(version, from, max)?;
        Some((entries.iter().map(|(id, e)| row(*id, e)).collect(), next))
    }

    fn lookup(&self, value: &str) -> Vec<MapMatch> {
        let found = self.0.lookup(value).into_iter();
        found
            .map(|(way, entry)| MapMatch {
                method: way.method.name(),
                icase: way.icase,
                indexed: way.is_indexed(),
                entry: entry.map(|(id, e)| row(id, &e)),
            })
            .collect()
    }

    fn add(&self, version: Option<u32>, entries: &[(String, String)]) -> Result<(), String> {
        self.0.add(version, entries.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())))
    }

    fn del(&self, entry: &MapEntry) -> bool {
        self.0.remove(change(entry))
    }

    fn set(&self, entry: &MapEntry, value: &str) -> bool {
        self.0.set(change(entry), value.as_bytes())
    }

    fn clear(&self, version: Option<u32>) -> Result<(), String> {
        self.0.clear(version)
    }

    fn prepare(&self) -> Result<u32, String> {
        self.0.prepare()
    }

    fn commit(&self, version: u32) -> Result<(), String> {
        self.0.commit(version)
    }
}
