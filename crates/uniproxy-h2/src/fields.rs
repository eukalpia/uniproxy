//! The fields of a message.

use std::fmt;

/// The fields of a message, in their order. They lie one behind the other: a list asks for memory
/// twice, however many fields it has.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Fields {
    bytes: Vec<u8>,
    /// Where the name of each one ends, and its value.
    ends: Vec<(usize, usize)>,
}

impl Fields {
    pub const fn new() -> Fields {
        Fields { bytes: Vec::new(), ends: Vec::new() }
    }

    /// With room for so many `fields`, of so many `bytes` together.
    pub fn with_capacity(fields: usize, bytes: usize) -> Fields {
        Fields { bytes: Vec::with_capacity(bytes), ends: Vec::with_capacity(fields) }
    }

    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        self.bytes.extend_from_slice(name);
        let end = self.bytes.len();
        self.bytes.extend_from_slice(value);
        self.ends.push((end, self.bytes.len()));
    }

    /// [`Fields::push`], the name in lower case.
    pub fn push_lower(&mut self, name: &[u8], value: &[u8]) {
        let start = self.bytes.len();
        self.push(name, value);
        self.bytes[start..start + name.len()].make_ascii_lowercase();
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&[u8], &[u8])> + ExactSizeIterator + Clone {
        (0..self.ends.len()).map(|i| {
            let start = i.checked_sub(1).map_or(0, |before| self.ends[before].1);
            let (name, value) = self.ends[i];
            (&self.bytes[start..name], &self.bytes[name..value])
        })
    }

    /// The value of the first field `name`.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.iter().find(|(n, _)| *n == name).map(|(_, value)| value)
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// The length of all names and values.
    pub fn size(&self) -> usize {
        self.bytes.len()
    }
}

impl<N: AsRef<[u8]>, V: AsRef<[u8]>> FromIterator<(N, V)> for Fields {
    fn from_iter<I: IntoIterator<Item = (N, V)>>(all: I) -> Fields {
        let mut fields = Fields::new();
        all.into_iter().for_each(|(name, value)| fields.push(name.as_ref(), value.as_ref()));
        fields
    }
}

impl<N: AsRef<[u8]>, V: AsRef<[u8]>> PartialEq<Vec<(N, V)>> for Fields {
    fn eq(&self, other: &Vec<(N, V)>) -> bool {
        self.iter().eq(other.iter().map(|(name, value)| (name.as_ref(), value.as_ref())))
    }
}

impl fmt::Debug for Fields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter().map(|(name, value)| (name.escape_ascii().to_string(), value.escape_ascii().to_string()))).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_gives_back_what_it_was_given() {
        let all = [("a", "1"), ("", "2"), ("b", ""), ("", ""), ("a", "3")];
        let fields: Fields = all.into_iter().collect();
        assert_eq!(fields, all.to_vec());
        assert_ne!(fields, all[1..].to_vec());
        assert_eq!((fields.len(), fields.size(), fields.is_empty()), (5, 6, false));
        assert_eq!((fields.get(b"a"), fields.get(b"b"), fields.get(b"c")), (Some(&b"1"[..]), Some(&b""[..]), None));
        assert!(fields.iter().rev().map(|(_, value)| value).eq([&b"3"[..], b"", b"", b"2", b"1"]));
        assert_ne!([("ab", "c")].into_iter().collect::<Fields>(), [("a", "bc")].into_iter().collect::<Fields>());
        assert!(Fields::new().iter().next().is_none() && Fields::new().is_empty());
    }

    #[test]
    fn only_the_name_is_put_in_lower_case() {
        let mut fields = Fields::with_capacity(2, 20);
        fields.push(b"First", b"One");
        fields.push_lower(b"Second", b"Two");
        assert_eq!(fields, vec![("First", "One"), ("second", "Two")]);
    }
}
