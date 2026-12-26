//! The place of a request in the queue of its servers (`set-priority-class`, `set-priority-offset`).

use super::Edits;

/// Who is served first of those who wait: a lower class before a higher one, and in a class who came
/// first, as if it had come `offset_ms` later (or earlier, when that is negative).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Priority {
    class: i16,
    offset_ms: i32,
}

/// The limits of HAProxy. What a rule gives beyond them is cut to them.
const MOST_CLASS: i64 = 2047;
const MOST_OFFSET: i64 = 524_287;

impl Priority {
    pub fn new(class: i64, offset_ms: i64) -> Priority {
        let cut = |n: i64, most: i64| n.clamp(-most, most);
        Priority { class: cut(class, MOST_CLASS) as i16, offset_ms: cut(offset_ms, MOST_OFFSET) as i32 }
    }

    pub fn class(self) -> i16 {
        self.class
    }

    pub fn offset_ms(self) -> i32 {
        self.offset_ms
    }
}

/// Which half of a priority a rule sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PriorityPart {
    Class,
    Offset,
}

impl Edits {
    /// The priority as the rules have set it, if they did.
    pub fn priority(&self) -> Option<Priority> {
        self.priority
    }

    /// Sets one half; the other stays as it is.
    pub(crate) fn set_priority(&mut self, part: PriorityPart, value: i64) {
        let now = self.priority.unwrap_or_default();
        self.priority = Some(match part {
            PriorityPart::Class => Priority { class: Priority::new(value, 0).class, ..now },
            PriorityPart::Offset => Priority { offset_ms: Priority::new(0, value).offset_ms, ..now },
        });
    }
}
