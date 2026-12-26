//! Conditions of rules and routes: `{ a } !{ b } || { c }`. HAProxy has no parentheses, so a condition is kept as
//! alternatives of tests, and what cannot be written that way in a sane length is refused.

use std::collections::BTreeSet;

/// The most alternatives of one condition, and the most tests in one of them.
const MOST: usize = 64;

/// What a test looks at that a rule may change.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dep {
    Var(String),
    /// In lower case.
    Header(String),
    Method,
    Query,
    /// The path as it is now.
    Path,
}

pub type Deps = BTreeSet<Dep>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Atom {
    /// `{ method GET }`, or the name of an ACL.
    pub text: String,
    pub negated: bool,
    pub deps: Deps,
}

impl Atom {
    pub fn new(test: &str, deps: impl IntoIterator<Item = Dep>) -> Atom {
        Atom { text: format!("{{ {test} }}"), negated: false, deps: deps.into_iter().collect() }
    }

    /// `var` is there.
    pub fn is_set(var: &str) -> Atom {
        Atom::new(&format!("var({var}) -m found"), [Dep::Var(var.to_owned())])
    }

    pub fn not(self) -> Atom {
        Atom { negated: !self.negated, ..self }
    }

    fn write(&self) -> String {
        format!("{}{}", if self.negated { "!" } else { "" }, self.text)
    }
}

/// Any of the alternatives, in each of which every test holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cond(Vec<Vec<Atom>>);

/// The condition has too many alternatives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLong;

impl Cond {
    pub fn always() -> Cond {
        Cond(vec![Vec::new()])
    }

    pub fn never() -> Cond {
        Cond(Vec::new())
    }

    pub fn of(atom: Atom) -> Cond {
        Cond(vec![vec![atom]])
    }

    pub fn is_always(&self) -> bool {
        self.0.iter().any(Vec::is_empty)
    }

    pub fn is_never(&self) -> bool {
        self.0.is_empty()
    }

    /// How many tests it has.
    pub fn size(&self) -> usize {
        self.0.iter().map(Vec::len).sum()
    }

    /// Whether all that this holds for is in `other` as well, as far as their words tell.
    pub fn is_within(&self, other: &Cond) -> bool {
        self.0.iter().all(|one| other.0.iter().any(|wide| wide.iter().all(|atom| one.contains(atom))))
    }

    /// The one test that it is, if it is one.
    pub fn single(&self) -> Option<&Atom> {
        match self.0.as_slice() {
            [one] if one.len() == 1 => one.first(),
            _ => None,
        }
    }

    pub fn and(&self, other: &Cond) -> Result<Cond, TooLong> {
        let mut out: Vec<Vec<Atom>> = Vec::new();
        for a in &self.0 {
            for b in &other.0 {
                let mut both = a.clone();
                for atom in b {
                    if !both.contains(atom) {
                        both.push(atom.clone());
                    }
                }
                // (A test and its opposite never hold together.)
                if both.iter().any(|x| both.contains(&x.clone().not())) || out.contains(&both) {
                    continue;
                }
                if out.len() >= MOST || both.len() > MOST {
                    return Err(TooLong);
                }
                out.push(both);
            }
        }
        Ok(Cond(out).settled())
    }

    pub fn or(mut self, other: Cond) -> Result<Cond, TooLong> {
        for one in other.0 {
            if !self.0.contains(&one) {
                self.0.push(one);
            }
        }
        if self.0.len() > MOST { Err(TooLong) } else { Ok(self.settled()) }
    }

    pub fn not(&self) -> Result<Cond, TooLong> {
        let mut out = Cond::always();
        for one in &self.0 {
            out = out.and(&Cond(one.iter().map(|atom| vec![atom.clone().not()]).collect()))?;
        }
        Ok(out)
    }

    /// What is left to ask where `known` holds. Both are of tests that stay what they are.
    pub fn given(&self, known: &Cond) -> Cond {
        let holds = |atom: &Atom| known.0.iter().all(|one| one.contains(atom));
        let mut out = Vec::new();
        for one in &self.0 {
            if one.iter().any(|atom| holds(&atom.clone().not())) {
                continue;
            }
            out.push(one.iter().filter(|atom| !holds(atom)).cloned().collect());
        }
        Cond(out).settled()
    }

    /// With an alternative that asks for nothing, the others say nothing.
    fn settled(self) -> Cond {
        if self.is_always() { Cond::always() } else { self }
    }

    pub fn deps(&self) -> impl Iterator<Item = &Dep> {
        self.0.iter().flatten().flat_map(|atom| &atom.deps)
    }

    /// Whether what `changed` has could make another answer of it.
    pub fn depends_on(&self, changed: &Deps) -> bool {
        self.deps().any(|dep| changed.contains(dep))
    }

    /// `if ...` behind a rule; nothing if it always holds.
    pub fn suffix(&self) -> String {
        if self.is_always() { String::new() } else { format!(" if {}", self.text()) }
    }

    pub fn text(&self) -> String {
        let all: Vec<String> = self.0.iter().map(|one| one.iter().map(Atom::write).collect::<Vec<_>>().join(" ")).collect();
        all.join(" || ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(name: &str) -> Cond {
        Cond::of(Atom::new(name, []))
    }

    #[test]
    fn alternatives_are_multiplied_out() {
        let ab = t("a").or(t("b")).unwrap();
        assert_eq!(ab.and(&t("c")).unwrap().text(), "{ a } { c } || { b } { c }");
        assert_eq!(ab.not().unwrap().text(), "!{ a } !{ b }");
        assert_eq!(ab.and(&t("c")).unwrap().not().unwrap().text(), "!{ a } !{ b } || !{ a } !{ c } || !{ c } !{ b } || !{ c }");
        assert!(ab.clone().or(Cond::always()).unwrap().is_always());
        assert!(t("a").and(&t("a").not().unwrap()).unwrap().is_never());
        assert!(Cond::never().not().unwrap().is_always());
        assert!(Cond::always().not().unwrap().is_never());
        assert_eq!(Cond::always().suffix(), "");
        assert!(ab.and(&t("c")).unwrap().is_within(&ab) && !ab.is_within(&t("a")) && ab.is_within(&Cond::always()));
    }

    #[test]
    fn what_is_known_is_not_asked_again() {
        let known = t("a").and(&t("b").not().unwrap()).unwrap();
        assert!(t("a").given(&known).is_always());
        assert!(t("b").given(&known).is_never());
        assert_eq!(t("a").and(&t("c")).unwrap().given(&known).text(), "{ c }");
        assert_eq!(t("a").given(&t("a").or(t("c")).unwrap()).text(), "{ a }");
        assert_eq!(t("a").given(&Cond::always()).text(), "{ a }");
    }

    #[test]
    fn a_condition_does_not_grow_without_end() {
        let mut all = Cond::always();
        let mut grown = Ok(());
        for i in 0..20 {
            match all.and(&t(&format!("a{i}")).or(t(&format!("b{i}"))).unwrap()) {
                Ok(next) => all = next,
                Err(e) => grown = Err(e),
            }
        }
        assert_eq!(grown, Err(TooLong));
    }
}
