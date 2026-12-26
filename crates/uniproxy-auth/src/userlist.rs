//! The userlist: `group` and `user` lines, membership, and credential checks.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use crate::basic::parse_basic;
use crate::cache::{DEFAULT_CAPACITY, VerifyCache, credential_key};
use crate::config::tokenize;
use crate::error::ConfigError;
use crate::hash::{Scheme, StoredHash, plain_eq};

/// Build options for a [`Userlist`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Accept MD5-crypt (`$1$`) hashes, for importing legacy files. Off by default.
    pub allow_weak_hashes: bool,
    /// Entries in the per-list verification cache. `0` disables it. Default 1024.
    pub cache_capacity: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            allow_weak_hashes: false,
            cache_capacity: DEFAULT_CAPACITY,
        }
    }
}

enum Secret {
    Plain(String),
    Hashed(StoredHash),
}

struct User {
    secret: Secret,
    /// Groups the user belongs to, from `user ... groups` and from `group ... users`.
    groups: BTreeSet<String>,
}

/// A parsed userlist.
///
/// The list is immutable after parsing. A change means parsing again and swapping the new value
/// in. That is also how the verification cache gets invalidated: a new list has an empty cache.
pub struct Userlist {
    users: BTreeMap<String, User>,
    warnings: Vec<String>,
    /// Stand-in for unknown users. It is a real stored hash of the most common (scheme, cost)
    /// in the list, so an unknown login costs about the same as a known one.
    dummy: Option<StoredHash>,
    cache: Option<VerifyCache>,
}

impl std::fmt::Debug for Userlist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Names only: secrets never appear in Debug output.
        f.debug_struct("Userlist")
            .field("users", &self.users.keys().collect::<Vec<_>>())
            .field("cache_len", &self.cache_len())
            .finish()
    }
}

struct UserDef {
    line: usize,
    secret: Secret,
    groups: Vec<String>,
}

struct GroupDef {
    line: usize,
    members: Vec<String>,
}

impl Userlist {
    /// Parses section lines (`group` and `user` directives) with default [`Options`].
    pub fn parse<'a, I>(lines: I) -> Result<Userlist, ConfigError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        Self::parse_with(lines, &Options::default())
    }

    /// Parses section lines with explicit options.
    ///
    /// Blank lines and lines starting with `#` are ignored. Errors name the 1-based line.
    pub fn parse_with<'a, I>(lines: I, options: &Options) -> Result<Userlist, ConfigError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut groups: BTreeMap<String, GroupDef> = BTreeMap::new();
        let mut users: BTreeMap<String, UserDef> = BTreeMap::new();

        for (index, raw) in lines.into_iter().enumerate() {
            let line = index + 1;
            let tokens = tokenize(raw).map_err(|m| ConfigError::at(line, m))?;
            let Some((keyword, args)) = tokens.split_first() else {
                continue;
            };
            match keyword.as_str() {
                "group" => parse_group(line, args, &mut groups)?,
                "user" => parse_user(line, args, options, &mut users)?,
                other => {
                    return Err(ConfigError::at(
                        line,
                        format!("unknown keyword '{other}' (expected 'group' or 'user')"),
                    ));
                }
            }
        }

        // Resolve cross references now, when every name is known.
        let mut memberships: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (name, def) in &users {
            for group in &def.groups {
                if !groups.contains_key(group) {
                    return Err(ConfigError::at(
                        def.line,
                        format!("no such group '{group}' specified in user '{name}'"),
                    ));
                }
                memberships
                    .entry(name.clone())
                    .or_default()
                    .insert(group.clone());
            }
        }
        for (gname, def) in &groups {
            for member in &def.members {
                if !users.contains_key(member) {
                    return Err(ConfigError::at(
                        def.line,
                        format!("no such user '{member}' specified in group '{gname}'"),
                    ));
                }
                memberships
                    .entry(member.clone())
                    .or_default()
                    .insert(gname.clone());
            }
        }

        let mut warnings = Vec::new();
        let mut dummy_counts: BTreeMap<(Scheme, u32), (usize, StoredHash)> = BTreeMap::new();
        let mut table = BTreeMap::new();
        for (name, def) in users {
            if let Secret::Plain(_) = &def.secret {
                warnings.push(format!(
                    "user '{name}' uses insecure-password (plaintext); use a password hash"
                ));
            }
            if let Secret::Hashed(h) = &def.secret {
                let entry = dummy_counts
                    .entry((h.scheme(), h.cost()))
                    .or_insert_with(|| (0, h.clone()));
                entry.0 += 1;
            }
            let groups = memberships.remove(&name).unwrap_or_default();
            table.insert(
                name,
                User {
                    secret: def.secret,
                    groups,
                },
            );
        }
        let dummy = dummy_counts
            .into_values()
            .max_by_key(|(count, _)| *count)
            .map(|(_, hash)| hash);

        let cache = NonZeroUsize::new(options.cache_capacity).map(VerifyCache::new);
        Ok(Userlist {
            users: table,
            warnings,
            dummy,
            cache,
        })
    }

    /// Checks an `Authorization` header value (`None` when the request has none).
    ///
    /// Returns the user-id on success. A malformed header returns `None` at once. An unknown
    /// user runs the verifier against a dummy hash of the same scheme and cost, so it takes
    /// about as long as a wrong password for a known user.
    pub fn check<'a>(&'a self, authorization: Option<&[u8]>) -> Option<&'a str> {
        let header = authorization?;
        let creds = parse_basic(header).ok()?;
        let password = creds.password();
        let known = std::str::from_utf8(creds.user())
            .ok()
            .and_then(|name| self.users.get_key_value(name));
        match known {
            Some((name, user)) => {
                if self.verify_user(name, user, password) {
                    Some(name.as_str())
                } else {
                    None
                }
            }
            None => {
                self.verify_dummy(password);
                None
            }
        }
    }

    /// What can be decided without running a password hash: `Some(Some(user))` when the
    /// credentials are known good (plaintext password, or a cached success), `Some(None)`
    /// when they are certainly wrong (no header, malformed), `None` when only
    /// [`check`](Self::check) can tell.
    ///
    /// An unknown user is told as a wrong password for a known one is, so that neither the answer nor its
    /// time shows which names exist: `None` in a list with hashes, where the slow path runs the dummy hash,
    /// and `Some(None)` in one without.
    pub fn check_cached<'a>(&'a self, authorization: Option<&[u8]>) -> Option<Option<&'a str>> {
        let Some(header) = authorization else { return Some(None) };
        let Ok(creds) = parse_basic(header) else { return Some(None) };
        let password = creds.password();
        let Some((name, user)) = std::str::from_utf8(creds.user()).ok().and_then(|n| self.users.get_key_value(n)) else {
            if self.dummy.is_some() {
                return None;
            }
            self.verify_dummy(password);
            return Some(None);
        };
        match &user.secret {
            Secret::Plain(stored) => {
                if plain_eq(password, stored.as_bytes()) {
                    Some(Some(name.as_str()))
                } else if self.dummy.is_some() {
                    // Defer to the slow path in a mixed list so a wrong plaintext password pays
                    // the same dummy hash cost as an unknown user or hashed account.
                    None
                } else {
                    Some(None)
                }
            }
            Secret::Hashed(hash) => {
                let cache = self.cache.as_ref()?;
                cache.contains(&credential_key(name, password, hash.text())).then_some(Some(name.as_str()))
            }
        }
    }

    /// Every group `user` belongs to (no password check).
    pub fn groups_of(&self, user: &str) -> impl Iterator<Item = &str> {
        self.users.get(user).into_iter().flat_map(|u| u.groups.iter().map(String::as_str))
    }

    /// True when `user` exists and belongs to at least one of `groups`.
    ///
    /// This is a directory lookup and does not check the password. Call [`check`](Self::check)
    /// first, as HAProxy's `http_auth_group` does.
    pub fn user_in_groups(&self, user: &str, groups: &[&str]) -> bool {
        self.users
            .get(user)
            .is_some_and(|u| groups.iter().any(|g| u.groups.contains(*g)))
    }

    /// Warnings found while parsing, such as plaintext passwords.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Entries currently in the verification cache (0 when it is disabled).
    pub fn cache_len(&self) -> usize {
        self.cache.as_ref().map_or(0, VerifyCache::len)
    }

    /// Empties the verification cache.
    pub fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear();
        }
    }

    fn verify_user(&self, name: &str, user: &User, password: &[u8]) -> bool {
        match &user.secret {
            Secret::Plain(stored) => {
                if plain_eq(password, stored.as_bytes()) {
                    true
                } else {
                    if self.dummy.is_some() {
                        self.verify_dummy(password);
                    }
                    false
                }
            }
            Secret::Hashed(hash) => match &self.cache {
                None => hash.verify(password),
                Some(cache) => {
                    // Keyed on the full credential pair and the stored hash, so a changed
                    // hash never matches an old entry. Only successes are stored.
                    let key = credential_key(name, password, hash.text());
                    if cache.contains(&key) {
                        return true;
                    }
                    let ok = hash.verify(password);
                    if ok {
                        cache.insert(key);
                    }
                    ok
                }
            },
        }
    }

    fn verify_dummy(&self, password: &[u8]) {
        let result = match &self.dummy {
            Some(hash) => hash.verify(password),
            None => plain_eq(password, b""),
        };
        std::hint::black_box(result);
    }
}

fn parse_group(
    line: usize,
    args: &[String],
    groups: &mut BTreeMap<String, GroupDef>,
) -> Result<(), ConfigError> {
    let usage = "expected: group <name> [users <user>,<user>,...]";
    let (name, members) = match args {
        [name] => (name, Vec::new()),
        [name, kw, list] if kw == "users" => {
            let members: Vec<String> = list.split(',').map(str::to_string).collect();
            if members.iter().any(String::is_empty) {
                return Err(ConfigError::at(line, "empty user name in users list"));
            }
            (name, members)
        }
        _ => return Err(ConfigError::at(line, usage)),
    };
    if name.is_empty() {
        return Err(ConfigError::at(line, "group name must not be empty"));
    }
    if groups.contains_key(name) {
        return Err(ConfigError::at(
            line,
            format!("group '{name}' defined twice"),
        ));
    }
    groups.insert(name.clone(), GroupDef { line, members });
    Ok(())
}

fn parse_user(
    line: usize,
    args: &[String],
    options: &Options,
    users: &mut BTreeMap<String, UserDef>,
) -> Result<(), ConfigError> {
    let Some((name, rest)) = args.split_first() else {
        return Err(ConfigError::at(line, "expected: user <name> ..."));
    };
    if name.is_empty() {
        return Err(ConfigError::at(line, "user name must not be empty"));
    }
    if users.contains_key(name) {
        return Err(ConfigError::at(
            line,
            format!("user '{name}' defined twice"),
        ));
    }
    let mut secret: Option<Secret> = None;
    let mut groups: Option<Vec<String>> = None;
    let mut i = 0;
    while i < rest.len() {
        let keyword = rest[i].as_str();
        let Some(value) = rest.get(i + 1) else {
            return Err(ConfigError::at(
                line,
                format!("user '{name}': '{keyword}' needs a value"),
            ));
        };
        match keyword {
            "password" => {
                if secret.is_some() {
                    return Err(ConfigError::at(
                        line,
                        format!("user '{name}': a password is already given"),
                    ));
                }
                let hash = StoredHash::parse(value, options.allow_weak_hashes)
                    .map_err(|m| ConfigError::at(line, format!("user '{name}': {m}")))?;
                secret = Some(Secret::Hashed(hash));
            }
            "insecure-password" => {
                if secret.is_some() {
                    return Err(ConfigError::at(
                        line,
                        format!("user '{name}': a password is already given"),
                    ));
                }
                if value.is_empty() {
                    return Err(ConfigError::at(
                        line,
                        format!("user '{name}': empty password is refused"),
                    ));
                }
                secret = Some(Secret::Plain(value.clone()));
            }
            "groups" => {
                if groups.is_some() {
                    return Err(ConfigError::at(
                        line,
                        format!("user '{name}': groups given twice"),
                    ));
                }
                let list: Vec<String> = value.split(',').map(str::to_string).collect();
                if list.iter().any(String::is_empty) {
                    return Err(ConfigError::at(
                        line,
                        format!("user '{name}': empty group name"),
                    ));
                }
                groups = Some(list);
            }
            other => {
                return Err(ConfigError::at(
                    line,
                    format!("user '{name}': unexpected '{other}'"),
                ));
            }
        }
        i += 2;
    }
    let secret =
        secret.ok_or_else(|| ConfigError::at(line, format!("user '{name}' has no password")))?;
    users.insert(
        name.clone(),
        UserDef {
            line,
            secret,
            groups: groups.unwrap_or_default(),
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::VERIFY_CALLS;

    fn verify_calls() -> u32 {
        VERIFY_CALLS.with(std::cell::Cell::get)
    }

    fn basic(creds: &str) -> String {
        format!("Basic {}", crate::b64::encode_for_tests(creds.as_bytes()))
    }

    fn list() -> Userlist {
        let hash = bcrypt::hash("tiger-pw", 4).unwrap();
        let line = format!("user tiger password {hash}");
        Userlist::parse([line.as_str()]).unwrap()
    }

    #[test]
    fn unknown_user_still_runs_one_full_verification() {
        let l = list();
        let before = verify_calls();
        assert_eq!(l.check(Some(basic("nobody:whatever").as_bytes())), None);
        assert_eq!(verify_calls() - before, 1, "dummy verification must run");
    }

    #[test]
    fn known_user_wrong_password_runs_one_full_verification() {
        let l = list();
        let before = verify_calls();
        assert_eq!(l.check(Some(basic("tiger:wrong").as_bytes())), None);
        assert_eq!(verify_calls() - before, 1);
    }

    #[test]
    fn malformed_header_runs_no_verification() {
        let l = list();
        let before = verify_calls();
        assert_eq!(l.check(Some(b"Bearer abc")), None);
        assert_eq!(l.check(None), None);
        assert_eq!(verify_calls(), before);
    }

    #[test]
    fn cache_miss_verifies_once_and_hit_verifies_never() {
        let l = list();
        let header = basic("tiger:tiger-pw");
        let before = verify_calls();
        assert_eq!(l.check(Some(header.as_bytes())), Some("tiger"));
        assert_eq!(verify_calls() - before, 1, "miss pays the hash cost");
        let before = verify_calls();
        assert_eq!(l.check(Some(header.as_bytes())), Some("tiger"));
        assert_eq!(verify_calls() - before, 0, "hit pays nothing");
    }

    #[test]
    fn dummy_uses_the_most_common_scheme_and_cost() {
        let rare = bcrypt::hash("a", 10).unwrap();
        let common = bcrypt::hash("b", 4).unwrap();
        let l = Userlist::parse([
            format!("user r1 password {rare}").as_str(),
            format!("user c1 password {common}").as_str(),
            format!("user c2 password {common}").as_str(),
        ])
        .unwrap();
        let dummy = l.dummy.as_ref().expect("hashed list has a dummy");
        assert_eq!(dummy.cost(), 4);
        assert_eq!(dummy.scheme(), Scheme::Bcrypt);
    }

    #[test]
    fn debug_output_never_shows_secrets() {
        let l = Userlist::parse(["user scott insecure-password 'elgato'"]).unwrap();
        let shown = format!("{l:?}");
        assert!(shown.contains("scott"));
        assert!(!shown.contains("elgato"));
    }

    #[test]
    fn mixed_list_wrong_plain_password_runs_dummy_verification() {
        let hash = bcrypt::hash("hashed-pw", 4).unwrap();
        let hashed_line = format!("user alice password {hash}");
        let l = Userlist::parse([hashed_line.as_str(), "user bob insecure-password plain-pw"]).unwrap();

        // Correct plaintext password still succeeds on the fast path.
        assert_eq!(l.check_cached(Some(basic("bob:plain-pw").as_bytes())), Some(Some("bob")));

        // Wrong plaintext password in a mixed list must defer to the slow path and run dummy hash.
        assert_eq!(
            l.check_cached(Some(basic("bob:wrong").as_bytes())),
            None,
            "wrong plaintext password must not short-circuit ahead of hashed users"
        );
        let before = verify_calls();
        assert_eq!(l.check(Some(basic("bob:wrong").as_bytes())), None);
        assert_eq!(verify_calls() - before, 1, "wrong plaintext password in mixed list must run dummy verification");
    }
}
