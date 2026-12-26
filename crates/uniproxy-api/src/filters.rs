//! `show filter classes`, `show filter instances` and `show filter instance`.

use std::fmt::Write as _;

/// In which order filters are looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Global,
    Request,
    Response,
}

const SIDES: [Side; 3] = [Side::Global, Side::Request, Side::Response];

/// The filters there are, in the order in which a request and a response pass them. It is fixed.
const REQUEST: [&str; 5] = ["spoe", "decomp-req", "http-comp-req", "fcgi", "bwlim-in"];
const RESPONSE: [&str; 6] = ["fcgi", "decomp-res", "spoe", "http-comp-res", "cache-store", "bwlim-out"];

impl Side {
    fn name(self) -> &'static str {
        match self {
            Side::Global => "global",
            Side::Request => "request",
            Side::Response => "response",
        }
    }

    pub fn of(word: &str) -> Option<Side> {
        SIDES.into_iter().find(|side| side.name() == word)
    }

    fn classes(self) -> Vec<&'static str> {
        match self {
            Side::Request => REQUEST.to_vec(),
            Side::Response => RESPONSE.to_vec(),
            Side::Global => {
                let only_here = RESPONSE.into_iter().filter(|c| !REQUEST.contains(c));
                REQUEST.into_iter().chain(only_here).collect()
            }
        }
    }
}

/// What the runtime API is asked about filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterQuery {
    /// `show filter classes [side]`
    Classes(Option<Side>),
    /// `show filter instances <proxy> [side]`
    Instances { proxy: String, side: Option<Side> },
    /// `show filter instance <proxy> <class>[/<id>]`
    Instance { proxy: String, class: String, id: Option<String> },
}

/// A filter that a proxy has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub class: String,
    pub id: Option<String>,
    pub args: String,
}

/// Reads the words after `show filter`. `Err`: what HAProxy says to them.
pub(crate) fn parse(words: &[&str]) -> Result<FilterQuery, String> {
    let side = |word: &[&str]| match word {
        [] => Ok(None),
        [word] => Side::of(word).map(Some).ok_or_else(|| "'global', 'request' or 'response' expected".to_owned()),
        _ => Err("too many arguments".to_owned()),
    };
    match words {
        ["classes", rest @ ..] => side(rest).map(FilterQuery::Classes),
        ["instances"] => Err("a proxy name is expected".into()),
        ["instances", proxy, rest @ ..] => Ok(FilterQuery::Instances { proxy: (*proxy).to_owned(), side: side(rest)? }),
        ["instance", proxy, instance] => {
            let (class, id) = instance.split_once('/').map_or((*instance, None), |(class, id)| (class, Some(id.to_owned())));
            Ok(FilterQuery::Instance { proxy: (*proxy).to_owned(), class: class.to_owned(), id })
        }
        ["instance", ..] => Err("a proxy name and a instance (class[/id]) are expected".into()),
        _ => Err("'classes', 'instances' or 'instance' expected".into()),
    }
}

/// The answer; `filters` gives those of a proxy, `None` when there is no such proxy.
pub(crate) fn answer(query: &FilterQuery, filters: impl FnOnce(&str) -> Option<Vec<Filter>>) -> Result<String, String> {
    let of = |side: Option<Side>| side.map_or(SIDES.to_vec(), |side| vec![side]);
    let row = |out: &mut String, side: Side, names: Vec<String>| {
        let names = if names.is_empty() { "<none>".to_owned() } else { names.join(" > ") };
        _ = writeln!(out, "{}: {names}", side.name());
    };
    let mut out = String::new();
    match query {
        FilterQuery::Classes(side) => {
            for side in of(*side) {
                row(&mut out, side, side.classes().into_iter().map(str::to_owned).collect());
            }
        }
        FilterQuery::Instances { proxy, side } => {
            let all = filters(proxy).ok_or("unknown proxy")?;
            for side in of(*side) {
                let name = |f: &Filter| f.id.as_ref().map_or_else(|| f.class.clone(), |id| format!("{}/{id}", f.class));
                let in_order = side.classes().into_iter().flat_map(|class| all.iter().filter(move |f| f.class == class));
                row(&mut out, side, in_order.map(name).collect());
            }
        }
        FilterQuery::Instance { proxy, class, id } => {
            let all = filters(proxy).ok_or("unknown proxy")?;
            if !Side::Global.classes().contains(&class.as_str()) {
                return Err("unknown filter class".into());
            }
            let mut of_class = all.iter().filter(|f| f.class == *class && id.as_ref().is_none_or(|id| f.id.as_ref() == Some(id)));
            let found = match (of_class.next(), of_class.next(), id) {
                (Some(_), Some(_), None) => return Err("several instances of this class, an id is required".into()),
                (Some(one), ..) => one,
                (None, _, Some(_)) => return Err("unknown instance".into()),
                (None, ..) => return Err("no instance of this class for this proxy".into()),
            };
            let sides: String = [Side::Request, Side::Response].into_iter().filter(|s| s.classes().contains(&class.as_str())).map(|s| format!(" {}", s.name())).collect();
            let text = |t: &str| if t.is_empty() { "<none>".to_owned() } else { t.to_owned() };
            _ = write!(
                out,
                "class:      {class}\nid:         {}\nstate:      enabled\nsides:      global{sides}\nargs:       {}\n",
                text(found.id.as_deref().unwrap_or_default()),
                text(&found.args)
            );
        }
    }
    Ok(out)
}
