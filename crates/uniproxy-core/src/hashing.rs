//! Хеш-балансировка HAProxy (`balance uri|url_param|hdr|rdp-cookie|source`, `hash-type`,
//! `hash-balance-factor`): чистые функции без ввода-вывода.
//!
//! Модуль ничего не знает о соединениях. Он выдаёт три вещи:
//! - хеш-функции (`sdbm`, `djb2`, `wt6`, `crc32`, `none`) и модификатор `avalanche`;
//! - выборку ключа из частей запроса (`uri_key`, `url_param_key`, `hdr_key`, `rdp_cookie_key`);
//! - два выборщика сервера: [`MapTable`] (map-based) и [`ChashRing`] (consistent, с
//!   ограниченной нагрузкой).
//!
//! Побайтово повторяет C-код HAProxy: `src/hash.c`, `src/intops.c` (`full_hash`),
//! `src/lb_map.c`, `src/lb_chash.c`, `src/backend.c`, `src/payload.c`. Вывод эталонов и
//! разбор отличий — в `docs/learn/27-hash-balancing.md`.

/// Сколько точек кольца получает сервер на единицу веса (`BE_WEIGHT_SCALE` в
/// `include/haproxy/backend-t.h`). Вес 1 даёт 16 точек, вес 3 даёт 48.
pub const BE_WEIGHT_SCALE: u32 = 16;

/// Имя cookie по умолчанию для `rdp-cookie` (`backend.c`: "mstshash").
pub const RDP_COOKIE_NAME: &[u8] = b"mstshash";

/// Хеш-функция над ключом. Имена совпадают с `hash-type <method> <function>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashFunc {
    /// `sdbm` (по умолчанию).
    Sdbm,
    /// `djb2`.
    Djb2,
    /// `wt6`.
    Wt6,
    /// `crc32`.
    Crc32,
    /// `none`: ключ читается как десятичное целое.
    None,
}

/// SDBM, `hash.c` `hash_sdbm`: `hash = c + (hash << 6) + (hash << 16) - hash`.
pub fn sdbm(key: &[u8]) -> u32 {
    key.iter().fold(0u32, |h, &c| {
        u32::from(c)
            .wrapping_add(h << 6)
            .wrapping_add(h << 16)
            .wrapping_sub(h)
    })
}

/// DJB2, `hash.c` `hash_djb2`: `hash = ((hash << 5) + hash) + c` из 5381.
pub fn djb2(key: &[u8]) -> u32 {
    key.iter().fold(5381u32, |h, &c| {
        (h << 5).wrapping_add(h).wrapping_add(u32::from(c))
    })
}

/// WT6, `hash.c` `hash_wt6`: нелинейная смесь с переменными шагами поворота.
pub fn wt6(key: &[u8]) -> u32 {
    let mut h0: u32 = 0xa53c_965a;
    let mut h1: u32 = 0x5ca6_953a;
    let mut step0: u32 = 6;
    let mut step1: u32 = 18;

    for &c in key {
        let t = u32::from(c);
        h0 = !(h0 ^ t);
        h1 = !(h1.wrapping_add(t));

        // В C сдвиги записаны как (x << s) | (x >> (32 - s)); при s = 0 это x. rotate_left
        // дает то же самое для всех s в 0..32 и не нарушает правило сдвига.
        let next_h0 = h1.rotate_left(step0);
        h1 = h0.rotate_left(step1);
        h0 = next_h0;

        let t = ((h0 >> 16) ^ h1) & 0xffff;
        step0 = t & 0x1f;
        step1 = t >> 11;
    }
    h0 ^ h1
}

/// CRC-32 (reflected, poly 0xedb88320), `hash.c` `hash_crc32`: начальное ~0, итог ~.
pub fn crc32(key: &[u8]) -> u32 {
    let mut hash = !0u32;
    for &c in key {
        hash ^= u32::from(c);
        for _ in 0..8 {
            hash = (hash >> 1) ^ if hash & 1 != 0 { 0xedb8_8320 } else { 0 };
        }
    }
    !hash
}

/// `none`, `backend.c` `gen_hash`: `read_int64` (знак, затем десятичные цифры), результат
/// усечён до 32 бит. Переполнение насыщается до 2^64-1, как в `read_uint64`. Нецифровой
/// ключ даёт 0.
pub fn none_hash(key: &[u8]) -> u32 {
    let (neg, digits) = match key.first() {
        Some(b'-') => (true, &key[1..]),
        Some(b'+') => (false, &key[1..]),
        _ => (false, key),
    };
    let mut i: u64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            break;
        }
        i = i.saturating_mul(10).saturating_add(u64::from(c - b'0'));
    }
    // intops.c `read_int64`: модуль ограничен, знак применяется как в long long.
    let signed: i64 = if neg {
        if i > 0x8000_0000_0000_0000 {
            i64::MIN
        } else {
            (i as i64).wrapping_neg()
        }
    } else if i > i64::MAX as u64 {
        i64::MAX
    } else {
        i as i64
    };
    // Преобразование long long -> unsigned int в C берёт остаток по модулю 2^32.
    signed as u32
}

/// Полный avalanche-миксер Боба Дженкинса, `intops.c` `__full_hash`. Умножение на
/// 3221225473 (0xc0000001) по модулю 2^32.
pub fn full_hash(a: u32) -> u32 {
    let mut a = a.wrapping_add(0x7ed5_5d16).wrapping_add(a << 12);
    a = (a ^ 0xc761_c23c) ^ (a >> 19);
    a = a.wrapping_add(0x1656_67b1).wrapping_add(a << 5);
    a = (a.wrapping_add(0xd3a2_646c)) ^ (a << 9);
    a = a.wrapping_add(0xfd70_46c5).wrapping_add(a << 3);
    a = (a ^ 0xb55a_4f09) ^ (a >> 16);
    a.wrapping_mul(3_221_225_473)
}

/// Хеш ключа: функция и, если `avalanche`, `full_hash` поверх результата
/// (`backend.c` `gen_hash`).
pub fn gen_hash(func: HashFunc, avalanche: bool, key: &[u8]) -> u32 {
    let h = match func {
        HashFunc::Sdbm => sdbm(key),
        HashFunc::Djb2 => djb2(key),
        HashFunc::Wt6 => wt6(key),
        HashFunc::Crc32 => crc32(key),
        HashFunc::None => none_hash(key),
    };
    if avalanche { full_hash(h) } else { h }
}

/// Ключ из URI, `backend.c` `get_server_uh`.
///
/// - `path_only`: сначала берётся путь. Для абсолютной формы `scheme://authority/path` путь
///   начинается с первого `/` после authority (`http_parse_path` в HAProxy). Без authority
///   путь пуст. Для origin-формы (`/a/b`) URI уже путь.
/// - `len`: ограничение длины ключа в байтах (`len N`, N >= 1).
/// - `depth`: число уровней каталогов (`depth N`, N >= 1). Ключ обрывается перед (N+1)-м `/`.
/// - `whole`: без `whole` ключ обрывается на `?`; с `whole` строка запроса входит в ключ.
///
/// Ключ не отсутствует: даже пустой путь хешируется, как в HAProxy.
pub fn uri_key(
    target: &[u8],
    whole: bool,
    len: Option<usize>,
    depth: Option<usize>,
    path_only: bool,
) -> &[u8] {
    let path = if path_only { path_of(target) } else { target };
    let path = match len {
        Some(l) => &path[..path.len().min(l)],
        None => path,
    };
    // depth хранится как N+1 (backend.c: "we store the position of the ending '/'").
    let stop_slash = depth.map(|d| d.saturating_add(1));

    let mut end = path.len();
    let mut slashes = 0usize;
    for (i, &c) in path.iter().enumerate() {
        if c == b'/' {
            slashes += 1;
            if Some(slashes) == stop_slash {
                end = i;
                break;
            }
        } else if c == b'?' && !whole {
            end = i;
            break;
        }
    }
    &path[..end]
}

/// Путь из URI в абсолютной форме (`scheme://authority/path?q`), иначе сам URI.
fn path_of(target: &[u8]) -> &[u8] {
    let Some(pos) = target.windows(3).position(|w| w == b"://") else {
        return target;
    };
    let scheme = &target[..pos];
    let valid_scheme = !scheme.is_empty()
        && scheme
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
    if !valid_scheme {
        return target;
    }
    let rest = &target[pos + 3..];
    match rest.iter().position(|&c| c == b'/' || c == b'?') {
        Some(i) if rest[i] == b'/' => &rest[i..],
        _ => &[],
    }
}

/// Ключ из параметра строки запроса, `backend.c` `get_server_ph`.
///
/// `query` — часть URI после `?`. Берётся значение первого пары `name=value`, у которой
/// имя совпадает точно (регистр важен). Значение — всё после первого `=` до `&`. Пустое
/// значение, параметр без `=` и отсутствие параметра дают `None`: caller откатывается на
/// round-robin, как написано в документации HAProxy.
pub fn url_param_key<'a>(query: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    if name.is_empty() {
        return None;
    }
    for pair in query.split(|&c| c == b'&') {
        let Some(rest) = pair.strip_prefix(name) else {
            continue;
        };
        let Some(value) = rest.strip_prefix(b"=") else {
            continue;
        };
        // Как в C: решает первое вхождение имени.
        return (!value.is_empty()).then_some(value);
    }
    None
}

/// Ключ из значения заголовка, `backend.c` `get_server_hh`.
///
/// Без `use_domain_only` ключ — всё значение. С ним берётся часть между последней и
/// предпоследней точкой: для "haproxy.1wt.eu" это "1wt", для "www.haproxy.org" это
/// "haproxy". Если точки одна, берётся всё до неё. Пустое значение (заголовок отсутствует
/// или пуст) даёт `None`.
pub fn hdr_key(value: &[u8], use_domain_only: bool) -> Option<&[u8]> {
    if value.is_empty() {
        return None;
    }
    if !use_domain_only {
        return Some(value);
    }
    let Some(last_dot) = value.iter().rposition(|&c| c == b'.') else {
        return Some(value);
    };
    let start = value[..last_dot]
        .iter()
        .rposition(|&c| c == b'.')
        .map_or(0, |d| d + 1);
    Some(&value[start..last_dot])
}

/// Значение cookie RDP из первого пакета, `payload.c` `fetch_rdp_cookie_name`.
///
/// `payload` начинается с TPKT и X.224 (11 байт), затем идёт `Cookie: <name>=<value>\r\n`.
/// Пробелы после `Cookie:` пропускаются. Имя сравнивается без учёта регистра, значение
/// читается до первого `\r`, за которым обязан идти `\n`. Нет cookie, пустое значение,
/// нет CRLF, нулевой байт в значении или короткий payload дают `None`. Пустое имя тоже
/// даёт `None`.
pub fn rdp_cookie_key<'a>(payload: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    const HEADER_LEN: usize = 11;
    if name.is_empty() {
        return None;
    }
    let mut data = payload.get(HEADER_LEN..)?;
    if data.len() < 7 || !data[..7].eq_ignore_ascii_case(b"Cookie:") {
        return None;
    }
    data = &data[7..];
    let skip = data.iter().take_while(|&&c| c == b' ').count();
    data = &data[skip..];

    // C: `if (bleft <= clen) too_short` -- имя и '=' должны уместиться.
    if data.len() <= name.len() {
        return None;
    }
    if !data[..name.len()].eq_ignore_ascii_case(name) || data[name.len()] != b'=' {
        return None;
    }
    let rest = &data[name.len() + 1..];
    let cr = rest.iter().position(|&c| c == b'\r')?;
    if rest.get(cr + 1) != Some(&b'\n') {
        return None;
    }
    let value = &rest[..cr];
    if value.is_empty() || value.contains(&0) {
        return None;
    }
    Some(value)
}

/// Выборщик map-based, `lb_map.c`.
///
/// Веса сокращаются на НОД всех ненулевых весов (`init_server_map`: `pgcd`), поэтому
/// таблица короче, а распределение то же. НОД считается по всем серверам, а не по `up`,
/// как и в HAProxy: падение сервера не меняет размер таблицы. Таблица заполняется
/// smooth-WRR (`recalc_server_map`), так что серверы чередуются, а не идут блоками.
/// Размер таблицы — сумма сокращённых весов `up` серверов. При смене `up` таблицу
/// перестраивают: почти все отображения меняются (это свойство map-based).
///
/// Caller сам выбирает уровень (primary или backup) и передаёт в `up` только его.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapTable {
    slots: Vec<usize>,
}

impl MapTable {
    /// Строит таблицу. `weights[i]` и `up[i]` описывают сервер `i`. Отсутствующие элементы
    /// `up` считаются `false`.
    pub fn build(weights: &[u16], up: &[bool]) -> MapTable {
        let g = weights
            .iter()
            .fold(0u32, |g, &w| gcd(g, u32::from(w)))
            .max(1);
        let eweight: Vec<i64> = weights
            .iter()
            .enumerate()
            .map(|(i, &w)| {
                if up.get(i).copied().unwrap_or(false) && w > 0 {
                    i64::from(u32::from(w) / g)
                } else {
                    0
                }
            })
            .collect();
        let tot: i64 = eweight.iter().sum();

        let mut wscore = vec![0i64; eweight.len()];
        let mut slots = Vec::with_capacity(usize::try_from(tot).unwrap_or(0));
        for _ in 0..tot {
            // lb_map.c: ничья и первый максимум выигрывают сервер с меньшим индексом.
            let mut best: Option<usize> = None;
            let mut max = 0i64;
            for (i, &e) in eweight.iter().enumerate() {
                if e == 0 {
                    continue;
                }
                wscore[i] += e;
                // Деление C с усечением к нулю; Rust `/` работает так же.
                let v = (wscore[i] + tot) / tot;
                if best.is_none() || v > max {
                    max = v;
                    best = Some(i);
                }
            }
            let Some(b) = best else { break };
            wscore[b] -= tot;
            slots.push(b);
        }
        MapTable { slots }
    }

    /// Сервер для хеша: `slots[hash % len]`, как `map_get_server_hash`. Пустая таблица: `None`.
    pub fn pick(&self, hash: u32) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        Some(self.slots[hash as usize % self.slots.len()])
    }

    /// Таблица слотов: индекс сервера в каждом слоте.
    pub fn slots(&self) -> &[usize] {
        &self.slots
    }
}

pub(crate) fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// Точка кольца: ключ (позиция) и индекс сервера в наборе, переданном в `build`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Node {
    key: u32,
    /// Serves as an index; there are never more servers than that.
    server: u32,
}

/// Consistent hashing кольцо, `lb_chash.c`.
///
/// Точки сервера `i` — `full_hash(server_key + j)` для `j` в `0..weight * BE_WEIGHT_SCALE`.
/// Здесь `server_key` — младшие 32 бита ключа, который передаёт caller. Ключ должен быть
/// стабилен (не зависеть от позиции сервера в конфиге): тогда перестройка кольца при
/// падении одного сервера двигает только его ключи.
///
/// Выбор: первая точка с ключом >= хеша (с переходом через конец), и из неё и её предшественника берётся
/// ближайшая (`dp <= dn` выбирает предшественника, как в C). Затем, если нужно, кольцо
/// обходится дальше. Кольцо строится только из `up` серверов, поэтому down сервер в
/// выборке не появляется.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChashRing {
    /// Точки, отсортированы по `(key, server)`.
    nodes: Vec<Node>,
    /// Серверы, попавшие в кольцо (up и вес > 0), для среднего значения нагрузки.
    live: Vec<usize>,
}

impl ChashRing {
    /// Строит кольцо. `servers[i] = (ключ, вес)`, `up[i]` — состояние сервера `i`.
    /// Отсутствующие элементы `up` считаются `false`.
    pub fn build(servers: &[(u64, u16)], up: &[bool]) -> ChashRing {
        let mut nodes = Vec::new();
        let mut live = Vec::new();
        for (i, &(key, weight)) in servers.iter().enumerate() {
            if weight == 0 || !up.get(i).copied().unwrap_or(false) {
                continue;
            }
            live.push(i);
            // Младшие 32 бита ключа, как lb_server_key в HAProxy.
            let base = key as u32;
            for j in 0..u32::from(weight) * BE_WEIGHT_SCALE {
                nodes.push(Node {
                    key: full_hash(base.wrapping_add(j)),
                    server: i as u32,
                });
            }
        }
        nodes.sort_unstable_by_key(|n| (n.key, n.server));
        ChashRing { nodes, live }
    }

    /// Число точек кольца.
    pub fn points(&self) -> usize {
        self.nodes.len()
    }

    /// Выбирает сервер для хеша.
    ///
    /// - `avoid`: индексы серверов, которые пропускаются (повторная попытка).
    /// - `loads`: текущая нагрузка сервера `i`.
    /// - `balance_factor`: `hash-balance-factor` в процентах (`150` = 1.5 от средней).
    ///   `None` и `Some(0)` выключают ограничение. Значения 1..=99 поднимаются до 100:
    ///   HAProxy такой конфиг отвергает.
    ///
    /// С ограничением сервер пропускается, если `loads(i) > ceil(avg * factor / 100)`, где
    /// `avg` — средняя нагрузка по серверам кольца. Средняя невзвешенная, как в
    /// спецификации. Стоимость: при ограничении один проход по серверам кольца на
    /// выбор, O(n). Без ограничения и без `avoid` выбор O(log N), N — число точек.
    /// Если подходящего сервера нет, возвращается `None`.
    pub fn pick(
        &self,
        hash: u32,
        avoid: &[usize],
        loads: &dyn Fn(usize) -> u32,
        balance_factor: Option<u32>,
    ) -> Option<usize> {
        let len = self.nodes.len();
        let start = self.nearest(hash)?;

        let cap = match balance_factor {
            Some(f) if f > 0 => Some(self.load_cap(f.max(100), loads)),
            _ => None,
        };

        // Обход по кольцу не дольше одного полного круга.
        for step in 0..len {
            let server = self.nodes[(start + step) % len].server as usize;
            if avoid.contains(&server) {
                continue;
            }
            if let Some(cap) = cap
                && loads(server) > cap
            {
                continue;
            }
            return Some(server);
        }
        None
    }

    /// Как `pick` без ограничения нагрузки: первый по кольцу сервер, для которого `may` верно.
    pub fn pick_where(&self, hash: u32, may: impl Fn(usize) -> bool) -> Option<usize> {
        let start = self.nearest(hash)?;
        let (before, after) = self.nodes.split_at(start);
        after.iter().chain(before).map(|n| n.server as usize).find(|&server| may(server))
    }

    /// Точка, ближайшая к хешу. lb_chash.c, chash_get_server_hash: next = первая точка >= hash (или
    /// первая), prev = её предшественник (или последняя). Ближе из двух, ничья у prev.
    fn nearest(&self, hash: u32) -> Option<usize> {
        let len = self.nodes.len();
        if len == 0 {
            return None;
        }
        let next = self.nodes.partition_point(|n| n.key < hash) % len;
        let prev = (next + len - 1) % len;
        let dp = hash.wrapping_sub(self.nodes[prev].key);
        let dn = self.nodes[next].key.wrapping_sub(hash);
        Some(if dp <= dn { prev } else { next })
    }

    /// `ceil(avg * factor / 100)`, avg — средняя нагрузка по серверам кольца.
    fn load_cap(&self, factor: u32, loads: &dyn Fn(usize) -> u32) -> u32 {
        let n = self.live.len().max(1) as u64;
        let total: u64 = self.live.iter().map(|&s| u64::from(loads(s))).sum();
        let cap = (total * u64::from(factor)).div_ceil(100 * n);
        u32::try_from(cap).unwrap_or(u32::MAX)
    }
}
