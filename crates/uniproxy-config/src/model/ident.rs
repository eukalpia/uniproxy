//! Номера и имена прокси и слушателей, как их дают HAProxy: `id`, `name`, `label`, `guid`,
//! `guid-prefix`. Глобальные имена (`guid`) уникальны во всей конфигурации, с серверами вместе.

use super::backend::Guid;

/// Номер и глобальное имя прокси: маршрута (HAProxy backend) или tcp-листенера (HAProxy listen).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ident {
    /// Номер прокси. 0 до проверки: её дают записанные и автоматические номера (с 2, как у HAProxy).
    pub id: u32,
    /// Строка и столбец `id:`, если он записан; `None` — номер автоматический.
    pub id_at: Option<(usize, usize)>,
    /// HAProxy `guid` прокси.
    pub guid: Option<Guid>,
}

/// Слушатель (HAProxy `bind`): номер в прокси, имена и глобальное имя.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListenerNames {
    /// Номер слушателя в прокси (HAProxy `bind id`). 0 до проверки.
    pub id: u32,
    /// Строка и столбец `id:`, если записан; `None` — номер автоматический.
    pub id_at: Option<(usize, usize)>,
    /// HAProxy `name`: как зовётся слушатель в статистике. Без него `sock-<номер>`.
    pub name: Option<String>,
    /// HAProxy `label`: надпись слушателя.
    pub label: Option<String>,
    /// HAProxy `guid-prefix`: префикс, из которого делается guid слушателя.
    pub guid_prefix: Option<Guid>,
    /// Глобальное имя слушателя: `<guid-prefix>-0`.
    pub guid: Option<Guid>,
}
