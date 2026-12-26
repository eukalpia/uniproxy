//! Диагностика конвертации: предупреждения и ошибки с номером строки исходного файла.

/// Уровень диагностики. Порядок важен для сортировки: предупреждения раньше ошибок.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Директива не переносится, но её отсутствие не открывает доступ и не меняет маршрутизацию
    /// (или перенесена приблизительно и это указано в тексте).
    Warning,
    /// Директива не переносится, и её отсутствие изменило бы безопасность или маршрутизацию.
    /// При наличии ошибок YAML не выдаётся.
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diagnostic {
    /// Строка исходного файла, с единицы. Ноль значит «весь файл».
    pub line: usize,
    pub severity: Severity,
    pub message: String,
}

impl Diagnostic {
    /// Текст для вывода: `файл:строка: предупреждение: сообщение`.
    pub fn render(&self, file: &str) -> String {
        let sev = match self.severity {
            Severity::Warning => "предупреждение",
            Severity::Error => "ошибка",
        };
        if self.line == 0 {
            format!("{file}: {sev}: {}", self.message)
        } else {
            format!("{file}:{}: {sev}: {}", self.line, self.message)
        }
    }
}

/// Накопитель диагностик. Сортировка и удаление дублей — при выдаче.
#[derive(Debug, Default)]
pub struct Diags {
    items: Vec<Diagnostic>,
}

impl Diags {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn warn(&mut self, line: usize, message: impl Into<String>) {
        self.push(Severity::Warning, line, message.into());
    }

    pub fn error(&mut self, line: usize, message: impl Into<String>) {
        self.push(Severity::Error, line, message.into());
    }

    fn push(&mut self, severity: Severity, line: usize, message: String) {
        // One directive can be read for several routes: the same message is said once.
        if self.items.iter().any(|d| d.severity == severity && d.line == line && d.message == message) {
            return;
        }
        self.items.push(Diagnostic {
            line,
            severity,
            message,
        });
    }

    /// Takes over what `other` has gathered.
    pub fn extend(&mut self, other: Diags) {
        for d in other.items {
            self.push(d.severity, d.line, d.message);
        }
    }

    pub fn has_errors(&self) -> bool {
        self.items.iter().any(|d| d.severity == Severity::Error)
    }

    /// Диагностики по возрастанию строки, одинаковые записи удалены.
    pub fn into_sorted(mut self) -> Vec<Diagnostic> {
        self.items.sort();
        self.items.dedup();
        self.items
    }
}
