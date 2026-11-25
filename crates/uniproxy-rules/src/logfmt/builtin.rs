//! The built-in log formats, as configuration.txt writes them. The sections of 8.2.2 to 8.2.5
//! give them as `log-format` strings; the backslash-newlines of the document are joined, with the
//! merged spaces that a `log-format` directive produces (one space between items).
//!
//! `option httplog` is [`HTTPLOG`], `option httplog clf` is [`HTTPLOG_CLF`], `option tcplog` is
//! [`TCPLOG`], `option tcplog clf` is [`TCPLOG_CLF`], `option httpslog` is [`HTTPSLOG`].
//! [`ERROR_LOG_FORMAT_EXAMPLE`] is the only log-format string of section 8.2.5: the default error
//! line of that section has no format string (its message is not an alias).

/// configuration.txt 8.2.3: `option httplog`.
pub const HTTPLOG: &str = "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r";

/// configuration.txt 8.2.3: `option httplog clf`.
pub const HTTPLOG_CLF: &str = "%{+Q}o %{-Q}ci - - [%trg] %r %ST %B \"\" \"\" %cp %ms %ft %b %s %TR %Tw %Tc %Tr %Ta %tsc %ac %fc %bc %sc %rc %sq %bq %CC %CS %hrl %hsl";

/// configuration.txt 8.2.2: `option tcplog`.
pub const TCPLOG: &str = "%ci:%cp [%t] %ft %b/%s %Tw/%Tc/%Tt %B %ts %ac/%fc/%bc/%sc/%rc %sq/%bq";

/// configuration.txt 8.2.2: `option tcplog clf`. The trailing space is part of the format.
pub const TCPLOG_CLF: &str = "%{Q}o %{-Q}ci - - [%T] \"TCP \" 000 %B \"\" \"\" %cp %ms %ft %b %s %Th %Tw %Tc %Tt %U %ts-- %ac %fc %bc %sc %rc %sq %bq \"\" \"\" ";

/// configuration.txt 8.2.4: `option httpslog`.
pub const HTTPSLOG: &str = "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r %[fc_err]/%[ssl_fc_err,hex]/%[ssl_c_err]/%[ssl_c_ca_err]/%[ssl_fc_is_resumed] %[ssl_fc_sni]/%sslv/%sslc";

/// configuration.txt 8.2.5: the detailed `error-log-format` example.
pub const ERROR_LOG_FORMAT_EXAMPLE: &str = "%ci:%cp [%tr] %ft %ac/%fc %[fc_err]/%[ssl_fc_err,hex]/%[ssl_c_err]/%[ssl_c_ca_err]/%[ssl_fc_is_resumed] %[ssl_fc_sni]/%sslv/%sslc";
