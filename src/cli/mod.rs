#[path = "cli.rs"]
mod cli_items;
pub use cli_items::*;
// `parse_symbols_set` は CLI 引数経路と対話経路の双方で
// 同一の検証ロジックを共有するために crate 内部へ再エクスポートする。
pub(crate) use cli_items::parse_symbols_set;

pub mod user_interface;
pub use user_interface::*;

#[cfg(unix)]
mod output_fd;
pub mod reporting;
pub use reporting::{ReportOutput, build_report_output, format_generation_error, run_cli};
