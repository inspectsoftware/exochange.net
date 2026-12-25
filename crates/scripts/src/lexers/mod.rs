mod cursor;
mod javascript;
mod powershell;
mod vbscript;

pub use javascript::JavaScriptLexer;
pub use powershell::{PowerShellLexer, TABLE_START};
pub use vbscript::VbScriptLexer;
