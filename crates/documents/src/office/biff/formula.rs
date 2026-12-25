use crate::budget::Budget;
use crate::bytes::{array_at, slice_at, u16_at};
use crate::text::{single_byte, utf16le};

const MOST_OPERANDS: usize = 256;
const LONGEST_TEXT: usize = 16 * 1024;
const MOST_COPIED: usize = 1024 * 1024;
const BINARY_OPERATORS: [&str; 15] = [
    "+", "-", "*", "/", "^", "&", "<", "<=", "=", ">=", ">", "<>", " ", ",", ":",
];

/// MS-XLS 2.5.198.
pub fn text(tokens: &[u8], budget: &Budget) -> String {
    let mut operands = Operands::default();
    let mut position = 0;
    while let Some(&token) = tokens.get(position) {
        position += 1;
        let Some(size) = operands.apply(token, tokens, position) else {
            break;
        };
        position += size;
        if operands.copied > MOST_COPIED {
            budget.stop();
            break;
        }
    }
    if !budget.spend(operands.copied) {
        return String::new();
    }
    operands.values.join(" ")
}

#[derive(Default)]
struct Operands {
    values: Vec<String>,
    copied: usize,
}

impl Operands {
    fn push(&mut self, operand: String) {
        self.copied += operand.len();
        if self.values.len() < MOST_OPERANDS {
            self.values.push(if operand.len() <= LONGEST_TEXT {
                operand
            } else {
                String::new()
            });
        }
    }

    fn take(&mut self, count: usize) -> Vec<String> {
        self.values
            .split_off(self.values.len().saturating_sub(count))
    }

    fn apply(&mut self, token: u8, tokens: &[u8], at: usize) -> Option<usize> {
        let operand_class = if token >= 0x40 {
            (token & 0x1f) | 0x20
        } else {
            token
        };
        let size = match operand_class {
            0x03..=0x11 => {
                let operator = BINARY_OPERATORS.get(usize::from(operand_class - 0x03))?;
                let sides = self.take(2);
                self.push(sides.join(operator));
                0
            }
            0x12..=0x15 => 0,
            0x16 => {
                self.push(String::new());
                0
            }
            0x17 => return self.string(tokens, at),
            0x19 => return attribute_size(tokens, at),
            0x1c | 0x1d => {
                self.push(tokens.get(at)?.to_string());
                1
            }
            0x1e => {
                self.push(u16_at(tokens, at)?.to_string());
                2
            }
            0x1f => {
                self.push(decimal(f64::from_le_bytes(array_at(tokens, at)?)));
                8
            }
            0x21 => {
                self.call(u16_at(tokens, at)?, 1);
                2
            }
            0x22 => {
                self.call(u16_at(tokens, at + 1)?, usize::from(tokens.get(at)? & 0x7f));
                3
            }
            _ => {
                self.push("ref".to_owned());
                reference_size(operand_class)?
            }
        };
        Some(size)
    }

    fn string(&mut self, tokens: &[u8], at: usize) -> Option<usize> {
        let characters = usize::from(*tokens.get(at)?);
        let is_wide = tokens.get(at + 1)? & 1 == 1;
        let bytes = if is_wide { characters * 2 } else { characters };
        let content = slice_at(tokens, at + 2, bytes)?;
        let value = if is_wide {
            utf16le(content)
        } else {
            single_byte(content)
        };
        self.push(format!("\"{}\"", value.replace('"', "\"\"")));
        Some(2 + bytes)
    }

    fn call(&mut self, function: u16, count: usize) {
        let arguments = self.take(count);
        let name = function_name(function);
        self.push(format!("{name}({})", arguments.join(",")));
    }
}

fn decimal(number: f64) -> String {
    let is_short = number == 0.0 || (1e-9..1e15).contains(&number.abs());
    if is_short {
        number.to_string()
    } else {
        format!("{number:e}")
    }
}

fn function_name(function: u16) -> &'static str {
    match function & 0x7fff {
        0x0060 => "FORMULA",
        0x006e => "EXEC",
        0x006f => "CHAR",
        0x0084 => "FOPEN",
        0x0089 => "FWRITELN",
        0x008a => "FWRITE",
        0x0095 => "REGISTER",
        0x0096 => "CALL",
        _ => "FUNCTION",
    }
}

fn attribute_size(tokens: &[u8], at: usize) -> Option<usize> {
    const CHOOSE: u8 = 0x04;
    let choices = usize::from(u16_at(tokens, at + 1)?);
    Some(if tokens.get(at)? & CHOOSE == 0 {
        3
    } else {
        3 + (choices + 1) * 2
    })
}

fn reference_size(operand_class: u8) -> Option<usize> {
    Some(match operand_class {
        0x01 | 0x02 | 0x23 | 0x24 | 0x2a | 0x2c => 4,
        0x20 => 7,
        0x25 | 0x2b | 0x2d => 8,
        0x26..=0x28 | 0x39 | 0x3a | 0x3c => 6,
        0x29 => 2,
        0x3b | 0x3d => 10,
        _ => return None,
    })
}
