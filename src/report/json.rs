//! Minimal JSON tree and serializer.

use crate::sanitize::escape_json;

#[derive(Debug, Clone)]
pub enum JsonValue {
    Null,
    Number(u64),
    Bool(bool),
    String(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

pub fn render(value: &JsonValue) -> String {
    let mut output = String::new();
    write_value(value, &mut output);
    output
}

fn write_value(value: &JsonValue, output: &mut String) {
    match value {
        JsonValue::Null => output.push_str("null"),
        JsonValue::Number(number) => output.push_str(&number.to_string()),
        JsonValue::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        JsonValue::String(string) => {
            output.push('"');
            output.push_str(&escape_json(string));
            output.push('"');
        }
        JsonValue::Array(items) => {
            output.push('[');
            let mut first = true;
            for item in items {
                if !first {
                    output.push(',');
                }
                first = false;
                write_value(item, output);
            }
            output.push(']');
        }
        JsonValue::Object(entries) => {
            output.push('{');
            let mut first = true;
            for (key, item) in entries {
                if !first {
                    output.push(',');
                }
                first = false;
                output.push('"');
                output.push_str(&escape_json(key));
                output.push_str("\":");
                write_value(item, output);
            }
            output.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{JsonValue, render};

    #[test]
    fn serializes_nested_values_and_escapes_strings() {
        let value = JsonValue::Object(vec![
            ("name".to_owned(), JsonValue::String("a\"b\nc".to_owned())),
            (
                "items".to_owned(),
                JsonValue::Array(vec![
                    JsonValue::Number(1),
                    JsonValue::Number(2),
                    JsonValue::Bool(true),
                ]),
            ),
        ]);

        assert_eq!(
            render(&value),
            "{\"name\":\"a\\\"b\\nc\",\"items\":[1,2,true]}"
        );
    }
}
