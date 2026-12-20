/*!
Provides completions for ripgrep's CLI for the nushell shell.
*/

use crate::flags::{CompletionType, zrg_flags::all_flags};

const PRELUDE: &'static str = "\
def \"nu-complete zrg types\" [] {
  ^zrg --type-list
  | lines
  | split column \": \"
  | rename value description
  | update value { str trim }
}
";

const EXTERN_HEADER_ZRG: &'static str = "\
export extern \"zrg\" [
  pattern?: string # The pattern to search for
  ...paths: path # The paths to search
";

const TEMPLATE_CHOICES: &'static str =
    "def \"nu-complete zrg !LONG!\" [] { [!CHOICES!] }\n";

/// Generate completions for Nushell.
///
/// Reference: <https://www.nushell.sh/book/custom_completions.html>
pub(crate) fn generate() -> String {
    let mut helpers = String::new();
    let mut flags = String::new();
    for flag in all_flags() {
        let doc = flag.doc_short().replace('\n', " ");
        let short = match flag.name_short() {
            None => "".to_string(),
            Some(byte) => format!("(-{})", char::from(byte)),
        };
        let long = flag.name_long();

        let mut completion = format!("  --{long}{short}");
        let mut type_annotation = String::new();
        if !flag.is_switch() {
            let value_type = match flag.completion_type() {
                CompletionType::Filename => "path".to_string(),
                CompletionType::Filetype => {
                    "string@\"nu-complete zrg types\"".to_string()
                }
                CompletionType::Other if !flag.doc_choices().is_empty() => {
                    let choices = flag
                        .doc_choices()
                        .iter()
                        .map(|choice| format!("\"{choice}\""))
                        .collect::<Vec<String>>()
                        .join(", ");
                    helpers.push_str(
                        &TEMPLATE_CHOICES
                            .replace("!LONG!", long)
                            .replace("!CHOICES!", &choices),
                    );
                    format!("string@\"nu-complete zrg {long}\"")
                }
                _ => "string".to_string(),
            };
            type_annotation = format!(": {value_type}");
            completion.push_str(&type_annotation);
        }
        completion.push_str(&format!(" # {doc}\n"));
        flags.push_str(&completion);

        if let Some(negated) = flag.name_negated() {
            flags.push_str(&format!("  --{negated} # {doc}\n"));
        }
        for &alias in flag.aliases() {
            flags.push_str(&format!("  --{alias}{type_annotation} # {doc}\n"));
        }
    }

    let mut out = String::new();
    out.push_str(&helpers);
    out.push_str(PRELUDE);
    out.push('\n');
    out.push_str(EXTERN_HEADER_ZRG);
    out.push_str(&flags);
    out.push_str("]\n");
    out
}
