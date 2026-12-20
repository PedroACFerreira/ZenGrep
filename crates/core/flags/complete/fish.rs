/*!
Provides completions for ripgrep's CLI for the fish shell.
*/

use crate::flags::{CompletionType, zrg_flags::all_flags};

const TEMPLATE: &'static str =
    "complete -c !CMD! !SHORT! -l !LONG! -d '!DOC!'";
const TEMPLATE_NEGATED: &'static str = "complete -c !CMD! -l !NEGATED! -n '__zrg_contains_opt !LONG! !SHORT!' -d '!DOC!'\n";

/// Generate completions for Fish.
///
/// Reference: <https://fishshell.com/docs/current/completions.html>
pub(crate) fn generate() -> String {
    let mut out = String::new();
    out.push_str(include_str!("prelude.fish"));
    out.push('\n');
    let expanded_enc = super::expanded_encodings();
    for cmd in ["zrg"] {
        for flag in all_flags() {
            let short = match flag.name_short() {
                None => "".to_string(),
                Some(byte) => format!("-s {}", char::from(byte)),
            };
            let long = flag.name_long();
            let doc =
                flag.doc_short().replace('\\', "\\\\").replace("'", "\\'");
            let mut suffix = String::new();
            match flag.completion_type() {
                CompletionType::Filename => {
                    suffix.push_str(" -r -F");
                }
                CompletionType::Executable => {
                    suffix.push_str(" -r -f -a '(__fish_complete_command)'");
                }
                CompletionType::Filetype => {
                    suffix.push_str(&format!(
                        " -r -f -a '({cmd} --type-list | string replace : \\t)'"
                    ));
                }
                CompletionType::Encoding => {
                    suffix.push_str(" -r -f -a '");
                    suffix.push_str(&expanded_enc);
                    suffix.push_str("'");
                }
                CompletionType::Other if !flag.doc_choices().is_empty() => {
                    suffix.push_str(" -r -f -a '");
                    suffix.push_str(&flag.doc_choices().join(" "));
                    suffix.push_str("'");
                }
                CompletionType::Other if !flag.is_switch() => {
                    suffix.push_str(" -r -f");
                }
                CompletionType::Other => (),
            }

            let mut completion = TEMPLATE
                .replace("!CMD!", cmd)
                .replace("!SHORT!", &short)
                .replace("!LONG!", &long)
                .replace("!DOC!", &doc);
            completion.push_str(&suffix);
            completion.push('\n');
            out.push_str(&completion);

            for &alias in flag.aliases() {
                let mut alias_comp = TEMPLATE
                    .replace("!CMD!", cmd)
                    .replace("!SHORT!", "")
                    .replace("!LONG!", alias)
                    .replace("!DOC!", &doc);
                alias_comp.push_str(&suffix);
                alias_comp.push('\n');
                out.push_str(&alias_comp);
            }

            if let Some(negated) = flag.name_negated() {
                let short = match flag.name_short() {
                    None => "".to_string(),
                    Some(byte) => char::from(byte).to_string(),
                };
                out.push_str(
                    &TEMPLATE_NEGATED
                        .replace("!CMD!", cmd)
                        .replace("!NEGATED!", &negated)
                        .replace("!SHORT!", &short)
                        .replace("!LONG!", &long)
                        .replace("!DOC!", &doc),
                );
            }
        }
    }
    out
}
