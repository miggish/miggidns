//! Parse record command arguments into a record or an RRset selector.

use miggidns_dns::{
    record,
    zonefile::{self, ParsedZone, ZoneRecord},
};

/// How a record is given.
const RECORD_FORM: &str = "<name> [<ttl>] [IN] <type> <data>";

/// A record as the command line gives it: one zone-file line
/// (`'www 300 IN A 192.0.2.1'`), or its fields as separate words (`www A
/// 192.0.2.1`). Separate words are joined into a line; the data words of a
/// TXT record become one string (unless one is quoted already), so that
/// `TXT v=spf1 -all` is the string "v=spf1 -all".
#[derive(Debug, PartialEq)]
pub(super) struct Spec {
    /// The record as one zone-file line.
    pub(super) line: String,
    /// The owner and type as given.
    pub(super) owner: String,
    pub(super) rtype: String,
    /// Whether data follows the type: without, the spec names an RRset.
    pub(super) has_data: bool,
    /// Whether a TTL comes before the type.
    pub(super) has_ttl: bool,
    /// A warning about how the line reads.
    pub(super) note: Option<String>,
    /// The name in the data a record points to (MX exchange, CNAME target,
    /// ...).
    pub(super) target: Option<String>,
}

impl Spec {
    pub(super) fn record(&self, zone: &str, ttl: u32) -> Result<(ZoneRecord, Vec<String>), String> {
        if !self.has_data {
            return Err(format!(
                "{:?}: no record data; want {RECORD_FORM}",
                self.line
            ));
        }
        let (r, mut warnings) = parse_record(zone, &self.line, ttl)?;
        warnings.extend(self.note.clone());
        warnings.extend(relative_target(zone, self.target.as_deref()));
        Ok((r, warnings))
    }

    pub(super) fn rrset(&self, zone: &str) -> Result<(String, u16), String> {
        Ok((owner_word(zone, &self.owner)?, type_word(&self.rtype)?))
    }

    pub(super) fn parse(words: &[String]) -> Result<Spec, String> {
        let (tokens, one): (Vec<&str>, bool) = match words {
            [] => return Err(format!("no record; want {RECORD_FORM}")),
            [line] => (line.split_whitespace().collect(), true),
            _ => (words.iter().map(String::as_str).collect(), false),
        };
        // As the zone file parser reads a line: the owner, TTL and class in
        // either order, then the type.
        let mut i = 1;
        while i < tokens.len()
            && (tokens[i].starts_with(|c: char| c.is_ascii_digit()) || is_class(tokens[i]))
        {
            i += 1;
        }
        let (Some(owner), Some(t)) = (tokens.first(), tokens.get(i)) else {
            return Err(format!(
                "{:?}: no record type; want {RECORD_FORM}",
                words.join(" ")
            ));
        };
        let data = &tokens[i + 1..];
        // Zone-file rules: unquoted words are strings of their own, stored
        // joined without spaces.
        let note = (one
            && t.eq_ignore_ascii_case("TXT")
            && data.len() > 1
            && !data.iter().any(|d| d.starts_with('"')))
        .then(|| {
            format!(
                "TXT data {:?} is {} strings, joined without spaces; quote it for one string with spaces",
                data.join(" "),
                data.len()
            )
        });
        let line = if one {
            words[0].trim().to_string()
        } else {
            let data = if t.eq_ignore_ascii_case("TXT")
                && !data.is_empty()
                && !data.iter().any(|d| d.starts_with('"'))
            {
                quote(&data.join(" "))
            } else {
                data.join(" ")
            };
            format!("{} {data}", tokens[..=i].join(" "))
                .trim_end()
                .to_string()
        };
        unquoted_semicolon(&line)?;
        // A data word may hold several, as the shell leaves a quoted one.
        let data_words: Vec<&str> = data.iter().flat_map(|d| d.split_whitespace()).collect();
        Ok(Spec {
            owner: owner.to_string(),
            rtype: t.to_string(),
            has_data: !data.is_empty(),
            has_ttl: tokens[1..i]
                .iter()
                .any(|w| w.starts_with(|c: char| c.is_ascii_digit())),
            note,
            target: target(t, &data_words).map(str::to_string),
            line,
        })
    }
}

/// Refuses a record line with a `;` outside double quotes: the zone-file
/// parser reads the rest of the line as a comment, which would cut the
/// record short.
fn unquoted_semicolon(line: &str) -> Result<(), String> {
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '"' => quoted = !quoted,
            ';' if !quoted => {
                return Err(format!(
                    "{line:?}: a ; outside double quotes starts a zone-file comment and would cut the record short; put the data in double quotes, e.g. '@ CAA 0 issue \"ca.example.net; validationmethods=dns-01\"'"
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The data word of a record that names its target, if its type has one.
fn target<'a>(rtype: &str, data: &[&'a str]) -> Option<&'a str> {
    let at = match rtype.to_ascii_uppercase().as_str() {
        "CNAME" | "NS" | "PTR" | "DNAME" | "ALIAS" => 0,
        "MX" | "HTTPS" | "SVCB" => 1,
        "SRV" => 3,
        _ => return None,
    };
    data.get(at).copied()
}

/// A note on a target name with dots but no trailing dot that does not end
/// in the zone's name (the zone-file parser notes that case): zone-file rules
/// take it relative to the zone, so `MX 10 mx.example.net` in example.com
/// points to mx.example.net.example.com.
fn relative_target(zone: &str, target: Option<&str>) -> Option<String> {
    let name = target?;
    let lower = name.to_ascii_lowercase();
    let in_zone = lower == zone || lower.ends_with(&format!(".{zone}"));
    (name.contains('.') && !name.ends_with('.') && !in_zone).then(|| {
        format!(
            "{name:?} has no trailing dot, so it is relative to the zone: {name}.{zone}.; write \"{name}.\" for the name itself"
        )
    })
}

fn is_class(s: &str) -> bool {
    let u = s.to_ascii_uppercase();
    matches!(u.as_str(), "IN" | "CH" | "CS" | "HS" | "NONE" | "ANY")
        || u.strip_prefix("CLASS")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

/// s as one zone-file string.
fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The one record of the zone-file line `line`, TTL `ttl` unless it gives
/// one, and the parser's notes on it.
fn parse_record(zone: &str, line: &str, ttl: u32) -> Result<(ZoneRecord, Vec<String>), String> {
    let text = format!("$TTL {ttl}\n{line}\n");
    let parsed = zonefile::parse(zone, &text, zonefile::Limits::default()).map_err(|e| {
        e.iter()
            .map(|e| e.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    let ParsedZone {
        soa,
        records,
        warnings,
    } = parsed;
    if soa.is_some() {
        return Err(
            "the SOA is not a record: the node makes each zone's SOA from its config".into(),
        );
    }
    let notes = warnings.into_iter().map(|w| w.message).collect::<Vec<_>>();
    match <[ZoneRecord; 1]>::try_from(records) {
        Ok([r]) => Ok((r, notes)),
        Err(records) if records.is_empty() => Err(notes
            .into_iter()
            .next()
            .unwrap_or_else(|| format!("{line:?}: no record"))),
        Err(_) => Err(format!(
            "{line:?}: more than one record; give one at a time, or use zone import"
        )),
    }
}

/// The owner a name word gives, read as the zone file parser reads an
/// owner: relative to zone unless it ends in a dot or in the zone's name.
fn owner_word(zone: &str, word: &str) -> Result<String, String> {
    let lower = word.to_ascii_lowercase();
    if !word.ends_with('.') && (lower == zone || lower.ends_with(&format!(".{zone}"))) {
        return record::owner(zone, &format!("{word}."));
    }
    record::owner(zone, word)
}

/// The type a type word names.
fn type_word(word: &str) -> Result<u16, String> {
    let u = word.to_ascii_uppercase();
    if u == "SOA" {
        return Err(
            "the SOA is not a record: the node makes each zone's SOA from its config".into(),
        );
    }
    record::type_from_name(&u).ok_or_else(|| format!("record type {word} is not supported"))
}
