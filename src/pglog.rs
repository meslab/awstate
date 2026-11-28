//! Summaries of `PostgreSQL` logs. RDS `PostgreSQL` records nearly everything
//! at LOG level, so grepping for ERROR misses the unusual lines; grouping
//! messages after masking ids and numbers shows which ones are rare and
//! when they cluster.

use std::collections::BTreeMap;

use serde::Serialize;

const LEVELS: [&str; 9] = [
    "LOG",
    "ERROR",
    "FATAL",
    "PANIC",
    "WARNING",
    "NOTICE",
    "STATEMENT",
    "DETAIL",
    "HINT",
];
const TOP_MESSAGES: usize = 25;
const RARE_MESSAGES: usize = 25;
const RARE_MAX_COUNT: usize = 3;
const RESET_MARKER: &str = "Connection reset by peer";
/// Minutes with fewer resets than this are not kept in the analysis.
const RESET_MINUTE_MIN: usize = 3;

/// One normalized message and how often it occurred.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MessageCount {
    pub level: String,
    pub message: String,
    pub count: usize,
    /// Hour (`YYYY-MM-DDTHH`) with the most occurrences, and how many.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_hour: Option<String>,
    pub peak_hour_count: usize,
}

/// What the log of one instance contains.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct LogAnalysis {
    pub lines: usize,
    pub top_messages: Vec<MessageCount>,
    /// Messages seen at most a few times: the likeliest to be unusual.
    pub rare_messages: Vec<MessageCount>,
    pub lines_per_hour: BTreeMap<String, usize>,
    /// Minute (`YYYY-MM-DDTHH:MM`) to the number of "Connection reset by
    /// peer" lines, for minutes with at least a few.
    pub connection_reset_minutes: BTreeMap<String, usize>,
}

#[derive(Default)]
struct MessageStats {
    count: usize,
    hours: BTreeMap<String, usize>,
}

/// Accumulates analysis over any number of log texts.
#[derive(Default)]
pub struct Analyzer {
    lines: usize,
    messages: BTreeMap<(String, String), MessageStats>,
    per_hour: BTreeMap<String, usize>,
    resets: BTreeMap<String, usize>,
}

impl Analyzer {
    pub fn add(&mut self, text: &str) {
        for line in text.lines() {
            self.lines += 1;
            let minute = minute_of(line);
            let hour = minute.as_deref().map(|m| m[..13].to_owned());
            if let Some(hour) = &hour {
                *self.per_hour.entry(hour.clone()).or_default() += 1;
            }
            let Some((level, body)) = split_level(line) else {
                continue;
            };
            if body.contains(RESET_MARKER)
                && let Some(minute) = minute
            {
                *self.resets.entry(minute).or_default() += 1;
            }
            let stats = self
                .messages
                .entry((level.to_owned(), normalize(body)))
                .or_default();
            stats.count += 1;
            if let Some(hour) = hour {
                *stats.hours.entry(hour).or_default() += 1;
            }
        }
    }

    pub fn finish(self) -> LogAnalysis {
        let mut all: Vec<MessageCount> = self
            .messages
            .into_iter()
            .map(|((level, message), stats)| {
                let peak = stats.hours.iter().max_by_key(|(hour, n)| (**n, *hour));
                MessageCount {
                    level,
                    message,
                    count: stats.count,
                    peak_hour: peak.map(|(hour, _)| hour.clone()),
                    peak_hour_count: peak.map_or(0, |(_, n)| *n),
                }
            })
            .collect();
        all.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.message.cmp(&b.message))
        });
        let rare = all
            .iter()
            .filter(|m| m.count <= RARE_MAX_COUNT)
            .take(RARE_MESSAGES)
            .cloned()
            .collect();
        all.truncate(TOP_MESSAGES);
        LogAnalysis {
            lines: self.lines,
            top_messages: all,
            rare_messages: rare,
            lines_per_hour: self.per_hour,
            connection_reset_minutes: self
                .resets
                .into_iter()
                .filter(|(_, n)| *n >= RESET_MINUTE_MIN)
                .collect(),
        }
    }
}

/// Splits a log line at its severity marker (`...:[123]:LOG:  message`).
fn split_level(line: &str) -> Option<(&'static str, &str)> {
    LEVELS
        .iter()
        .filter_map(|level| {
            let marker = format!("{level}:  ");
            let at = line.find(&marker)?;
            let preceded_ok = at == 0 || line.as_bytes()[at - 1] == b':';
            preceded_ok.then(|| (at, *level, at + marker.len()))
        })
        .min_by_key(|(at, _, _)| *at)
        .map(|(_, level, body)| (level, line[body..].trim()))
}

/// First `YYYY-MM-DD HH:MM` (or with a `T`) in the line, as
/// `YYYY-MM-DDTHH:MM`.
fn minute_of(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let shape = b"dddd-dd-dd?dd:dd";
    (0..bytes.len().saturating_sub(shape.len() - 1)).find_map(|start| {
        let window = &bytes[start..start + shape.len()];
        let matches = window.iter().zip(shape).all(|(b, s)| match s {
            b'd' => b.is_ascii_digit(),
            b'?' => *b == b' ' || *b == b'T',
            other => b == other,
        });
        matches.then(|| {
            let mut out = String::from_utf8_lossy(window).into_owned();
            out.replace_range(10..11, "T");
            out
        })
    })
}

fn is_lsn_part(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// Masks LSNs, long hex ids, and numbers so repeats compare equal.
pub fn normalize(message: &str) -> String {
    let mut runs: Vec<(bool, String)> = Vec::new();
    for c in message.chars() {
        let word = c.is_ascii_alphanumeric();
        match runs.last_mut() {
            Some((w, text)) if *w == word => text.push(c),
            _ => runs.push((word, c.to_string())),
        }
    }

    let mut out = String::with_capacity(message.len());
    let mut i = 0;
    while i < runs.len() {
        let (word, text) = &runs[i];
        if !word {
            out.push_str(text);
            i += 1;
            continue;
        }
        if i + 2 < runs.len()
            && runs[i + 1].1 == "/"
            && is_lsn_part(text)
            && is_lsn_part(&runs[i + 2].1)
        {
            out.push_str("LSN");
            i += 3;
            continue;
        }
        let long_hex = text.len() >= 8 && text.bytes().all(|b| b.is_ascii_hexdigit());
        if long_hex && text.bytes().any(|b| b.is_ascii_digit()) {
            out.push('H');
        } else {
            let mut in_digits = false;
            for c in text.chars() {
                if c.is_ascii_digit() {
                    if !in_digits {
                        out.push('N');
                    }
                    in_digits = true;
                } else {
                    in_digits = false;
                    out.push(c);
                }
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESET: &str = "2026-11-17 10:03:11 UTC:10.0.0.5(4001):app@db:[812]:LOG:  could not receive data from client: Connection reset by peer";

    #[test]
    fn normalize_masks_ids_lsns_and_numbers() {
        assert_eq!(
            normalize("checkpoint complete: wrote 42 buffers at 0/1A2B3C4D (pid 77) id deadbeef01"),
            "checkpoint complete: wrote N buffers at LSN (pid N) id H"
        );
        assert_eq!(
            normalize("connection authorized: user=app"),
            "connection authorized: user=app"
        );
        assert_eq!(normalize("took 1.5 s"), "took N.N s");
    }

    #[test]
    fn split_level_finds_the_severity_marker() {
        assert_eq!(
            split_level(RESET),
            Some((
                "LOG",
                "could not receive data from client: Connection reset by peer"
            ))
        );
        assert_eq!(
            split_level("ERROR:  deadlock detected"),
            Some(("ERROR", "deadlock detected"))
        );
        assert_eq!(split_level("\tSELECT 1"), None);
        assert_eq!(
            split_level(
                "2026-11-17T10:00:00.000Z [s] x:[1]:FATAL:  password authentication failed for user \"a\""
            ),
            Some(("FATAL", "password authentication failed for user \"a\""))
        );
    }

    #[test]
    fn minute_of_reads_rds_and_cloudwatch_timestamps() {
        assert_eq!(minute_of(RESET).as_deref(), Some("2026-11-17T10:03"));
        assert_eq!(
            minute_of("2026-11-17T09:59:59.123Z [stream] msg").as_deref(),
            Some("2026-11-17T09:59")
        );
        assert_eq!(minute_of("no time here"), None);
    }

    #[test]
    fn analysis_counts_messages_hours_and_reset_bursts() {
        let mut text = String::new();
        for s in 0..4 {
            text.push_str(&RESET.replace("10:03:11", &format!("10:03:{s:02}")));
            text.push('\n');
        }
        text.push_str(
            "2026-11-17 11:00:00 UTC::@:[1]:LOG:  checkpoint complete: wrote 5 buffers\n",
        );
        text.push_str(
            "2026-11-17 11:05:00 UTC::@:[1]:LOG:  checkpoint complete: wrote 9 buffers\n",
        );
        text.push_str("2026-11-17 11:06:00 UTC::@:[1]:ERROR:  deadlock detected\n");
        text.push_str("\tcontinuation line\n");
        text.push_str(&RESET.replace("10:03:11", "12:00:00"));
        text.push('\n');

        let mut analyzer = Analyzer::default();
        analyzer.add(&text);
        let a = analyzer.finish();

        assert_eq!(a.lines, 9);
        assert_eq!(a.top_messages[0].count, 5);
        assert_eq!(
            a.top_messages[0].peak_hour.as_deref(),
            Some("2026-11-17T10")
        );
        assert_eq!(a.top_messages[0].peak_hour_count, 4);
        assert_eq!(
            a.top_messages[1].message,
            "checkpoint complete: wrote N buffers"
        );
        assert_eq!(a.top_messages[1].count, 2);
        assert!(
            a.rare_messages
                .iter()
                .any(|m| m.level == "ERROR" && m.message == "deadlock detected")
        );
        assert_eq!(a.lines_per_hour["2026-11-17T11"], 3);
        assert_eq!(a.connection_reset_minutes.len(), 1);
        assert_eq!(a.connection_reset_minutes["2026-11-17T10:03"], 4);
    }

    #[test]
    fn analysis_merges_several_texts() {
        let mut analyzer = Analyzer::default();
        analyzer.add("2026-11-17 11:00:00 UTC::@:[1]:LOG:  a 1\n");
        analyzer.add("2026-11-17 12:00:00 UTC::@:[1]:LOG:  a 2\n");
        let a = analyzer.finish();
        assert_eq!(a.lines, 2);
        assert_eq!(a.top_messages.len(), 1);
        assert_eq!(a.top_messages[0].count, 2);
    }
}
