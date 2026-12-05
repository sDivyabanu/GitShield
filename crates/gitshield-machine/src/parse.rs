//! Parsers for operating-system tool output. Kept platform-neutral so they
//! are unit-tested on every OS.

/// Parse one CSV line with RFC 4180 quoting.
pub fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// A scheduled task from `schtasks /query /fo CSV /v`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledTask {
    pub name: String,
    pub author: String,
    pub command: String,
}

/// Parse verbose CSV output of `schtasks`. Column positions are stable across
/// Windows display languages (headers are localized, positions are not):
/// 1 = TaskName, 7 = Author, 8 = Task To Run.
pub fn parse_schtasks_csv(text: &str) -> Vec<ScheduledTask> {
    let mut out = Vec::new();
    let mut header: Option<String> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let f = parse_csv_line(line);
        if f.len() < 9 {
            continue;
        }
        // The header row repeats for every task folder.
        if header.is_none() {
            header = Some(f[1].clone());
            continue;
        }
        if Some(&f[1]) == header.as_ref() {
            continue;
        }
        let command = f[8].trim().to_string();
        if command.is_empty()
            || command.eq_ignore_ascii_case("COM handler")
            || command.eq_ignore_ascii_case("N/A")
        {
            continue;
        }
        out.push(ScheduledTask {
            name: f[1].clone(),
            author: f[7].clone(),
            command,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.command.cmp(&b.command)));
    out.dedup();
    out
}

/// An established TCP connection from `netstat -ano`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub local: String,
    pub remote: String,
    pub remote_port: u16,
    pub pid: u32,
}

pub fn parse_netstat(text: &str) -> Vec<Connection> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() != 5
            || !t[0].eq_ignore_ascii_case("TCP")
            || !t[3].eq_ignore_ascii_case("ESTABLISHED")
        {
            continue;
        }
        let Some(port) = t[2].rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) else {
            continue;
        };
        let Ok(pid) = t[4].parse::<u32>() else {
            continue;
        };
        out.push(Connection {
            local: t[1].to_string(),
            remote: t[2].to_string(),
            remote_port: port,
            pid,
        });
    }
    out
}

/// Ports used by default configurations of common remote-access tooling and
/// IRC-based bots. A connection to one is only a weak indicator.
pub const SUSPICIOUS_PORTS: &[u16] = &[1337, 4444, 5555, 6666, 6667, 6697, 12345, 31337];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quoting() {
        assert_eq!(
            parse_csv_line(r#""a","b,c","d""e""#),
            vec!["a", "b,c", "d\"e"]
        );
        assert_eq!(parse_csv_line("x,,y"), vec!["x", "", "y"]);
    }

    #[test]
    fn schtasks_parsing_skips_repeated_headers() {
        let csv = r#""HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In"
"PC","\Updater","N/A","Ready","Interactive","N/A","0","bob","C:\Users\bob\AppData\Local\Temp\u.exe /s","N/A"
"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In"
"PC","\Microsoft\Windows\X","N/A","Ready","Interactive","N/A","0","Microsoft","COM handler","N/A"
"PC","\Backup","N/A","Ready","Interactive","N/A","0","me","""C:\Program Files\B\b.exe"" --run","N/A"
"#;
        let t = parse_schtasks_csv(csv);
        assert_eq!(t.len(), 2);
        assert_eq!(t[1].name, "\\Updater");
        assert!(t[1].command.contains("Temp"));
        assert_eq!(t[0].command, "\"C:\\Program Files\\B\\b.exe\" --run");
    }

    #[test]
    fn netstat_parsing() {
        let text = "\nActive Connections\n\n  Proto  Local Address          Foreign Address        State           PID\n  TCP    10.0.0.5:50123         20.1.2.3:443           ESTABLISHED     1234\n  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900\n  TCP    [::1]:5000             [::1]:4444             ESTABLISHED     77\n";
        let c = parse_netstat(text);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].remote_port, 443);
        assert_eq!(c[1].remote_port, 4444);
        assert_eq!(c[1].pid, 77);
    }
}
