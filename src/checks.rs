//! Scoring model: every check produces a Finding with points and a fix hint.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub status: Status,
    pub score: u32,
    pub max: u32,
    pub detail: String,
    pub fix: String,
}

impl Finding {
    pub fn new(
        id: &str,
        title: &str,
        status: Status,
        score: u32,
        max: u32,
        detail: String,
        fix: &str,
    ) -> Self {
        Finding {
            id: id.to_string(),
            title: title.to_string(),
            status,
            score,
            max,
            detail,
            fix: fix.to_string(),
        }
    }
}

pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn new() -> Self {
        Report { findings: Vec::new() }
    }

    pub fn push(&mut self, f: Finding) {
        self.findings.push(f);
    }

    pub fn score(&self) -> u32 {
        let s: u32 = self.findings.iter().map(|f| f.score).sum();
        let m: u32 = self.findings.iter().map(|f| f.max).sum();
        if m == 0 {
            return 0;
        }
        // normalise to 100 in case a check was skipped
        (s * 100 + m / 2) / m
    }

    pub fn grade(&self) -> &'static str {
        grade(self.score())
    }
}

pub fn grade(score: u32) -> &'static str {
    match score {
        95..=100 => "A+",
        85..=94 => "A",
        70..=84 => "B",
        55..=69 => "C",
        40..=54 => "D",
        _ => "F",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grade_boundaries() {
        assert_eq!(grade(100), "A+");
        assert_eq!(grade(95), "A+");
        assert_eq!(grade(94), "A");
        assert_eq!(grade(84), "B");
        assert_eq!(grade(69), "C");
        assert_eq!(grade(54), "D");
        assert_eq!(grade(0), "F");
    }

    #[test]
    fn score_normalises_to_100() {
        let mut r = Report::new();
        r.push(Finding::new("a", "A", Status::Pass, 5, 10, String::new(), ""));
        assert_eq!(r.score(), 50);
        assert_eq!(r.grade(), "D");
    }
}
