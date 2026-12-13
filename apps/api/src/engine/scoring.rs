//! Weighted 0-100 Ship-Readiness Score and the Launch-Blocker rule.
//!
//! Start at 100. Each finding with status `fail` deducts: critical 20,
//! high 10, medium 4, low 1 (floor 0). `warn` findings are advisory and do not
//! deduct. Any failing critical blocks launch and caps the grade at D.

use serde::Serialize;

use super::types::{Severity, Status};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScoreCard {
    pub score: i32,
    pub grade: &'static str,
    pub launch_blocked: bool,
    pub critical_count: u32,
    pub high_count: u32,
    pub medium_count: u32,
    pub low_count: u32,
}

pub fn deduction(sev: Severity) -> i32 {
    match sev {
        Severity::Critical => 20,
        Severity::High => 10,
        Severity::Medium => 4,
        Severity::Low => 1,
        Severity::Info => 0,
    }
}

pub fn grade_for(score: i32) -> &'static str {
    match score {
        95..=100 => "A+",
        88..=94 => "A",
        75..=87 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}

pub fn score<I>(findings: I) -> ScoreCard
where
    I: IntoIterator<Item = (Status, Severity)>,
{
    let mut total = 100i32;
    let (mut c, mut h, mut m, mut l) = (0, 0, 0, 0);
    for (status, sev) in findings {
        if status != Status::Fail {
            continue;
        }
        total -= deduction(sev);
        match sev {
            Severity::Critical => c += 1,
            Severity::High => h += 1,
            Severity::Medium => m += 1,
            Severity::Low => l += 1,
            Severity::Info => {}
        }
    }
    let score = total.clamp(0, 100);
    let launch_blocked = c > 0;
    let raw = grade_for(score);
    let grade = if launch_blocked && matches!(raw, "A+" | "A" | "B" | "C") {
        "D"
    } else {
        raw
    };
    ScoreCard {
        score,
        grade,
        launch_blocked,
        critical_count: c,
        high_count: h,
        medium_count: m,
        low_count: l,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Severity::*;
    use Status::*;

    #[test]
    fn clean_scan_is_a_plus() {
        let s = score(Vec::<(Status, Severity)>::new());
        assert_eq!((s.score, s.grade, s.launch_blocked), (100, "A+", false));
    }

    #[test]
    fn deductions_follow_the_spec() {
        let s = score([(Fail, High), (Fail, Medium), (Fail, Low)]);
        assert_eq!(s.score, 85);
        assert_eq!(s.grade, "B");
        assert!(!s.launch_blocked);
    }

    #[test]
    fn warnings_and_passes_do_not_deduct() {
        let s = score([(Warn, Critical), (Pass, Info), (Skipped, Info)]);
        assert_eq!((s.score, s.launch_blocked), (100, false));
    }

    #[test]
    fn any_critical_blocks_launch_and_caps_grade_at_d() {
        let s = score([(Fail, Critical)]);
        assert_eq!((s.score, s.grade, s.launch_blocked), (80, "D", true));
        let s = score([(Fail, Critical); 4]);
        assert_eq!((s.score, s.grade), (20, "F"), "F stays F");
    }

    #[test]
    fn score_floors_at_zero_and_bands_are_exact() {
        assert_eq!(score([(Fail, Critical); 9]).score, 0);
        for (sc, g) in [
            (95, "A+"),
            (94, "A"),
            (88, "A"),
            (87, "B"),
            (75, "B"),
            (74, "C"),
            (60, "C"),
            (59, "D"),
            (40, "D"),
            (39, "F"),
        ] {
            assert_eq!(grade_for(sc), g, "{sc}");
        }
    }
}
