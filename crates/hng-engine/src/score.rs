//! 评分：“短板优先”。任何一个红色问题都会把总分压到 60 分以下；灰色（未检测）不计分，但单独展示。

use crate::model::{Finding, Severity};

pub fn score(findings: &[Finding]) -> u8 {
    let red = findings
        .iter()
        .filter(|f| f.severity == Severity::Red)
        .count() as i32;
    let yellow = findings
        .iter()
        .filter(|f| f.severity == Severity::Yellow)
        .count() as i32;
    let s = if red > 0 {
        59 - 10 * (red - 1) - 3 * yellow
    } else {
        (100 - 7 * yellow).max(60)
    };
    s.clamp(0, 100) as u8
}

/// 排序：红 > 黄 > 灰 > 绿，同级按模块。
pub fn sort(findings: &mut [Finding]) {
    let rank = |s: Severity| match s {
        Severity::Red => 0,
        Severity::Yellow => 1,
        Severity::Gray => 2,
        Severity::Green => 3,
    };
    findings.sort_by_key(|f| (rank(f.severity), f.module as u8, f.rule_id.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Module;
    fn f(s: Severity) -> Finding {
        Finding::new("X", Module::Mitm, s, "t")
    }
    #[test]
    fn shortboard() {
        assert_eq!(score(&[f(Severity::Green), f(Severity::Gray)]), 100);
        assert_eq!(score(&[f(Severity::Yellow)]), 93);
        assert_eq!(score(&vec![f(Severity::Yellow); 10]), 60);
        assert!(score(&[f(Severity::Red)]) < 60);
        assert!(
            score(&[f(Severity::Red), f(Severity::Red), f(Severity::Yellow)])
                < score(&[f(Severity::Red)])
        );
    }
}
