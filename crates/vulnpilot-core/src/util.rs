//! Small shared helpers.

use std::collections::HashMap;

/// Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    let n = s.chars().count();
    if n == 0 {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

/// `admin` -> `a***n`. Enough to recognize, not enough to harvest.
pub fn mask(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    match chars.len() {
        0 => String::new(),
        1..=3 => format!("{}***", chars[0]),
        n => format!("{}***{}", chars[0], chars[n - 1]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_orders_random_above_repetitive() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert!(shannon_entropy("aaaaaaaa") < 0.01);
        assert!(shannon_entropy("admin_session") < 3.2);
        assert!(shannon_entropy("9f86d081884c7d659a2feaa0c55ad015") > 3.3);
    }

    #[test]
    fn masking() {
        assert_eq!(mask("admin"), "a***n");
        assert_eq!(mask("bob"), "b***");
        assert_eq!(mask(""), "");
    }
}
