use std::cmp::Ordering;

/// Dotted-numeric version with optional `-prerelease`/`+build` suffixes.
/// Non-numeric segments keep their leading number (`"12rc1"` -> 12, suffix dropped
/// into prerelease) so strings like `1.2.3-beta1` still order sanely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub segments: Vec<u64>,
    pub prerelease: String,
}

impl Version {
    pub fn parse(input: &str) -> Result<Self, String> {
        let s = input.trim().trim_start_matches('v').trim_start_matches('V');
        if s.is_empty() {
            return Err("empty version".to_string());
        }
        let (core, pre) = match s.find(['-', '+']) {
            Some(i) => (&s[..i], s[i + 1..].to_string()),
            None => (s, String::new()),
        };
        let mut segments = Vec::new();
        for raw in core.split('.') {
            if raw.is_empty() {
                return Err(format!("empty segment in version {input:?}"));
            }
            let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return Err(format!("non-numeric segment in version {input:?}"));
            }
            if digits.len() < raw.len() && pre.is_empty() {
                return Err(format!("trailing text in version {input:?}"));
            }
            segments.push(
                digits
                    .parse::<u64>()
                    .map_err(|_| format!("version segment overflow in {input:?}"))?,
            );
        }
        Ok(Self {
            segments,
            prerelease: if s.contains('-') { pre } else { String::new() },
        })
    }

    pub fn compare(&self, other: &Self) -> Ordering {
        let n = self.segments.len().max(other.segments.len());
        for i in 0..n {
            let ord = self
                .segments
                .get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&other.segments.get(i).copied().unwrap_or(0));
            if ord != Ordering::Equal {
                return ord;
            }
        }
        match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater, // release > prerelease
            (false, true) => Ordering::Less,
            (false, false) => self.prerelease.cmp(&other.prerelease),
        }
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(std::cmp::Ord::cmp(self, other))
    }
}
impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.compare(other)
    }
}

/// Comma-separated comparators: `>=1.0,<2.0`, `=1.2.3`, `>0.9,<=2`. Bare version = exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRange(pub Vec<(String, Version)>); // op, bound

impl VersionRange {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut out = Vec::new();
        for part in spec.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let (op, rest) = [">=", "<=", "!=", ">", "<", "="]
                .iter()
                .find_map(|op| p.strip_prefix(op).map(|r| (*op, r.trim())))
                .unwrap_or(("=", p));
            out.push((op.to_string(), Version::parse(rest)?));
        }
        if out.is_empty() {
            return Err(format!("empty version range {spec:?}"));
        }
        Ok(Self(out))
    }

    pub fn contains(&self, v: &Version) -> bool {
        self.0.iter().all(|(op, bound)| {
            let c = v.compare(bound);
            match op.as_str() {
                ">=" => c != Ordering::Less,
                "<=" => c != Ordering::Greater,
                ">" => c == Ordering::Greater,
                "<" => c == Ordering::Less,
                "!=" => c != Ordering::Equal,
                _ => c == Ordering::Equal,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_pads_and_prerelease() {
        let v = |s: &str| Version::parse(s).unwrap();
        assert_eq!(v("1.2").compare(&v("1.2.0")), Ordering::Equal);
        assert!(v("1.10") > v("1.9"));
        assert!(v("2.0.0") > v("2.0.0-beta"));
        assert!(v("v1.2.3") == v("1.2.3"));
    }

    #[test]
    fn ranges() {
        let r = VersionRange::parse(">=1.0,<2.0").unwrap();
        assert!(r.contains(&Version::parse("1.5").unwrap()));
        assert!(!r.contains(&Version::parse("2.0").unwrap()));
        assert!(!r.contains(&Version::parse("0.9").unwrap()));
        assert!(VersionRange::parse("1.2.3")
            .unwrap()
            .contains(&Version::parse("1.2.3").unwrap()));
    }

    #[test]
    fn rejects_garbage() {
        assert!(Version::parse("").is_err());
        assert!(Version::parse("a.b.c").is_err());
        assert!(Version::parse("1..2").is_err());
    }
}
