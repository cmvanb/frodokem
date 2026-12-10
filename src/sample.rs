pub(crate) fn sample(values: &mut [u16], cdf: &[u16]) {
    let thresholds = &cdf[..cdf.len() - 1];
    for value in values {
        let t = *value >> 1;
        let sign = *value & 1;
        let mut magnitude = 0u16;
        for &threshold in thresholds {
            magnitude += threshold.wrapping_sub(t) >> 15;
        }
        *value = (sign.wrapping_neg() ^ magnitude).wrapping_add(sign);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{CDF_640, CDF_976, CDF_1344};

    fn histogram(cdf: &[u16]) -> std::collections::BTreeMap<i16, u32> {
        let mut values: Vec<u16> = (0..=u16::MAX).collect();
        sample(&mut values, cdf);
        let mut counts = std::collections::BTreeMap::new();
        for value in values {
            *counts.entry(value as i16).or_insert(0) += 1;
        }
        counts
    }

    fn expected(probabilities: &[u32]) -> std::collections::BTreeMap<i16, u32> {
        let mut counts = std::collections::BTreeMap::new();
        for (magnitude, &p) in probabilities.iter().enumerate() {
            let magnitude = magnitude as i16;
            if magnitude == 0 {
                counts.insert(0, p);
            } else {
                counts.insert(magnitude, p);
                counts.insert(-magnitude, p);
            }
        }
        counts
    }

    #[test]
    fn frodo640_distribution_matches_paper_table_3() {
        let table = [
            9288, 8720, 7216, 5264, 3384, 1918, 958, 422, 164, 56, 17, 4, 1,
        ];
        assert_eq!(histogram(&CDF_640), expected(&table));
    }

    #[test]
    fn frodo976_distribution_matches_paper_table_3() {
        let table = [11278, 10277, 7774, 4882, 2545, 1101, 396, 118, 29, 6, 1];
        assert_eq!(histogram(&CDF_976), expected(&table));
    }

    #[test]
    fn frodo1344_distribution_matches_paper_table_3() {
        let table = [18286, 14320, 6876, 2023, 364, 40, 2];
        assert_eq!(histogram(&CDF_1344), expected(&table));
    }
}
