use crate::crypto::group_prime;

/// SRP 的群組，都是 RFC 5054 附錄 A 的；數字是質數的位元數。
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SrpGroup {
    /// 太小，只用來連接既有的舊系統。
    Rfc5054Bits1024,
    /// 太小，只用來連接既有的舊系統。
    Rfc5054Bits1536,
    Rfc5054Bits2048,
    Rfc5054Bits3072,
    Rfc5054Bits4096,
    Rfc5054Bits6144,
    Rfc5054Bits8192,
}

impl SrpGroup {
    const ALL: [Self; 7] = [
        Self::Rfc5054Bits1024,
        Self::Rfc5054Bits1536,
        Self::Rfc5054Bits2048,
        Self::Rfc5054Bits3072,
        Self::Rfc5054Bits4096,
        Self::Rfc5054Bits6144,
        Self::Rfc5054Bits8192,
    ];

    pub(crate) fn bits(self) -> u32 {
        match self {
            Self::Rfc5054Bits1024 => 1024,
            Self::Rfc5054Bits1536 => 1536,
            Self::Rfc5054Bits2048 => 2048,
            Self::Rfc5054Bits3072 => 3072,
            Self::Rfc5054Bits4096 => 4096,
            Self::Rfc5054Bits6144 => 6144,
            Self::Rfc5054Bits8192 => 8192,
        }
    }

    // 伺服器給的參數；認不得的無從得知安不安全，只能拒絕（RFC 5054 第 2.5.3 節）
    pub(crate) fn from_wire(n: &[u8], g: &[u8]) -> Option<Self> {
        let trim = |bytes: &[u8]| {
            let start = bytes.iter().position(|&byte| byte != 0);
            bytes[start.unwrap_or(bytes.len())..].to_vec()
        };
        let (n, g) = (trim(n), trim(g));
        Self::ALL.into_iter().find(|group| {
            group.bits() as usize == 8 * n.len() && {
                let (prime, generator) = group_prime(*group);
                prime == n && g == [generator]
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::SrpGroup;
    use crate::crypto::group_prime;

    #[test]
    fn only_the_exact_parameters_of_a_known_group_are_recognised() {
        for group in SrpGroup::ALL {
            let (n, g) = group_prime(group);
            assert_eq!(SrpGroup::from_wire(&n, &[g]), Some(group));
            assert_eq!(
                SrpGroup::from_wire(&[&[0], &n[..]].concat(), &[0, g]),
                Some(group)
            );
            for other in [&[][..], &[0], &[g ^ 1], &[g, 0]] {
                assert_eq!(SrpGroup::from_wire(&n, other), None);
            }
            assert_eq!(SrpGroup::from_wire(&n[1..], &[g]), None);
            assert_eq!(SrpGroup::from_wire(&[], &[g]), None);
        }
    }
}
