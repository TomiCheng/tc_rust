const WIDTH: u64 = 64;

// 擋掉重播的記錄（RFC 6347 第 4.1.2.6 節）：記住最新的序號，與往前 64 個當中收過哪些
#[derive(Default)]
pub(super) struct ReplayWindow {
    // 最新的序號加一，還沒收過是零
    next: u64,
    // 最低位元是最新的序號
    seen: u64,
}

impl ReplayWindow {
    // 收過了，或舊得無法判斷
    pub(super) fn is_replay(&self, sequence: u64) -> bool {
        if sequence >= self.next {
            return false;
        }
        let age = self.next - 1 - sequence;
        age >= WIDTH || self.seen >> age & 1 == 1
    }

    // 只能在記錄通過驗證之後呼叫，否則偽造的序號會把真的記錄擋掉
    pub(super) fn accept(&mut self, sequence: u64) {
        if sequence < self.next {
            let age = self.next - 1 - sequence;
            if age < WIDTH {
                self.seen |= 1 << age;
            }
            return;
        }
        let ahead = sequence + 1 - self.next;
        self.seen = if ahead < WIDTH { self.seen << ahead } else { 0 } | 1;
        self.next = sequence + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_sequence_number_passes_once_and_old_ones_never() {
        let mut window = ReplayWindow::default();
        for sequence in [0, 1, 5, 3, 4, 68, 6] {
            assert!(!window.is_replay(sequence), "{sequence}");
            window.accept(sequence);
            assert!(window.is_replay(sequence), "{sequence}");
        }
        // 68 之後的視窗是 5 到 68
        for (sequence, replay) in [(4, true), (5, true), (7, false), (67, false), (69, false)] {
            assert_eq!(window.is_replay(sequence), replay, "{sequence}");
        }
        window.accept(1000);
        assert!(window.is_replay(68) && window.is_replay(936));
        assert!(!window.is_replay(937) && !window.is_replay(999));
    }
}
