use std::ops::Range;

use super::FragmentHeader;

// 缺的部分最多分成幾段。對方可以故意送許多不相連的小片段，讓每收一個都要看過所有的段；正常的亂序與遺失
// 不會這麼零碎
const MAX_GAPS: usize = 128;

// 由片段拼回一則握手訊息（RFC 6347 第 4.2.3 節），對應 Bouncy Castle 的 DtlsReassembler
pub(super) struct Reassembler {
    kind: u8,
    body: Vec<u8>,
    // 還沒收到的範圍
    missing: Vec<Range<usize>>,
}

impl Reassembler {
    pub(super) fn new(header: &FragmentHeader) -> Self {
        let whole = 0..header.length;
        Self {
            kind: header.kind,
            body: vec![0; header.length],
            missing: if whole.is_empty() {
                Vec::new()
            } else {
                vec![whole]
            },
        }
    }

    // 重送時的切法可以不同，所以片段會重疊；和先前說的對不起來的就丟掉
    pub(super) fn add(&mut self, header: &FragmentHeader, fragment: &[u8]) {
        if header.kind != self.kind || header.length != self.body.len() {
            return;
        }
        let received = header.offset..header.offset + fragment.len();
        // 會把一段切成兩段的先丟掉，等它重送
        let splits = |gap: &Range<usize>| gap.start < received.start && received.end < gap.end;
        if fragment.is_empty()
            || (self.missing.len() >= MAX_GAPS && self.missing.iter().any(splits))
        {
            return;
        }
        let mut missing = Vec::with_capacity(self.missing.len() + 1);
        for range in &self.missing {
            let start = range.start.max(received.start);
            let end = range.end.min(received.end);
            if start >= end {
                missing.push(range.clone());
                continue;
            }
            self.body[start..end]
                .copy_from_slice(&fragment[start - received.start..end - received.start]);
            missing.extend(
                [range.start..start, end..range.end]
                    .into_iter()
                    .filter(|rest| !rest.is_empty()),
            );
        }
        self.missing = missing;
    }

    pub(super) fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    pub(super) fn into_parts(self) -> (u8, Vec<u8>) {
        (self.kind, self.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(length: usize, offset: usize) -> FragmentHeader {
        FragmentHeader {
            kind: 11,
            length,
            sequence: 0,
            offset,
        }
    }

    #[test]
    fn overlapping_fragments_in_any_order_give_the_message_back() {
        let body: Vec<u8> = (0..100).collect();
        let mut reassembler = Reassembler::new(&header(100, 0));
        for range in [60..80, 10..30, 20..65, 90..100, 90..100, 75..92] {
            reassembler.add(&header(100, range.start), &body[range]);
            assert!(!reassembler.is_complete());
        }
        // 說法不一致的片段不影響結果
        reassembler.add(&header(99, 0), &[0xFF; 10]);
        assert!(!reassembler.is_complete());
        reassembler.add(&header(100, 0), &body[..10]);
        assert!(reassembler.is_complete());
        assert_eq!(reassembler.into_parts(), (11, body));

        assert!(Reassembler::new(&header(0, 0)).is_complete());
    }

    #[test]
    fn scattered_fragments_cannot_make_the_list_of_gaps_grow_without_bound() {
        let body = [7; 10_000];
        let mut reassembler = Reassembler::new(&header(body.len(), 0));
        for offset in (1..body.len()).step_by(2) {
            reassembler.add(&header(body.len(), offset), &body[offset..offset + 1]);
            assert!(reassembler.missing.len() <= MAX_GAPS);
        }
        // 滿了之後，能補上缺口的仍然要收
        for (index, chunk) in body.chunks(1000).enumerate() {
            reassembler.add(&header(body.len(), index * 1000), chunk);
        }
        assert!(reassembler.is_complete());
        assert_eq!(reassembler.into_parts().1, body);
    }
}
