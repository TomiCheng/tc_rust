//! 模糊測試用的接口，只有 cargo-fuzz 編譯時才存在。
//!
//! 加密之後的訊息，從外面改一個位元組就過不了驗證，測不到後面的程式。這裡讓測試在加密與記入 transcript
//! 之前改掉要送出的內容，等於扮演一個握有正確金鑰、卻亂送東西的對手。

use std::cell::RefCell;

/// 要送出的東西。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unit {
    /// 一則握手訊息，不含標頭；代碼是 HandshakeType。
    Message,
    /// 一筆記錄的內容；代碼是 ContentType。
    Record,
}

type Tamper = Box<dyn FnMut(Unit, &mut u8, &mut Vec<u8>)>;

thread_local! {
    static TAMPER: RefCell<Option<Tamper>> = const { RefCell::new(None) };
}

/// 設定這個執行緒上送出之前要經過的函式，參數是種類、代碼與內容。常數時間。
pub fn set_tamper(tamper: Option<Tamper>) {
    TAMPER.with(|slot| *slot.borrow_mut() = tamper);
}

pub(crate) fn tamper(unit: Unit, code: u8, content: &[u8]) -> (u8, Vec<u8>) {
    let (mut code, mut content) = (code, content.to_vec());
    TAMPER.with(|slot| {
        if let Some(tamper) = &mut *slot.borrow_mut() {
            tamper(unit, &mut code, &mut content);
        }
    });
    (code, content)
}
