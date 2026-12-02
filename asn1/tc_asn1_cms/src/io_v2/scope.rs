use std::io;

use tc_asn1::io::Asn1OctetReader;
use tc_asn1::{Asn1Any, Asn1Error, Decode, DecodeContent, DecodingContext};

use super::ReaderContext;
use super::reader_context::{ContextRef, misuse};
use crate::io::Asn1PeekRead;

// 一個 Reader 在 context 堆疊裡的那一層；底層讀取都經過這裡，出錯就讓 context 停用
pub(super) struct Scope<'a, R: Asn1PeekRead> {
    ctx: ContextRef<'a, R>,
    depth: Option<usize>,
    ended: bool,
}

impl<'a, R: Asn1PeekRead> Scope<'a, R> {
    pub(super) fn new(ctx: ContextRef<'a, R>) -> Self {
        Self {
            ctx,
            depth: None,
            ended: false,
        }
    }

    pub(super) fn into_inner(self) -> Option<R> {
        self.ctx.into_owned().map(ReaderContext::into_inner)
    }

    pub(super) fn reader(&mut self) -> &mut R {
        self.ctx.get().reader()
    }

    pub(super) fn context(&mut self) -> &mut ReaderContext<R> {
        self.ctx.get()
    }

    // 讀 SEQUENCE 的開頭，推入這一層
    pub(super) fn begin(&mut self, step: u8) -> io::Result<()> {
        if self.depth.is_some() {
            return Err(misuse("begin once, first"));
        }
        self.enter(0x30)?;
        let ctx = self.ctx.get();
        ctx.push(step);
        self.depth = Some(ctx.depth() - 1);
        Ok(())
    }

    // 這層必須在頂端、狀態在 from..=to 之間；回傳目前狀態
    pub(super) fn at(&mut self, from: u8, to: u8, message: &'static str) -> io::Result<u8> {
        let depth = match self.depth {
            Some(depth) if !self.ended => depth,
            _ => return Err(misuse(message)),
        };
        let step = self.ctx.get().step(depth)?;
        if step < from || step > to {
            return Err(misuse(message));
        }
        Ok(step)
    }

    pub(super) fn set(&mut self, step: u8) {
        if let Some(depth) = self.depth {
            self.ctx.get().set_step(depth, step);
        }
    }

    // 跳過剩下的內容，levels 是這層裡面還開著的層數
    pub(super) fn end(&mut self, levels: usize) -> io::Result<()> {
        for _ in 0..=levels {
            self.drain()?;
        }
        self.ctx.get().pop();
        self.ended = true;
        Ok(())
    }

    fn check<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        self.ctx.get().check(result)
    }

    pub(super) fn peek_is(&mut self, tags: &[u8]) -> io::Result<bool> {
        let result = self.reader().peek_header().map(|tag| {
            matches!(tag, Some(tag) if tag.as_bytes().len() == 1 && tags.contains(&tag.as_bytes()[0]))
        });
        self.check(result)
    }

    // 讀下一個 header，必須是 tags 之一；不讀長度，值留給下一次 read_header 略過
    pub(super) fn read_tag(&mut self, tags: &[u8]) -> io::Result<()> {
        let result = self.reader().read_header();
        let tag = self
            .check(result)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        if tag.as_bytes().len() != 1 || !tags.contains(&tag.as_bytes()[0]) {
            return Err(invalid(Asn1Error::UnexpectedTag));
        }
        Ok(())
    }

    pub(super) fn enter(&mut self, tag: u8) -> io::Result<()> {
        self.read_tag(&[tag])?;
        let result = self.reader().read_len();
        self.check(result)?;
        Ok(())
    }

    pub(super) fn skip_if(&mut self, tags: &[u8]) -> io::Result<()> {
        if self.peek_is(tags)? {
            let result = self.reader().read_header();
            self.check(result)?;
        }
        Ok(())
    }

    pub(super) fn read_value<V: Decode>(&mut self) -> io::Result<Option<V>> {
        let result = self.reader().read_value::<V>();
        self.check(result)
    }

    pub(super) fn read_required<V: Decode>(&mut self) -> io::Result<V> {
        self.read_value()?
            .ok_or_else(|| invalid(Asn1Error::MalformedValue))
    }

    pub(super) fn read_implicit_opt<V: DecodeContent>(&mut self, tag: u8) -> io::Result<Option<V>> {
        if !self.peek_is(&[tag])? {
            return Ok(None);
        }
        let any: Asn1Any = self.read_required()?;
        let mut context = DecodingContext::new(self.reader().options().clone());
        V::decode_content(any.as_ref().value(), &mut context)
            .map(Some)
            .map_err(invalid)
    }

    pub(super) fn drain(&mut self) -> io::Result<()> {
        loop {
            let result = self.reader().read_header();
            if self.check(result)?.is_none() {
                return Ok(());
            }
        }
    }

    pub(super) fn octet_reader(&mut self, tag: &[u8]) -> io::Result<Asn1OctetReader<'_, R>> {
        self.ctx.get().octet_reader(tag)
    }
}

pub(super) fn invalid(error: Asn1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
